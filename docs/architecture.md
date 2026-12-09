# Architecture

Robotweax Transport is organized around explicit protocol state, bounded storage,
and a stable C compatibility boundary. The architecture is intentionally
independent from the internal design of any other SRT implementation.

This page describes contracts that matter to integrators and contributors.
Private class names, worker counts, and data-structure layouts are not public
ABI and may change between pre-1.0 releases.

## Design principles

1. Decode untrusted input completely before mutating connection state.
2. Keep packet codecs allocation-free and independent from clocks and I/O.
3. Keep queues, rings, timers, retransmission state, and replay state bounded.
4. Represent protocol transitions as typed events and explicit actions.
5. Inject clocks, randomness, and network effects for deterministic tests.
6. Keep wire types and public C layouts separate from internal C++ types.
7. Fail closed when capacity, negotiation, or authentication invariants fail.
8. Avoid a permanent protocol thread per connection.

## Layer model

```text
Application
    │
Installed compatible and native C APIs
    │
Connection, lifecycle, epoll, groups, file helpers
    │
Handshake, reliability, congestion, timing, crypto, FEC
    │
Bounded packet codecs and buffers
    │
Nonblocking UDP transport
```

The compatible API translates public handles, options, errors, and callbacks
into typed internal operations. Protocol components do not depend on public
handle values or application object layouts.

Native C++ headers under `include/robotweax/srt/` are private source-tree
interfaces. They are intentionally not installed and may change as protocol
internals evolve.

## Module responsibilities

`codec`
: Decodes immutable packet views and serializes into caller-owned storage.
  Protected DATA is represented as one bounded `ciphertext || tag` body.

`handshake` / `rendezvous`
: Own HSv5 connection state. They consume typed datagrams and timers and emit
  bounded send, retry, connect, reject, or fail actions. UDP I/O is external.

`session` / `control` / `reliability`
: Maintain sequence space, receive windows, ACK/ACKACK, compressed multi-range
  NAK, loss aging, retransmission, DROPREQ, and recovery actions.
  The transport profile owns ACK timing and timeout-recovery policy independently
  of the object that calculates the sending rate or congestion window.

`send_buffer` / `receive_buffer`
: Preallocate packet rings for fragmentation, reassembly, stream notches, and
  retransmission. A protected sent packet is immutable across retransmission.

`timing` / `live`
: Model protocol deadlines, pacing, TSBPD timestamp mapping, drift correction,
  LiveCC estimation, and flow-window gates from caller-supplied monotonic time.

`file`
: Implements byte-stream extraction and FileCC without changing the bounded
  transport rings. File helpers adapt application descriptors to this stream.

`packet_filter` / `fec`
: Parse bounded filter configuration and generate or reconstruct Row, Column,
  and Matrix XOR recovery data. Recovery operates on protected bytes before
  decryption.

`crypto_provider`
: Supplies secure random generation, PBKDF2, key wrap/unwrap, secure erase,
  prepared AES-CTR, prepared AES-GCM, and HMAC-SHA256 primitives through
  OpenSSL 3 or the Windows CNG/BCrypt backend (supported opt-in on x64).

`crypto`
: Owns negotiated cipher mode, directional key slots, KMREQ/KMRSP state,
  acknowledged rotation, authentication, and replay rejection. Provider
  objects do not decide wire policy.

`socket_options`
: Validates configuration and derives handshake and runtime parameters. One
  payload-budget calculation accounts for MSS, address family, cipher tag,
  and packet-filter reservation.

`connection_group`
: Owns Broadcast or weighted Main/Backup membership, member-local transport
  state, ordering, late join, bounded replay, and failover policy.

`udp`
: Provides nonblocking IPv4/IPv6 datagrams, scope-aware endpoints, shared or
  acquired native sockets, and truncation-safe receive behavior. It contains
  no application policy.

`compat`
: Implements the v1.5.7-compatible C surface, process lifecycle, public handle
  registries, callbacks, epoll, connection orchestration, I/O, groups,
  statistics, logging, linger, and thread-local last errors.

`simulation`
: Runs the same protocol state machines over a virtual clock and deterministic
  datagram network.

## Packet and state safety

Decoders return either a complete validated representation or an error. A
malformed packet cannot partially apply handshake extensions, key material,
ACK state, loss ranges, FEC metadata, or application payload.

Network datagrams are length-delimited. A datagram larger than the configured
receive buffer is discarded as one unit; its truncated prefix is not passed to
the protocol decoder.

For authenticated DATA, decryption and tag verification complete before the
packet enters reliability state or becomes visible to the application.
Authentication failure erases provisional output and does not create ACK,
delivery, statistics, FEC-injection, or timing side effects associated with a
valid packet.

## Memory and resource model

Transport storage is sized from validated socket options before packet flow.
The hot path reuses:

- send and receive rings;
- loss and retransmission ranges;
- handshake and runtime inboxes;
- FEC group and duplicate state;
- connection-group replay storage;
- scheduler queues and timers; and
- prepared cryptographic key schedules.

Invalid sizes and arithmetic overflow fail during configuration. Exhausting a
bounded runtime queue or replay history produces an explicit error or terminal
connection outcome; Robotweax does not grow without limit or silently skip a
required protocol transition.

Payload pools reserve their full capacity at setup and recycle released payload
indices, touching only stored bytes. On Linux, reservations of at least 128 KiB
prefer dedicated anonymous mappings with `MADV_NOHUGEPAGE`. This avoids making
unused capacity resident through transparent huge-page promotion. The policy
applies only to those mappings; it does not change process or system settings.
If mapping or advice is unavailable, allocation falls back to the ordinary
allocator, as on other platforms. RSS can then depend on the allocator and
kernel policy. Dense workloads may trade huge-page TLB benefits for more
predictable residency; measure the application's active working set and rate.

Heap allocation may occur during setup, option changes allowed by the public
contract, application-facing helper construction, and teardown. It is not a
normal per-packet requirement in the transport core.

## Scheduling and threading

On Linux and macOS, library-owned threads receive diagnostic names at thread
start. Names fit Linux's 15-byte visible limit:

| Name | Work |
| --- | --- |
| `rwx-shard-<k>` | Scheduler shard `k`, including its protocol and timer work |
| `rwx-worker-<k>` | Bounded runtime work-pool worker `k` |
| `rwx-readiness` | Native socket-readiness watcher |
| `rwx-callback` | Connection-completion callback worker |
| `rwx-close` | Deferred socket/channel close worker |

Indices start at zero and identify workers within their pool, not sockets.
Production scheduler shard count follows `ROBOTWEAX_SRT_SCHEDULER_SHARDS`.
There is no separate transport or timer thread per connection. Linux host tools
can attribute shard CPU through `/proc/<pid>/task/<tid>/comm` or the name in
`stat`. Pool restarts can reuse names; they are diagnostic labels, not persistent
thread identities or public ABI. Naming is best effort: an operating-system
failure does not change startup or transport behavior. Other platforms retain
their existing thread names.

Protocol work is scheduled by affinity so that one logical connection's state
machine is not mutated concurrently. A bounded process-wide execution model
services connection, listener, Rendezvous, UDP, callback-completion, and linger
work without assigning a permanent waiting thread to every socket.

Network I/O and application callbacks run outside protocol-state critical
sections. Readiness uses generation-based signalling so level- and edge-based
subscriptions do not lose a transition. Closing or final cleanup cancels
future work and wakes blocked public operations.

Applications must still synchronize their own data and must follow the
callback/lifecycle rules in the [Integration guide](integration.md).

The internal scheduler also supports explicitly configured persistent service
slots with a coalesced wake and one reserved deadline. These slots do not consume
ordinary job or timer capacity. Service callbacks run on the existing shard,
with round-robin service selection and alternating service/ordinary dispatch
when both are ready. Ordinary turns alternate due timers and FIFO jobs when
both are available. A timer that continually rearms at an overdue deadline
therefore cannot starve queued listener-close or completion work. Timer deadline
and equal-deadline insertion order, and FIFO order, are preserved within each
class. The progress bound is in completed callback turns; callbacks are not
preempted. Release closes service admission without blocking; an
already dispatched callback retains its context until it returns, so clients
must check their own generation and close barrier before effects. Final stop
cancels pending service wakes, joins active callbacks, and retires contexts
before concurrent stop callers return. The process scheduler provisions 128
service slots per shard for coordinated multicast actors. Ordinary UDP channel
work retains its existing queue/timer path.

Message send and receive separate one locked state attempt from the synchronous
wrapper's condition-variable waits. The attempt completes the existing buffer,
metadata, error and readiness mutations without retaining caller spans or
waiting for application capacity. The wrapper keeps the attempt and wait
predicate under the same runtime mutex, then notifies channel work after a
successful attempt has unlocked. A zero configured timeout still permits an
immediately available commit; nonblocking pressure and blocking timeout remain
distinct results. This separation does not introduce an asynchronous application
gateway or move application state onto a scheduler shard.

## Timing model

Protocol code consumes integer monotonic microseconds supplied by its owner.
It does not read a global clock during a state transition. Source-tree C++
callers using timed retransmission or loss-report retry gates must pass the
same monotonic microsecond clock to `next_data_packet`, `take_pending_report`
and `take_pending_reports`. The legacy zero defaults represent protocol time
zero for untimed fixtures; they cannot infer an application's current time.
These internal C++ interfaces are not part of the installed stable C ABI. ACK, NAK, keepalive,
retransmission, pacing, and TSBPD deadlines therefore use one explicit time
domain and can be reproduced under a virtual clock.

SRT source time and application media clocks are distinct. See
[Live timing](live-timing.md) for the public mapping contract.

## Bounded NAK expansion

Incoming NAK ranges are validated before mutation and merged into a fixed-size
pending range set. A receive/service turn expands at most 256 positions; a
round-robin cursor preserves progress even when a peer repeatedly reports the
entire send window. Unprocessed ranges remain pending and keep the control
service deadline ready. Source-tree C++ owners must call
`service_pending_naks(now)` alongside timer polling and consume its actions and
loss counters; the compatibility runtime does this automatically. Exhausting
the pending range capacity returns `buffer_too_small` without partial admission.

Sequence-only DROPREQ replies for abandoned, unacknowledged sources retain the
exact union of reported coverage. Duplicate, overlapping and adjacent ranges
coalesce without filling unreported gaps. Their queue holds at most 365 wire
intervals, derived from the maximum 364 NAK words plus a rollover split;
admission work and storage do not grow with the send window. Excess disjoint
coverage rejects the complete report with `buffer_too_small`, without admitting
its current retransmission ranges. One action batch inspects at most four
queued replies, including replies suppressed by a newer cumulative ACK.
Partially acknowledged sequence-only replies are clipped when selected.

Validation uses the sequential original-send cursor and a Fenwick count of
retained drop tombstones, avoiding scans of a whole window, including unsent
expired tails. Tombstones retain their message bounds and remaining byte count
so repeated drop responses do not rescan large expired messages. These indexes
add bounded per-slot memory; DATA sends do not update the Fenwick index.
`robotweax_srt_nak_work_benchmark` measures repeated compact full-window reports
at 1,024, 8,192 and 65,536 slots. It is a CPU microbenchmark, not a WAN throughput
or shared-socket fairness qualification.

## Encryption and retransmission

Cipher negotiation and key installation occur before DATA publication. Each
direction maintains independent key state. Connection-group members also keep
independent negotiated mode, key slots, receiver identity, rotation, replay
window, and ciphertext.

Retransmission reuses the immutable protected packet selected on first send.
It does not re-encrypt old plaintext under a newer key. Group replay retains
bounded plaintext only where a replacement member must create member-local
ciphertext with the original SRT metadata.

See [Encryption](encryption.md) and the
[AES-GCM extension contract](aes-gcm-contract.md).

## Error model

Expected validation and protocol failures use explicit error values. Exceptions
are not used for malformed packets or normal state transitions. The compatible
C API maps failures to its documented return sentinel and a thread-local SRT
error record.

An unsupported mode, unknown required capability, malformed extension,
resource overflow, authentication failure, or incoherent downgrade attempt
fails explicitly. No such condition may enable clear traffic, publish partial
state, or silently select a different protocol mode.

Detailed external contracts are listed in [Protocol edge cases](protocol-edge-cases.md),
[Public API compatibility](api-compatibility.md), and
[Known limitations](limitations.md).
