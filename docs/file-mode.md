# File/Stream mode and FileCC

By default, Robotweax Transport File mode transports a continuous, reliable byte stream. It does
not preserve application write boundaries and does not schedule delivery with
TSBPD. FileCC controls the packet window and sending period used to carry the
stream.

File mode is suitable for file transfer and other ordered byte-stream
applications. To preserve write boundaries with FileCC, set `SRTO_MESSAGEAPI`
to true after selecting `SRTT_FILE` on both peers. In File message mode,
a short receive buffer gets the prefix that fits. The receive returns the
number of bytes copied and consumes the entire message. The next receive
reads the following message.

## Selecting File/Stream mode

Set `SRTO_TRANSTYPE=SRTT_FILE` before bind or connection to select the File
mode option bundle:

- FileCC congestion control;
- Stream/buffer extraction;
- TSBPD disabled;
- TLPKTDROP disabled;
- periodic NAK reports disabled;
- the DATA retransmission flag enabled and set on retransmitted DATA;
- a maximum 1,456-byte DATA payload before other negotiated overhead; and
- linger enabled with a default of 180 seconds.

`SRTO_TRANSTYPE=SRTT_LIVE` restores the Live defaults. Two lower-level options
can override individual parts of the bundle before connection:

- `SRTO_MESSAGEAPI` selects Message or Stream extraction; and
- `SRTO_CONGESTION` selects `"live"` or `"file"` congestion control without
  changing the other transmission-type defaults.

Applications should normally select `SRTT_FILE` rather than constructing the
bundle option by option.

### Handshake negotiation

The HSv5 STREAM flag is derived from `SRTO_MESSAGEAPI`. A peer that cannot
accept the requested Message/Stream model rejects the handshake with
`SRT_REJ_MESSAGEAPI` (reason 12).

Non-default FileCC is carried in the optional HSv5 type-6 CONFIG extension.
Absence from an initiator request means LiveCC. A congestion-control mismatch
is rejected with `SRT_REJ_CONGESTION` (reason 13). A responder may accept an
explicit FileCC request without echoing the extension; if it does return an
explicit value, that value must match.

These rules apply to Caller/Listener and Rendezvous connections over IPv4 and
IPv6.

## Stream semantics

Consecutive DATA packets are exposed as one ordered byte stream:

- a send accepts as many bytes as fit in the preallocated send ring and may
  return a short positive count;
- a receive copies as many contiguous bytes as fit in the caller's buffer;
- one receive may cross packet and application-write boundaries;
- a receive may stop inside a packet and resume at the retained byte offset;
- out-of-order packets are retained, but delivery stops at the first sequence
  gap until recovery fills it;
- 31-bit packet-sequence rollover is handled with wrap-safe ordering; and
- peer shutdown produces a zero-byte end-of-stream result only after all
  already buffered bytes have been drained.

DATA still carries the normal packet-boundary and message-number fields on the
wire, but Stream extraction does not expose those boundaries to the
application.

### Partial I/O

Short positive send and receive results are normal. An application must loop
until it has transferred the desired byte count:

```text
while bytes remain:
    n = srt_send(...) or srt_recv(...)
    if n > 0: advance by n
    if n == 0 on receive: peer EOF
    if n < 0: inspect the SRT error
```

In nonblocking mode, a call that cannot currently make progress reports the
appropriate would-block condition. Blocking calls honor the configured
synchronization and timeout options. A zero-byte receive is EOF, not a short
read caused by packet framing.

## FileCC congestion control

FileCC maintains a congestion window and a packet sending period. Its initial
state is a 16-packet window, a 1 microsecond sending period, and a 10
millisecond rate-control interval.

The controller then uses acknowledgement and loss feedback to adapt:

- current Full ACK sequence progress grows the window during slow start;
- loss, timeout, or the maximum-window boundary ends slow start;
- receiver rate and RTT feedback determine the congestion-avoidance window;
- additive rate increase raises throughput when feedback permits it;
- loss ratios below 2 percent are tolerated before a congestion decrease;
- a congestion epoch increases the sending period by 3 percent; and
- `SRTO_MAXBW` supplies a lower bound on the sending period and can be changed
  at runtime.

When no peer receiving-rate estimate is available, slow-start exit uses the
congestion window and RTT plus the control interval. Locally acknowledged
progress may raise a reported peer rate, but sparse ACK progress does not replace
this no-feedback fallback. Loss backoff and explicit bandwidth limits still
apply.

A current Small or Full ACK replaces the peer receive-window value with the
ACK's Available Buffer Size. This includes a zero-window stop and a later
reopen. Stale ACKs and Lite ACKs do not change that state. Full ACKs
additionally carry receiver-rate and RTT metrics.

NAK ranges select missing packets for retransmission and provide loss feedback
to FileCC. Retransmissions retain priority over new DATA and remain eligible
while new sends are stopped by peer flow control.

A positive `SRTO_LOSSMAXTTL` enables adaptive reorder tolerance when both peers
negotiate retransmission marking. Original packets arriving out of order can
increase the tolerance up to this bound; marked retransmissions cannot. The
initial tolerance and the default bound are zero, so initial gaps are reported
immediately. File/Stream and Control/Message use this capability without enabling
TSBPD, late-packet dropping, or periodic NAK reports.

## Acknowledgement cadence and close

File mode coalesces Full ACKs on the 10 ms control cadence and emits Lite ACKs
at 64-packet thresholds between Full ACKs. Reopening an advertised zero receive
window expedites a Full ACK; ordinary application reads do not bypass the
cadence.

On close, the runtime submits a pending cumulative ACK before SHUTDOWN. If
local UDP submission would block, it retries at 1 ms intervals within a shared
10 ms close-drain budget, including an ACK already queued by a timer poll.
The runtime becomes locally closed before this drain and releases its mutex
during retry pauses, allowing the channel's scheduler shard to continue serving
other connections. New sends, queued packet processing, and duplicate close
calls cannot extend the closing FIFO. The calling thread still performs the
bounded synchronous drain.
The budget uses the steady clock, independently of the protocol clock. A
permanent send error or exhausted budget ends the attempt; SHUTDOWN is not
submitted ahead of an unsent final ACK. This is a bounded local-send attempt,
not a guarantee of delivery over UDP or a replacement for application-level
transfer completion and sender linger.

## Retransmission timeout and recovery

The sender uses the SRT retransmission timeout equation:

```text
RTO = count * (SRTT + 4 * RTTVar + 2 * SYN) + SYN
SYN = 10 ms
```

The first successfully sent DATA packet arms the timer. A current cumulative
ACK resets the timeout count to one, a Full ACK supplies the peer SRTT and
RTTVar estimate, and an empty flight disarms the timer.

On expiry, FileCC's LATEREXMIT policy queues all sent, unacknowledged packets
when no NAK-selected retransmission is already pending. The queue is bounded
by the preallocated send ring and deduplicates packet identities. A NAK instead
schedules its specific missing ranges as soon as they are known.

File mode advertises REXMITFLG and sets the DATA retransmission bit on
retransmitted packets. The receiver uses the negotiated capability together
with packet identity and sequence state. Recovery and cumulative ACK processing remain wrap-safe
across the 31-bit sequence boundary.

## Public file-helper API

Receive destinations may be regular files, new files, or POSIX character
devices. Final symlinks and
Windows reparse points are rejected. Applications must authorize parent
directories and their resolution. The helper retains one file handle across
network waits; a rename after opening cannot redirect truncation or writes.
Character devices retain their existing write semantics: no truncation is
attempted, and write failures after payload arrival notify the sender with
`PEERERROR`. Initial open failures return `SRT_EWRPERM` immediately.

The compatible API exports `srt_sendfile` and `srt_recvfile`. Both helpers:

- transfer through the continuous Stream API;
- use caller-selected block sizes independently of SRT packetization;
- advance the supplied file offset only by successfully transferred bytes;
- use one reusable application buffer per call; and
- remain blocking for the duration of the helper call, independently of
  `SRTO_SNDSYN` and `SRTO_RCVSYN`.

`srt_sendfile` accepts `size=-1` to send from the supplied offset to the end of
the file. Applications that require cancellation, event-loop integration, or
custom storage should implement a partial-I/O loop with the Stream send and
receive APIs instead of using the blocking helpers.

For `srt_recvfile`, a positive offset overwrites only the received range and
preserves the existing prefix and suffix. Offset zero replaces the file only
once the first payload arrives. Invalid socket/mode/offset arguments and failure
before payload delivery leave an existing file unchanged. A missing destination
may be created empty while waiting. File access requires read/write permission.
Later failures can leave partial writes; use a temporary file and application
level replacement when transactional storage is required.

## EOF, shutdown, and linger

Receiving peer SHUTDOWN does not discard already buffered stream bytes. Reads
continue until that buffer is empty; the next receive returns zero to report
EOF. When `srt_recvfile` reaches clean EOF after writing fewer bytes than
requested, Robotweax returns the bytes written. Haivision SRT 1.5.7 returns
zero in that case. Both advance `offset` by the bytes written. For example,
if the peer sends four bytes before shutdown and the application requests
eight, Robotweax returns `4`, Haivision returns `0`, and `offset` advances by
`4` in both libraries.

`SRTO_LINGER` uses the public `struct linger` ABI. Its defaults are:

- Live mode: disabled, zero seconds; and
- File mode: enabled, 180 seconds.

With synchronous sending, close waits until cumulative acknowledgement drains
the send buffer or the configured linger deadline expires. With
`SRTO_SNDSYN=false`, close may return while the socket is `SRTS_CLOSING`.
Robotweax retains the runtime through a shared deferred-close worker, then
sends SHUTDOWN and releases the channel when drain or timeout completes.
A terminal connection releases its retained ownership without waiting for
unacknowledged data. Process-wide admission permits at most 256 deferred sockets
and 256 MiB of combined configured send/receive payload capacity. This byte
charge is a buffer budget, not a process-memory measurement; the socket count
also bounds metadata and crypto owners. When either budget is exhausted, close
falls back to immediate teardown, so outstanding data may be abandoned. These
limits do not change synchronous linger or the public ABI.

## PEERERROR

If a receiving file transfer fails after it has begun, the receiver sends SRT
control type 8 with `SRT_EFILE` in the type-specific header field and exactly
one four-byte zero word (`00 00 00 00`) as its CIF. Empty, nonzero, or
differently sized CIFs are invalid; see the
[PEERERROR wire contract](protocol-edge-cases.md#peererror).

On receipt, Robotweax:

- wakes blocked Stream and file sends;
- reports `SRT_EPEERERR` from the next affected sending call;
- consumes that notification once; and
- leaves the connection established.

The application therefore owns recovery policy. If the failed sending call did
not accept its payload, retry or abort that payload explicitly. A malformed
type-8 control packet is ignored: it neither publishes PEERERROR nor refreshes
the peer-idle timer.

## Encryption

File mode supports the normal AES-CTR protection profiles with 16-, 24-, or
32-byte keys. Key rotation preserves reliable byte-stream ordering, and a
retransmission reuses the original immutable ciphertext and key selector.

The released AES-GCM extension is available only when Robotweax is built with
the historically named `ENABLE_AEAD_API_PREVIEW` option and both peers
negotiate the extension. For a 1,500-byte MSS, the maximum GCM application
payload is 1,440 bytes over IPv4 and 1,420 bytes over IPv6. The authentication
tag is transport overhead and is not counted as application payload.

GCM authentication completes before plaintext enters the receive stream. An
authentication failure cannot expose partial plaintext. Wrong passphrases are
rejected during handshake before DATA transfer.

GCM with File mode and FEC is an invalid combination. Robotweax-to-Robotweax
GCM File transfers are supported for Caller/Listener and Rendezvous; broader
cross-implementation GCM File interoperability is not claimed unless the peer
implements the same extension.

See [Encryption, key management, and AES-GCM](encryption.md) for negotiation,
wire format, rotation, and configuration details.

## Operational limits

- Stream mode provides ordered bytes, not message boundaries or TSBPD release
  timing.
- Positive short reads and writes are part of the API contract; callers must
  handle them correctly.
- `srt_sendfile` and `srt_recvfile` are blocking convenience helpers.
- FileCC adapts to transport feedback, but achievable throughput and recovery
  time still depend on RTT, bandwidth-delay product, buffer sizes, loss, and
  `SRTO_MAXBW`.
- PEERERROR is a one-shot application notification and does not automatically
  terminate the socket.
- An in-window peer `DROPREQ` for unreceived bytes intentionally breaks a
  File/Stream connection to preserve byte-stream integrity rather than skipping
  missing bytes.
- File-mode linger can keep close work active until acknowledgement drain or
  the configured deadline.
- AES-GCM requires explicit build and peer negotiation and cannot be combined
  with FEC in File mode.

## Rollover interoperability tests

The File and encrypted File rollover scenarios use a static, test-enabled
`robotweax_srt_interop_peer` (`BUILD_SHARED_LIBS=OFF` and
`ROBOTWEAX_SRT_BUILD_TESTS=ON`). Its private executable-only fixture sets the
fresh socket's initial sequence number near the 31-bit wrap boundary when
`--minimum-isn` is requested. Each scenario uses one creation attempt, so
coverage does not depend on randomly drawing a suitable sequence number.

The two long native rollover fault profiles cap bandwidth at 2,000,000 bytes/s
to leave processing headroom for the userspace relay on shared CI hosts. Their
17,500-packet flights, post-wrap loss targets, byte-identical payload checks,
and causal NAK/RTO recovery requirements remain unchanged.

The fixture is not linked into the library and adds no public API. Normal
socket creation continues to use random initial sequence numbers. Shared or
test-disabled Robotweax peers reject `--minimum-isn` explicitly; their other
interop operations remain available.


### NAK-specific rendezvous qualification

The Robotweax-sender rendezvous NAK cases inject a bounded loss window for each
selected missing packet. Premature retries of that packet are dropped until the
relay forwards the reference receiver's matching NAK. Each suppressed retry is
recorded, with a hard limit of 16; unrelated NAKs do not open the window. The
relay does not synthesize feedback. Delivery must still be byte-identical, with
matching retransmission identity and ciphertext, and a matching NAK before the
successful repair. Absence of that report fails qualification.

This establishes the intended receiver-loss-report precondition. Having later
packets in the same application write does not itself establish that precondition:
congestion control and a flight-wide timeout can retry the missing packet before
later DATA exposes its gap. Separate single-drop causal and flight-tail RTO cases
retain their original loss policy and recovery checks.
