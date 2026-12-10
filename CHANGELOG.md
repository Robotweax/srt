# Changelog

All notable project changes are recorded in this file. Robotweax Transport uses
semantic project versions independently from the compatible Haivision SRT API
version returned by `srt_getversion()`.

## Unreleased

- Live: the TSBPD drift tracer discards a backlog window when both its full
  span and its latter half show compressed arrivals. A discarded window breaks
  the sequence of evidence for the next correction. After a receiver stall
  longer than two windows, about 7 s at 2.2 ms packet spacing or 1 s at
  20 Mb/s, every sample of those windows is late. Version 0.4.0 could move the
  delivery clock by up to 5 ms and back.
  Relays forwarding `srctime` passed that on.

## 0.4.0 — Haivision 1.5.7 alignment, path MTU and transport fixes

- The shared-library ABI moves to 0.4 because several API results changed to
  match Haivision SRT 1.5.7. Rebuild applications and dependencies. The
  exported symbols are unchanged from 0.3.7. See the
  [release notes](docs/release-notes-0.4.0.md) for the migration checks.
- Breaking behavior:
  - `srt_connect_callback` no longer reports a successful non-blocking connect
    or a local close, and a closed socket reports `SRT_EPOLL_ERR` once instead
    of on every wait.
  - Deferred initial send key ([#575](https://github.com/Robotweax/transport/pull/575)):
    an encrypted socket that has not queued outbound DATA reports
    `SRTO_SNDKMSTATE == SRT_KM_S_SECURING` until its first send (unless
    `SRTO_SENDER=1`, session authentication, peer authentication, or a shared
    multicast transmit schedule is active; `SRTO_SENDER` set on a listener is
    inherited by accepted sockets). Applications checking encryption readiness
    before sending must require `SRTO_RCVKMSTATE == SRT_KM_S_SECURED` and accept
    `SRT_KM_S_SECURED` or `SRT_KM_S_SECURING` for `SRTO_SNDKMSTATE` (queued DATA
    is held until the peer confirms the send key, with no plaintext fallback),
    or set `SRTO_SENDER=1` on both endpoints.
  - Windows CMake target macros ([#494](https://github.com/Robotweax/transport/pull/494)):
    the installed `RobotweaxSRT::srt` CMake target no longer exports `NOMINMAX`
    or `WIN32_LEAN_AND_MEAN` to consumers. `<srt/srt.h>` still defines both if
    included before `<winsock2.h>` / `<windows.h>`; Windows consumers that
    include Windows headers earlier must define `NOMINMAX` and
    `WIN32_LEAN_AND_MEAN` themselves.
- Add `SRTO_ROBOTWEAX_DONTFRAG`, `SRTO_ROBOTWEAX_PMTU_STATS` and RTP framing
  in the UDP bridge. Rendezvous cookies are now keyed by a random secret.
- Group Authentication (AG1) and hybrid control remain experimental and off by
  default.

- Handshake ([#599](https://github.com/Robotweax/srt/pull/599)): the public
  listener drops an HSv5 `CONCLUSION` request with socket ID 0. A caller reports
  `SRT_REJ_ROGUE` for a zero-ID response. A listener replays its stored
  `CONCLUSION` response only when the
  repeated request also carries the initial sequence number of the admitted
  connection; a request on that route that does not match is dropped and does
  not start a second admission.
- AG1 live members (private): a receiving member no longer ends before the
  tail of its stream arrives. It started its end as soon as DATA at the last
  key lifetime position authenticated, even when that packet lay beyond the
  receive window and was not stored; with nothing buffered the member then
  ended at once and lost the packets still in flight up to the limit. The
  end now starts once the receive window has taken that packet or the
  receive cursor has moved past it.
- AG1 live members (private): a member committed after a long pending phase
  is no longer shut down as idle. Peer packets before the commit are dropped
  unread and did not count as activity, so a pending phase longer than the
  peer idle expiry (at least 5.1 s) made the first poll after the commit send
  SHUTDOWN. The idle clock now starts at the commit.
- Experimental hybrid control: membership snapshots report `exhausted`
  immediately when a membership is lost after its recovery budget is spent.
  Initial join expiry is measured from the first pump.
- Experimental hybrid control: automatic return from unicast to multicast
  keeps multicast coverage for the overlap boundary after the exact-copy
  cache advances. Recording starts when the native service accepts the
  authenticated overlap reply, before the receiver bridge drains it. The
  bridge still confirms the matching overlap revision before using the proof.
- Experimental hybrid control: the event queue retains the latest valid peer
  report and coalesces retries of requests still waiting in the queue. Return
  retries carrying the same proof can coalesce across serials. This leaves
  room for other control events when the peer reports or retries quickly.
- FEC: when the receiver rejects a source or reconstructed packet and the
  connection remains open, it continues processing the other reconstructions.
  With `arq:onreq`, the receiver can request retransmission of the rejected
  packet and of losses the decoder reports as irrecoverable. With
  `arq:never`, the receiver still suppresses retransmission requests.
- Experimental UDP segmentation (`UDP_SEGMENT`): a segmentation refusal
  pauses segmented sends to the affected destination for 60 seconds. For
  `EMSGSIZE` and `EINVAL`, smaller segments can still use segmentation.
  Other destinations on the same socket retain segmentation, and transient
  failures such as `ENETUNREACH` leave the cooldown unchanged.
- Close: after the final ACK, SHUTDOWN is sent straight to the socket, as in
  Haivision SRT. Close drops queued DATA before sending either control. If
  the UDP send buffer is full, close retries SHUTDOWN for up to 10 ms when
  running off the scheduler shard. If the executor cannot accept a
  shard-initiated close, the shard attempts each control once. SHUTDOWN
  still requires any pending final ACK to reach UDP first.
- Coordinated multicast: the coordinator snapshot adds one
  `retired_completions` count per member that retires an expired or
  retry-exhausted original. `abandoned_completions` includes failed member
  completions and pending member completions discarded at coordinator close.
- pkg-config: a static build's `robotweax-srt.pc` now lists the C++ runtime
  (for example `-lstdc++` or `-lc++`) in `Libs.private`, so a C program can
  link the static library with `pkg-config --static --libs robotweax-srt`
  and the C compiler. Before, the link failed with undefined C++ symbols.
- Haivision SRT 1.5.7 alignment for three API results:
  - `srt_sendmsg2` rejects a non-zero `srctime` earlier than the start time
    that `srt_connection_time` reports with `SRT_EINVALMSGAPI`. Bonding
    groups reject values before their first connected transport opened with
    `SRT_ECONNLOST` and keep established members available.
  - `srt_epoll_wait` returns the number of all ready events, also those that
    did not fit the output arrays; the arrays still receive at most their
    capacity, and events that did not fit keep their edge for the next wait.
  - `srt_epoll_add_usock` and `srt_epoll_update_usock` fail with
    `SRT_EINVSOCK` for a socket that is already closed. A socket closed after
    it was added still reports `SRT_EPOLL_ERR`. A requested direction that
    was truncated can receive the error on a later wait.
- Document that the Live drift tracer deliberately omits Haivision's RTT term
  ([live timing](docs/live-timing.md#tsbpd-negotiation-and-origin),
  [limitations](docs/limitations.md#live-drift-correction)).
- Haivision SRT 1.5.7 alignment: `srt_listen` on a socket that is already
  listening now replaces its backlog and returns 0, instead of failing with
  `SRT_EDUPLISTEN`; a larger backlog takes effect for new connections, a
  smaller one keeps connections already waiting for `srt_accept`. On a broken
  or closing socket it now fails with `SRT_ESCLOSED`. With Live congestion
  control and `SRTO_TSBPDMODE=0`, `srt_sendmsg` now rejects a message larger
  than the LiveCC payload limit with `SRT_EINVALMSGAPI`, as it already did
  with TSBPD on. The limit follows the selected congestion controller.
  On a point-to-point socket, `SRTO_PAYLOADSIZE=0` uses the negotiated packet
  payload budget.
- Live ([#585](https://github.com/Robotweax/srt/pull/585)): the TSBPD drift
  tracer no longer corrects clock drift that is not there. It averaged arrival samples that include the receive path's dispatch
  delay, so on one host every connection moved its delivery clock by about
  0.15 to 0.85 ms some 1000 packets in, and a receiver stall of a few seconds
  moved it by up to 5 ms. Relays forwarding `srctime` passed each move on.
  The tracer now uses each window's lower envelope, learns its reference from
  two startup windows, and requires two windows to confirm a rise. It ignores
  changes up to 250 µs and omits the RTT term, which a stall can inflate for
  seconds. Real drift and lasting path changes are still corrected within
  the existing 5 ms per window and 1000 ppm bounds.
- **Breaking change — `srt_connect_callback` contract aligned with Haivision SRT
  1.5.7 ([#551](https://github.com/Robotweax/srt/pull/551)):** the callback now
  fires only on asynchronous connection setup failure and when an established
  connection breaks (`SRT_ECONNLOST`), and no longer fires on non-blocking
  connect `SRT_SUCCESS` or local `srt_close` cancellation. Applications that
  previously awaited non-blocking connect completion through
  `srt_connect_callback` should watch for `SRT_EPOLL_OUT | SRT_EPOLL_ERR` and
  use `srt_getsockstate` to confirm `SRTS_CONNECTED` before proceeding. A failed
  connection can also report `SRT_EPOLL_OUT`.
  `srt_connect_callback` can now also be installed, replaced or cleared on a
  socket that is connecting or connected, as in Haivision SRT 1.5.7; before,
  only an unconnected socket was accepted
  ([#580](https://github.com/Robotweax/srt/pull/580)).
- **Security — Rendezvous cookies
  ([#578](https://github.com/Robotweax/srt/pull/578)):** Rendezvous handshake
  cookies are now SipHash-2-4 keyed by a fresh CSPRNG secret, like listener
  cookies, instead of an unkeyed hash of the endpoints, socket ID and minute.
  An attacker could previously predict them from public values. If the random
  source fails, a Rendezvous `srt_connect` now fails with `SRT_ESYSOBJ`. The
  wire format is unchanged.
- Epoll ([#580](https://github.com/Robotweax/srt/pull/580)): fix a race in
  which `SRT_EPOLL_ET` could lose an edge when another thread drained and
  refilled a socket during the readiness refresh. An external `srt_close`
  now also waits while a connect or break callback that has already closed its
  own socket is still running.
- Live `SRTO_LINGER` close ([#579](https://github.com/Robotweax/srt/pull/579)):
  with linger enabled, close now also waits for the peer's TSBPD delivery
  window after the final ACK, still capped by the linger time. Finite transfers
  to a Haivision receiver (FFmpeg `linger=2`, TSDuck `--linger 2`) previously
  lost their last `SRTO_LATENCY` milliseconds. The Live default (linger off)
  still closes immediately.
- Live with `SRTO_TSBPDMODE=0`
  ([#576](https://github.com/Robotweax/srt/pull/576)): the socket still
  announces that it sends with TSBPD timestamps and only stops requesting
  TSBPD on receive, as Haivision SRT does. Before, a peer that wanted TSBPD
  (for example a player connecting to an SRS server with `tsbpdmode off`)
  negotiated it off.
- Encryption ([#575](https://github.com/Robotweax/srt/pull/575)): an encrypted
  socket that only receives no longer sends its own directional KMREQ right
  after the handshake. It is sent when the application first queues data or
  sets `SRTO_SENDER=1`. Receive-only endpoints with gosrt peers no longer
  receive an unsolicited key exchange, and they stop polling every 1 ms for it.
  Until then such a socket reports `SRTO_SNDKMSTATE` as `SRT_KM_S_SECURING`.
- Backup groups ([#574](https://github.com/Robotweax/srt/pull/574)): a
  replacement member that joins after the only active link failed now starts
  at the oldest unacknowledged message still held for replay, not at the next
  new sequence, so messages sent during the outage are replayed instead of
  dropped. Messages already evicted from the 8,192-message replay buffer still
  cannot be replayed.
- Live sender and multicast recovery
  ([#581](https://github.com/Robotweax/srt/pull/581)): a standard Live sender
  whose ring fills with expired `msgttl` or retired multicast entries now
  compacts them and acknowledges an immediate DROPREQ, so it keeps making
  progress as Haivision SRT does. Coordinated multicast prefix recovery and
  Hybrid return skip originals that were never sent. KMREQ, KMRSP, FEC control
  and late CONCLUSION packets now keep the TSBPD wrap epoch current.
  `SRTO_PACKETFILTER` now rejects an out-of-range FEC geometry when only `cols`
  or only `rows` is given (for example `fec,cols:200`) with `SRT_EINVPARAM`,
  at `srt_setsockflag` time. Fix a loss-list case in which removals across
  several sequence cycles could drop a later entry early. `docs/statistics.md`
  now states that `byteAvailSndBuf` is the instantaneous free capacity.
- Statistics ([#577](https://github.com/Robotweax/srt/pull/577)):
  `pktRcvRetrans` no longer counts received FEC parity packets that carry the
  retransmission flag (as gosrt sends them); only retransmitted media packets
  are counted.
- Don't-Fragment and path MTU
  ([#572](https://github.com/Robotweax/srt/pull/572)):
  `SRTO_ROBOTWEAX_DONTFRAG=1` now works on IPv6 sockets on macOS and iOS and
  sets both IPv4 and IPv6 Don't-Fragment on Windows dual-stack sockets. A
  socket adopted with `srt_bind_acquire` reports its real Don't-Fragment state.
  Multicast listeners apply Don't-Fragment to their transmit channel, and
  `EMSGSIZE` on multicast egress is treated as a dropped oversize datagram,
  recorded in `SRTO_ROBOTWEAX_PMTU_STATS`, without breaking the connection or
  detaching group members.
- Hybrid multicast ([#582](https://github.com/Robotweax/srt/pull/582)): a
  dual-stack caller (`[::]`) can now attach to an IPv4 multicast listener;
  IPv4-mapped peer addresses are normalised. Startup options with a poll
  interval not shorter than the detector sample gap are rejected. Unencrypted
  in-place passthrough no longer copies over itself, and Mbed TLS reports
  too-short key-wrap input with the same error as the other providers.
- Path MTU / Don't-Fragment options and RTP-over-SRT tooling
  ([#562](https://github.com/Robotweax/srt/pull/562)): add
  `SRTO_ROBOTWEAX_DONTFRAG` (`0x01000024`), read-only `SRTO_ROBOTWEAX_PMTU_STATS`
  (`0x01000025`) returning `ROBOTWEAX_SRT_PMTU_STATS_V1`,
  RTP validation in `robotweax_srt_udp_bridge` with `--payload-format rtp`
  (RFC 3550 and RFC 2250 MPEG-TS framing), and the
  [RTP-over-SRT guide](docs/rtp-over-srt.md).
- Hot-path, sharded-registry, and coordinated-multicast optimizations
  ([#535](https://github.com/Robotweax/srt/pull/535),
  [#547](https://github.com/Robotweax/srt/pull/547),
  [#552](https://github.com/Robotweax/srt/pull/552),
  [#559](https://github.com/Robotweax/srt/pull/559),
  [#563](https://github.com/Robotweax/srt/pull/563),
  [#565](https://github.com/Robotweax/srt/pull/565),
  [#567](https://github.com/Robotweax/srt/pull/567)): shard `SocketRegistry`
  into 32 lock stripes with atomic cross-shard `srt_cleanup` detachment, pair
  `ReadinessWatch` registration and `ReadinessSignal::notify` with `seq_cst`
  fences, preserve loss-list ranges across 31-bit sequence cycles, preserve
  inline entries when `GroupIoSnapshotBuffer` spills to heap, and reuse the
  lowest idle `GroupPacketEncoder` slot while zeroizing unencrypted staging
  bytes after `commit()`.
- Session authentication ([#540](https://github.com/Robotweax/srt/pull/540)):
  fix wrong HMAC-SHA256 tags with early OpenSSL 3.0 releases (3.0.2, as shipped
  by Ubuntu 22.04). The reusable keyed HMAC context added by the hot-path
  optimizations is restarted with a null key, which those releases accept
  without restarting the HMAC; every tag after the first was wrong, so
  authenticated FEC parity and ACP1 control packets were refused. The OpenSSL
  backend now probes this once and uses the one-shot HMAC where the restart does
  not work.
- Epoll: a closed socket or group no longer reports `SRT_EPOLL_ERR` on every
  wait for ever. Its subscription reports the error once, if it watches for
  errors, and is then removed, close to Haivision SRT 1.5.7, which removes it
  at `srt_close`. Applications that relied on the repeated report, or on a
  closed handle keeping the set non-empty, must adapt.
- Add an experimental authenticated Backup group profile for synthetic testing
  on macOS and Linux. A listener can authenticate a CREATE or JOIN request
  and explicitly commit the member before it can deliver media. Group
  admission and all AG1 build options default to off. A member never refreshes
  its traffic keys: it ends cleanly, with a reported reason, after 2^24
  sequence numbers (about 2 h 27 min at 20 Mb/s). Members that joined together
  end together unless the application replaces them in time.
- Experimental peer authentication: replace the single pending listener setup
  slot with a bounded 64-entry concurrent pending table keyed by `(peer
  endpoint, caller socket ID)`, and add `SRTO_ROBOTWEAX_PEERAUTH_MAX_SETUP_PER_IP`
  (`0x01000023`, default 2, range 1..64) to bound concurrent pending setups per
  normalized source address.
- Erase `SocketOptions` passphrases from connected sockets once session/crypto
  state is established and harden constant-time comparison barriers.
- Experimental ACP1: require `SRTO_CRYPTOMODE=2` (`AES-GCM`) fail-closed, bind
  the canonical two-peer handshake transcript across versions 3–6, preserve
  FIFO control counter ordering on `EAGAIN`, refuse multicast dispatch groups
  and listeners, and add checksum-pinned ProVerif 2.05 CI verification.
- Session authentication: require the learned cookie in the caller CONCLUSION
  phase and ignore up to four unverified responses before failing with
  `SRT_REJ_BADSECRET`.
- Qualify long-horizon (`>= 36` rotations) KMREQ/KMRSP replay protection across
  `SESSIONAUTH`, experimental `ACP1`, and experimental `PEERAUTH`, and document
  the compatible `#112` bounded-history boundary.
- Epoll and listeners ([#495](https://github.com/Robotweax/srt/pull/495)):
  `srt_epoll_wait` no longer loses an edge-triggered event when its output
  arrays are too small. A listener whose work queue is full no longer stops
  delivering accepted connections. Group admission is rolled back when a
  member's setup ends before activation.
- Experimental peer authentication
  ([#496](https://github.com/Robotweax/srt/pull/496)): when a new setup
  arrives while its source is at the cap, the listener evicts the oldest unverified setup
  from that source with at least one second without peer progress. Listener
  retries do not reset this timer. Before the caller's proof the listener
  sends at most three times the bytes it received. A `PEERAUTH=OPTIONAL` listener can
  admit unauthenticated setups beside pending authenticated ones.
- Transport ([#497](https://github.com/Robotweax/srt/pull/497),
  [#527](https://github.com/Robotweax/srt/pull/527)): DATA packets with an empty
  payload are rejected. A receiver repeats its unacknowledged Full ACK whenever
  the sender's usable flow window may be spent, not only after an explicit
  zero-window advertisement. A File sender limited by its congestion window
  sleeps instead of polling. In File stream mode an in-window DROPREQ for
  missing data breaks the connection, because the stream cannot continue; see
  [File mode](docs/file-mode.md).
- Encryption ([#498](https://github.com/Robotweax/srt/pull/498)): an AES-GCM
  receiver no longer moves its replay position for a packet outside the
  receive window. A standby Backup member keeps its key position in step with
  the group. In experimental ACP1 Rendezvous, the Responder verifies the
  Initiator's `KMREQ` before committing to the session. Each role ignores up
  to four `CONCLUSION` packets that fail the covered handshake checks,
  including a wrong handshake extension type. A wire rejection can still end
  setup immediately ([#500](https://github.com/Robotweax/srt/pull/500)).
- File message mode: when a peer DROPREQ starts in the middle of an incomplete
  message, the receiver also discards that message's earlier fragments so
  they cannot block delivery. Completed messages remain deliverable
  ([#501](https://github.com/Robotweax/srt/pull/501)).
- A listener-side connection ignores setup packets that would undo its state.
  One unauthenticated rejection packet could end an established connection
  ([#502](https://github.com/Robotweax/srt/pull/502)).
- File mode: after a loss, the congestion controller ends its decrease
  period at the last packet sent, not at the last packet queued. With a deep
  send queue, later losses had stopped reducing the rate
  ([#503](https://github.com/Robotweax/srt/pull/503)).
- Long loss lists are split across NAK packets so that each packet, including
  the headers for the peer's address family, fits within the negotiated MSS
  ([#504](https://github.com/Robotweax/srt/pull/504)).
- Timestamp-based delivery: a DATA packet the receiver rejects as belated no
  longer moves the timestamp base, and keepalives keep the idle reference
  current when the drift tracer is off ([#505](https://github.com/Robotweax/srt/pull/505)).
- Packet filter (FEC) with AES-GCM: parity that arrives before the first
  source packet of its group is no longer turned away because the slot still
  holds an expired group ([#506](https://github.com/Robotweax/srt/pull/506)).
- Groups: the poll thread no longer spins on the CPU while a datagram waits
  for the group's send budget and a received message is still unread ([#508](https://github.com/Robotweax/srt/pull/508)).
- The idle SHUTDOWN notice no longer lowers a send budget that is already
  exhausted ([#518](https://github.com/Robotweax/srt/pull/518)).
- Groups: a blocking group send that `srt_close` on the group wakes fails
  with `SRT_ESCLOSED` ([#519](https://github.com/Robotweax/srt/pull/519)).
- A datagram the network stack refuses for its size (`EMSGSIZE`) counts as
  sent and lost instead of breaking the connection, as in Haivision SRT
  1.5.7. `EADDRNOTAVAIL` is retried like the other transient route errors.
  The multicast egress, monitoring and hybrid send paths are unchanged
  ([#521](https://github.com/Robotweax/srt/pull/521)).
- File stream mode: when a DROPREQ for missing data breaks the connection,
  the receiver makes one best-effort attempt to send SHUTDOWN. A peer that
  receives it can detect the break before its idle timeout ([#523](https://github.com/Robotweax/srt/pull/523)).
- Epoll, setup, and shared-library packaging
  ([#522](https://github.com/Robotweax/srt/pull/522),
  [#524](https://github.com/Robotweax/srt/pull/524),
  [#525](https://github.com/Robotweax/srt/pull/525),
  [#528](https://github.com/Robotweax/srt/pull/528),
  [#529](https://github.com/Robotweax/srt/pull/529)): match `1.5.7`
  `srt_epoll_wait` argument handling when an output array or count is omitted or
  negative; make `noexcept` setup candidate lists safe under allocation failure;
  avoid requiring transitive crypto CMake packages when consuming the shared
  library; preserve group I/O waiter deadlines across spurious wakes; and hold
  the receive lock across scheduled receive slices.
- Handshake negotiation and authenticated setup
  ([#542](https://github.com/Robotweax/srt/pull/542),
  [#548](https://github.com/Robotweax/srt/pull/548)): negotiate HSv5 listener
  `CONCLUSION` MSS as `min(local_mss, caller_mss)`, and preserve negotiated
  `CONCLUSION` parameters through authenticated `AGREEMENT` across
  `SESSIONAUTH`, experimental `ACP1`, and Rendezvous.
- Short message reads ([#550](https://github.com/Robotweax/srt/pull/550),
  [#573](https://github.com/Robotweax/srt/pull/573)): in File Message mode
  with TSBPD disabled, a short buffer receives the prefix that fits and consumes
  the entire message. LiveCC message receives and TSBPD-enabled message
  receives require a buffer at least as large as the configured maximum
  payload. Group receives use the selected member's limit, including for
  messages retained after that member closes.
  A buffer below the limit returns `SRT_EINVALMSGAPI` and leaves the message
  queued. Once the buffer meets the limit, an oversized message is truncated
  to the buffer and consumed.
- Reliability, timing, and statistics
  ([#541](https://github.com/Robotweax/srt/pull/541),
  [#543](https://github.com/Robotweax/srt/pull/543),
  [#545](https://github.com/Robotweax/srt/pull/545),
  [#546](https://github.com/Robotweax/srt/pull/546),
  [#549](https://github.com/Robotweax/srt/pull/549),
  [#553](https://github.com/Robotweax/srt/pull/553),
  [#558](https://github.com/Robotweax/srt/pull/558)): drive receiver periodic NAKs
  from local `SRTO_NAKREPORT` and sender fast-retransmit RTO from the peer flag;
  compact expired File Message tombstone prefixes and wake blocked senders across
  31-bit wrap; sample monotonic protocol packet time under
  `ConnectionRuntime::mutex_`; advance TSBPD wrap epochs on control-only
  arrivals without drift poisoning; enforce the `1.5.7` response-expiration
  floor on `SRTO_PEERIDLETIMEO` and guard zero peer-idle horizons during key
  rotation; and report `byteAvailSndBuf` from usable `send_buffer.available() *
  byteMSS`.
- Platform, crypto, groups, Hybrid, AG1, and release qualification
  ([#544](https://github.com/Robotweax/srt/pull/544),
  [#554](https://github.com/Robotweax/srt/pull/554),
  [#555](https://github.com/Robotweax/srt/pull/555),
  [#556](https://github.com/Robotweax/srt/pull/556),
  [#557](https://github.com/Robotweax/srt/pull/557),
  [#560](https://github.com/Robotweax/srt/pull/560),
  [#561](https://github.com/Robotweax/srt/pull/561),
  [#564](https://github.com/Robotweax/srt/pull/564),
  [#566](https://github.com/Robotweax/srt/pull/566),
  [#570](https://github.com/Robotweax/srt/pull/570),
  [#571](https://github.com/Robotweax/srt/pull/571)): treat recoverable Winsock
  UDP receive errors (`WSAECONNRESET`, `WSAENETRESET`) as transient on shared
  channels; reject inherited Mbed TLS DRBG state after `fork`; map
  `GroupPacketEncoder` allocation failures to `SRT_ENOBUF` and retire
  expired/retry-exhausted coordinated-multicast originals via `DROPREQ` without
  detaching healthy members; serialize concurrent `ag1::PreparedWatch::close()`,
  `hybrid::NativeService` cleanup, AG1 incumbent slot revalidation, and AG1
  runtime edge cases; verify tag-matched packaging source manifests; and add
  Win32 and native ARM64 Windows SDK consumer probes.

## 0.3.7 — Supported opt-ins and transport fixes

- Support [Windows x64 BCrypt](docs/windows-bcrypt.md) as an explicit build
  option. OpenSSL remains the default. [Qualification sign-off](https://github.com/Robotweax/srt/issues/450#issuecomment-7382249285).
- Recheck Backup responsiveness at the outstanding DATA deadline and acknowledge
  held Broadcast DATA when group retirement discards a gap.
- Complete the HSv5 handshake with gosrt in both roles. Encrypted connections
  confirm directional keys before sending DATA. A new pre-connect option
  supports Caller/Listener peers that use a shared handshake key in both
  directions. See the [security and interoperability limits](docs/encryption.md).
- Reduce receive-gap scanning work during sensor FEC repair while preserving
  the 20 ms window. ACP1 and NPD remain experimental. The
  [release notes](docs/release-notes-0.3.7.md) record the ACP1 replacement and
  terminal FEC loss observations. Group Authentication is deferred to v0.4.0.

- The default crypto provider is no longer destroyed when the process exits
  (on Mbed TLS its entropy and DRBG contexts are still retired at teardown so
  shared-library unloads do not leak). An application thread still inside SRT
  while `exit` ran could abort with "pure virtual method called", a case
  [#462](https://github.com/Robotweax/srt/pull/462) did not cover. Calls
  that reach the crypto backend after the backend's own exit cleanup remain
  unsupported: before `exit`, stop and join threads that can enter SRT, then
  release all startup references with `srt_cleanup`. See
  [API compatibility](docs/api-compatibility.md).
- A receiving member of a connection group with AES-CTR and key rotation no
  longer opens DATA with a retired key after its copies of one whole key
  generation arrived later than another member's. The receiver delivered
  bytes that were not the sender's payload in that case. AES-GCM was not
  affected. See
  [Encryption](docs/encryption.md).
- Experimental peer authentication: a listener waits for the caller's proof
  for half the connection timeout, between 1 and 3 seconds, and no longer for
  the whole connection timeout. A silent caller that names a pinned key now
  delays other admissions for that wait only. This is the first option of
  [#406](https://github.com/Robotweax/srt/issues/406); see
  [Listener cost and denial of service](docs/peer-authentication.md#listener-cost-and-denial-of-service).
- Support opt-in [remote implementation identity](docs/implementation-identity.md)
  for Robotweax-to-Robotweax HSv5 Caller/Listener and Rendezvous connections.
  Advertising defaults to off. Peers can disclose their name alone or include
  their product release for diagnostics.
- Promote [standby RTT monitoring](docs/standby-rtt-foundation.md) to supported
  opt-in status for Robotweax-to-Robotweax Backup Live Message Caller/Listener
  groups with TSBPD in both directions. Monitoring defaults to off.
- A group listener with a full accept queue now charges its admission budget
  before it looks up the proposed group, so a proposal for an unknown group
  costs a token like any other.

## 0.3.6 — Sparse Live pacing and listener setup

- Standalone, unfiltered Live sends count the SRT DATA header and any AES-GCM
  tag for each accepted packet when calculating automatic relative pacing.
  This corrects the bandwidth estimate for sparse, small payloads. ([#437](https://github.com/Robotweax/srt/pull/437))
- A listener now accepts a connection whose setup finished on another worker
  during dispatch. Previously a blocking `srt_accept` could wait indefinitely
  even after the caller connected. ([#439](https://github.com/Robotweax/srt/pull/439))
- Backup and Broadcast members include per-packet framing in automatic Live
  pacing estimates, including during group-history replay. Sequence alignment
  contributes no bytes to the estimate. ([#441](https://github.com/Robotweax/srt/pull/441))
- Each Broadcast member now bounds its cumulative ACK by DATA or a validated
  peer drop observed on that path. A faster member can advance group delivery
  without causing a lagging member to acknowledge unsent DATA. ([#442](https://github.com/Robotweax/srt/pull/442))
- Backup probes the standby only when outstanding DATA warrants a response.
  Idle intervals between acknowledged sends no longer trigger duplicate sends.
  After a silent outage, replay can wait until the next group send. ([#443](https://github.com/Robotweax/srt/pull/443))

## 0.3.5 — Mobile Timer Pacing and Transport Reliability

See the [release notes](docs/release-notes-0.3.5.md) for upgrade behavior and limits.

- Recheck a newly detected isolated one-packet gap on the next nonblocking UDP
  read within the same receive slice before sending its immediate NAK.
- Validate single-stream group options before opening endpoints. Accept empty
  FEC and congestion option values as resets.
- Avoid worker teardown when Windows terminates a process using the DLL.

- Android and iOS builds now use timer pacing by default: a sub-millisecond
  pacing deadline is a timer wait and the sender no longer spins, also when
  timers are coarse. On a Samsung Galaxy A56 this halved the sender's CPU time
  at 2 to 8 Mbit/s with the same or a higher delivered rate. Energy was not
  measured. `ROBOTWEAX_SRT_MOBILE_PACING=legacy` restores the previous policy.
  The former opt-in `ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_MOBILE_PACING` is
  deprecated and mapped to the new setting; the configure helper gains
  `--mobile-pacing` and ignores `--experimental-mobile-pacing`. Desktop builds
  are unchanged.
- Mobile timer pacing gains an experimental build-time setting,
  `ROBOTWEAX_SRT_MOBILE_PACING_COALESCE_MICROSECONDS` (0 to 10000, default 0).
  A non-zero quantum lets a Live pacing wait be served that late, so one
  wake-up sends several packets, and widens the pacing credit by the same
  amount. It is off by default and requires timer pacing; desktop builds are
  unchanged.
- The packet pacer carries the fraction of a microsecond left over from each
  packet interval instead of rounding every interval up. At packet periods of
  a few microseconds (multi-gigabit File transfer on loopback or fast links)
  the sent rate previously fell on the steps of whole microseconds, up to a
  third below the rate the congestion controller had set. A schedule that
  restarts after a pause still rounds its first interval up.
- The File rate controller lengthens the packet period by 3% on a loss
  decrease without rounding the result up to a whole microsecond. At periods
  of a few microseconds the rounding made one decrease a cut of up to a half.
  Periods of 100 us and more change by under 1%.
- On Linux and macOS a channel whose timer wake-ups arrive late (three in a
  row more than 1 ms late) serves sub-millisecond pacing deadlines by
  resubmitting, which keeps a worker busy, and probes the timer to find out
  when to stop. It now probes after 5 ms instead of 100 ms and returns to
  timer waits after 4 punctual probes instead of 16, so a brief stall costs
  about 20 ms of resubmission instead of at least 1.6 s. Probes that are still
  late, and episodes within a second of each other, double the spacing up to
  the previous 100 ms.

## 0.3.4 — Epoll Wake, Setup Hardening and Experimental Profiles

See the [release notes](docs/release-notes-0.3.4.md) for upgrade behavior and limits.

- Bound retained connection-group members, pending and connected together, by
  the build-time `ROBOTWEAX_SRT_MAX_GROUP_MEMBERS` (default 64). Validate setup
  input before cryptographic or metadata state changes and ignore unrelated
  setup packets, preserving Haivision induction-to-conclusion socket-ID changes
  and early rejections. File receive keeps one handle across waits and delayed
  truncation and rejects a final symbolic link or reparse point.
- Remove a pending group member from the group incarnation that accepted it
  when listener enrolment fails after a group was replaced; the row was
  previously left behind and counted against the member limit.
- Peer authentication options report `SRT_EINVOP` in every socket state in a
  build without the feature. Builds with it erase the expected confirmation
  tags after comparison. Experimental UDP batching clamps each received length
  to its slot and clears peer address storage before a batch.
- Schedule successful hybrid freshness refreshes from the confirmation origin
  instead of reply receipt, so delayed valid replies no longer let a confirmed
  policy expire between refreshes. Failed and denied operations keep their
  receipt-based backoff.
- A channel with buffered DATA and no datagram for 20 ms now waits for its
  earliest protocol deadline, capped at 10 ms, instead of polling every 2 ms.
  Denser traffic, a pending key exchange and due deadlines keep the 2 ms poll.
  Per-packet hot paths drop redundant zero-fills and a per-byte overlap test.
  `ROBOTWEAX_SRT_ENABLE_LTO` is a new opt-in build option.
- Add default-off experimental Linux UDP batching:
  `ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_UDP_BATCHING` uses `recvmmsg` and
  `sendmmsg`, and `ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_UDP_SEGMENTATION` adds
  `UDP_SEGMENT`. Selection is compile-time only; FEC, filter, group and
  experimental-controller connections keep the direct path. See the
  [UDP I/O backend draft](docs/udp-io-backends.md).
- Add `robotweax_srt_epoll_wake`, an additive extension that ends one wait on
  an epoll instance from another thread. The wake is sticky and coalescing, a
  wait with events still reports them first, and no descriptor or system-socket
  polling is involved. `ROBOTWEAX_SRT_EPOLL_WAKE_VERSION` marks headers that
  declare it. Existing calls behave as before for programs that never call it.
- Add default-off experimental pinned-key caller/listener authentication behind
  `ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_PEERAUTH`. OpenSSL P-256 identities,
  a passphrase and AES-GCM protect setup and traffic-key establishment; public
  connections remain unpublished until both traffic-key directions confirm.
  See the [draft contract and qualification evidence](docs/peer-authentication.md).
  Independent cryptographic review is pending; groups, rendezvous and additional
  P-256 backends are outside this first version.
- Peer authentication: check the claimed key identifier before any public-key
  work and stop revalidating pinned keys per attempt; drop unauthenticated
  flights on a pending listener child instead of ending it; erase the identity
  scalar from accepted and connected sockets.
- Peer authentication wire change: signatures are canonical low-S. Signers
  normalize `s` and verifiers reject the other encoding as an invalid
  signature, so both peers need this revision.
- Peer authentication: a caller reports an explicit listener rejection as
  `SRT_ECONNREJ` with the listener's reason instead of `SRT_ESECFAIL`, except
  for UNSECURE; P-256 operations no longer leave entries in the calling
  thread's OpenSSL error queue; the socket options moved to
  `0x0100001d`-`0x01000021`.
- Add default-OFF experimental MPEG-TS null packet deletion for individual Live
  Caller/Listener sockets, with strict negotiation, encrypted DATA/FEC support
  and private cumulative counters. See the [NPD contract](docs/null-packet-deletion.md)
  for provisional identifiers, validation evidence and remaining release scope.

## 0.3.3 — Hybrid Multicast and Transport Hardening

See the [release notes](docs/release-notes-0.3.3.md) for upgrade behavior and limits.

- Add opt-in independent-source and coordinated IPv4 multicast, bounded canonical
  history and aggregate wire budgets, explicit source recovery and receiver
  detachment reporting. Existing default multicast behavior remains separate.
- Add default-off authenticated hybrid startup, bounded automatic unicast fallback
  and multicast return, membership recovery, and exact overlap coverage. The
  multicast sample supports this through internal APIs in static enabled builds;
  live catch-up can discard unread media and reports discontinuity events.
- Hold a one-millisecond Windows timer period while the runtime scheduler exists;
  `ROBOTWEAX_SRT_WINDOWS_TIMER_PERIOD=OFF` leaves timer resolution to the host.
- Prevent overdue timers from starving listener-close work, apply multicast
  profiles at listen commit, and retire superseded routes only for their binding.
- Enforce hybrid soak source-directory provenance and split long native lifecycle
  cases into serial bounded test partitions without changing protocol assertions.

- A default (not coordinated) multicast dispatch sender with a positive group
  `SRTO_MAXBW` now limits the unicast repeats of all its members together to
  four times that rate. Previously only each member's own pacer applied, so a
  loss shared by N receivers could draw N times the repair traffic. Groups
  without a positive `SRTO_MAXBW` behave as before; the coordinated profile
  keeps its own aggregate budget. No wire-format or public ABI change. See
  [Connection groups](docs/connection-groups.md#multicast-dispatch-groups).
- Route delayed DATA that arrives after the KMREQ replacing its key selector by
  accepted sequence position instead of the receive frontier alone. A burst
  loss or delay longer than the pre-announcement window no longer decrypts
  retired-generation packets with the replacement key (wrong CTR plaintext,
  GCM authentication failure). Wire format and KM messages are unchanged.
- A retired receive key generation is no longer eligible once the receive
  frontier has advanced half the sequence space past its retirement, so an
  old packet is rejected after its sequence is reused. Where an entire
  companion generation was lost, AES-GCM verifies the tag against the
  generations the position rules still allow; AES-CTR applies a documented
  policy until a companion packet is accepted or the companion generation is
  retired.
- A failed authenticated open preserves the ciphertext and tag, including an
  overlapping destination buffer, erases only destination bytes outside them,
  and never publishes unauthenticated output. Direct `CryptoSession::open`
  callers now receive `invalid_payload_size` above the maximum DATA payload.

- The Linux readiness watcher copies each epoll payload before storing it.
  glibc packs `epoll_event` on x86-64, so the previous code bound a reference
  to a misaligned member, which is undefined behavior that Clang's sanitizer
  reports. No behavior change is known on x86-64; other architectures and the
  kqueue and Windows paths were not affected.

## 0.3.2 — Multicast and Recovery Stabilization

See the [release notes](docs/release-notes-0.3.2.md) for upgrade behavior and limits.

- Advance multicast group keys across receiver-free intervals, including sequence
  wrap; preserve retained keys and stream position when new key generation fails.
- Report an empty open multicast sender as writable, without receive or terminal
  error readiness; retain elected-transmitter backpressure.
- Partition bounded multicast and idle-readiness tests and preserve media-sample
  child logs on timeout. Add real-UDP ARQ-first tail-loss coverage with measured
  RTT, missing-feedback coverage and explicit option-off checks.
- Apply TSBPD drift correction only with valid measured RTT, distinguish missing
  IPv6 multicast host capability, and reserve listener accept capacity before
  provisional allocation, admission callbacks and setup.

- Add the opt-in, sender-local ARQ-first FEC parity policy
  (`SRTO_ROBOTWEAX_FECPOLICY`, default `ALWAYS`) and the sender tail loss
  probe (`SRTO_ROBOTWEAX_TAILPROBE`, default off). Both use the existing
  matrix FEC filter without changing its filter string, handshake, wire
  format or defaults. See [ARQ-first FEC and tail loss probes](docs/arq-first-fec.md)
  for configuration, cold-start behavior and validation scope. The Recovery,
  Message and UDP bridge demos expose ARQ-first FEC through `--arq-first`.

- Add a public-API multicast MPEG-TS application sample with a Listener
  sender, multiple Caller receivers, UDP encoder/player connections,
  optional recording, CTR/GCM group encryption, and live path statistics.
  Include exact two-receiver fan-out and live H.264/AAC decoder checks.

- Require the elected multicast transmitter to accept a message before
  suppressed members can commit the group send; preserve the sequence on
  backpressure and report transmitter readiness through epoll.
- Start multicast repair suppression only after local UDP acceptance, fall
  back to unicast after transient send failure, and allow repeated NAKs to
  recover a lost multicast repair without waiting for the tally window.
- Wake the owning control channel after multicast ingress so ACK and NAK
  timers progress while that receiver has no unicast traffic.
- Clarify that shared multicast traffic keys provide neither sender identity
  against other key holders nor cryptographic revocation on receiver leave.

- Add experimental multicast dispatch groups (`ROBOTWEAX_SRT_GTYPE_MULTICAST`,
  wire type 4): one Listener sender, any number of Caller receivers, control
  per receiver over unicast, payload once over UDP multicast. New options
  `SRTO_ROBOTWEAX_MULTICAST`, `SRTO_ROBOTWEAX_MCAST_GROUP`,
  `SRTO_ROBOTWEAX_MCAST_IFACE`, `SRTO_ROBOTWEAX_MCAST_TTL`; new handshake
  extension `multicast_dispatch` (`0x7f14`); `UdpSocket` multicast
  membership, interface, hop-limit and loopback primitives.
  Robotweax-to-Robotweax, Live Caller/Listener only; FEC is refused at
  admission. `SRT_GROUP_TYPE` keeps every v1.5.7 value and
  `SRT_GTYPE_E_END`.
- Encrypt multicast dispatch groups with one traffic key and salt per
  sender (`SharedTransmitKeySchedule`): members keep their own KM exchange
  and KEK, rotation is positional by group sequence, announcements leave
  immediately, and every dispatch DATA packet names the group as
  destination so AES-GCM headers match on the multicast copy and the unicast
  repeat. A dispatch receiver does not retain the HSv5 handshake key clone.
  Included in the completed 2026-11-04 Codex Security source review; shared-key
  trust and revocation limits remain explicit.
- Add `SRTO_ROBOTWEAX_MCAST_REXMIT_THRESHOLD`: once that many receivers ask
  for a repeat of one packet within a couple of round trips, a dispatch
  sender repeats it once on the multicast path; and read-only
  `SRTO_ROBOTWEAX_MCAST_STATS` (`ROBOTWEAX_SRT_MCAST_STATS_V1`) with the
  multicast-path counters on sender and receiver.

## 0.3.1 — Integrated Runtime and Resource Hardening

See the [release notes](docs/release-notes-0.3.1.md) for upgrade behavior and limits.

- Publish CONNECTED only after transport runtime installation for Caller,
  Rendezvous and accepted sockets; synchronize rejected-child metadata checks
  with retirement while requiring cleared metadata throughout (#360).
- Bound rejected-message lookup and sparse timestamp refresh; retain shared-channel
  progress. Bound asynchronous linger ownership and release terminal runtimes.
- Preserve receive-file destinations before payload delivery and bytes outside a
  positive-offset range; bound remote captures and fail on cleanup errors (#361).
- Serialize setup runtime construction with route promotion and validate epoll
  subscriptions before consuming readiness events.
- Reduce sparse payload-pool memory growth and expose library worker names for
  host attribution without a general CPU/RSS/throughput claim.
- Add contribution, recovery and device application samples; verify per-child
  session authentication during admission.
- Include default-off mobile timer pacing and an iPhone measurement harness;
  retain the documented experimental and device-qualification limits.
- Include the complete version-matched public documentation in Windows SDKs,
  verify signed-0.3.0 upgrades, and perform the protected independent rebuild
  once on the final release tag.

- Add `robotweax_srt_connect_group_acquire` for direct adoption of separately
  app-bound UDP sockets into group members, with per-descriptor ownership
  results and the existing endpoint ABI, scheduling and wire behavior.

- Add default-off compiled congestion-controller providers selected through
  `SRTO_CONGESTION`, with strict bilateral confirmation, bounded private state,
  core rate/window caps and terminal callback-failure handling. The initial
  profile is Live Message Caller/Listener with cleartext or AES-CTR; the bundled
  fixed-rate provider is a demonstration. Keep ACK and retransmission policy
  independent of rate-calculator lifetime. The provider interface is private
  and is not an installed plugin ABI.

- Add a separate default-off compiled packet-filter socket binding with strict
  bilateral selection, bounded repair credit/queues, shared pacing and core
  recovery validation. The initial profile supports individual cleartext Live
  Message Caller/Listener sockets. Keep logical/group/receiver contracts separate
  for future aggregation and multicast coordinators.
- Exclude recovered and retired sources from later physical loss reports while
  retaining genuinely unresolved holes, including sequence rollover and late
  original packets. Cache bounded receive-window classification so repeated
  horizons do not rescan settled slots.

- Add default-off, source-tree-only packet-filter contracts with independent
  logical/member sequence domains, path and receiver generations, optional
  feedback, protection contexts and bounded owner-provided storage. Validate
  whole callback batches and contain terminal provider failures without binding
  the interface to a group mode or changing transport behavior. These private
  contracts are not a public plugin ABI or an implemented aggregation/multicast
  runtime.

- Support per-member `SRTO_GROUPMINSTABLETIMEO` overrides through
  `srt_config_add` for caller Backup groups. Each path uses its own minimum
  for response expiry and candidate qualification; endpoints without an
  override inherit the group default. The accepted range remains 60–5000 ms.

## 0.3.0 — Crypto Providers and Admission Controls — 2026-10-14

Published as [v0.3.0](https://github.com/Robotweax/srt/releases/tag/v0.3.0). See the
[release notes](docs/release-notes-0.3.0.md) and
[acceptance process](docs/release-process-0.3.0.md).

- Add the Mbed TLS 3.6 crypto provider for the documented Linux/macOS profiles,
  with provider-isolated installed consumers and cross-backend qualification.
- Expose bounded peer handshake metadata during admission and connection setup.
- Harden callback-triggered cleanup, submitted-DATA ACK validation and bounded
  Sensor gap expiry; preserve listener setup completion and duplicate-admission
  replay during concurrent setup.
- Move the project and package version to 0.3.0 and the shared-library ABI line
  to 0.3. The public compatible SRT API remains 1.5.7. Consumers must rebuild
  when moving from ABI line 0.2; historical C export snapshots are preserved.

- SSH interoperability cleanup now terminates descendants that outlive their
  process-group leader, including descendants that ignore SIGTERM. Leader
  identities are retained until group retirement to prevent stale PGID reuse.

- Group handles now report `pktRetrans*`/`byteRetrans*` in `srt_bstats` and
  `srt_bistats`: the retransmissions of all members, including members that
  have closed. Other group fields are unchanged.
- Add `SRTO_ROBOTWEAX_PATHID_POLICY` and `SRTO_ROBOTWEAX_STANDBYRTT_POLICY`
  (int32: OFF, REQUIRED, IF_OFFERED). An IF_OFFERED listener negotiates each
  admission separately, so one port serves Robotweax peers with the extension
  and ordinary peers without it. Callers stay strict; the boolean `*_REQUIRED`
  options are unchanged and alias OFF/REQUIRED. No wire change.

- Fix spurious `SRT_REJ_GROUP` on group members that arrive on a second bonded
  listener after an earlier member was admitted before `srt_accept_bond`. A
  caller group whose only members bound to a mirror failed before connecting no
  longer rejects the replacement mirror.

- Add an unreviewed ACP1 prototype behind an explicit default-off build gate
  and strict bilateral socket opt-in. Authenticate runtime controls with
  direction-separated keys and bounded replay state; ordinary Caller/Listener
  sockets and cookie-bound Rendezvous. Existing wire/API defaults remain unchanged. Independent
  cryptographic review and the supported-profile decision remain outstanding.

- Add default-off experimental peer implementation identity, with bounded
  admission/connected snapshots and provisional CONFIG record 0x7f13. Labels
  are self-reported; compatibility version and capability negotiation are unchanged.

- Correct current wire/API documentation, option-reference bounds, group callback
  migration guidance and release framing; runtime and ABI behavior are unchanged.

## 0.2.9 — Group Recovery and Observability — 2026-10-13

Published as [v0.2.9](https://github.com/Robotweax/srt/releases/tag/v0.2.9).
See [release notes](docs/release-notes-0.2.9.md) and
[release acceptance](docs/release-process-0.2.9.md).

- Correct inactive Backup-member cursor resumption, inferior-probe cancellation,
  failed-probe progression and bounded idle-expired native-channel retirement.
- Expose accepted group type, application-read-independent receiver DATA activity,
  connection-local address snapshots and optional bilateral group path labels.
- Add separate versioned normal-RTT provenance and local Backup sender-authority
  observations without treating DATA counters as sender decisions.
- Add default-off bilateral Standby RTT monitoring and its versioned snapshot,
  with bounded service budgets and explicit lifecycle/capacity/age boundaries.
  Monitoring does not renew idle liveness, select paths or establish DATA health.
- Bound listener handshake handoff, permit explicit Linux reuseport listener
  adoption and pace asynchronous rejection completion; retain bounded app retries.
- Support same-backend Windows SDK upgrades, repair and safe inventory retirement;
  final installer/rebuild/signing evidence is recorded with the release.
- Freeze the additive 0.2.9 C export inventory, retain ABI line 0.2 and SRT API
  1.5.7, and preserve prior published snapshots. Rebuild source-tree C++ consumers.
- Preserve Live NAK/final-loss and complete File-recovery semantics. No new
  hold-down, reconnect, RTT-selection, callback-metadata or mbedTLS feature.

## 0.2.8 — Runtime, Recovery and Security Hardening — 2026-10-08

- Migration clarification: group-aware listen callbacks must set a nonzero
  `SRTO_ROBOTWEAX_GROUPDOMAIN` after authorization. Returning success alone
  rejects group members; ordinary callbacks are unchanged.

Published as [v0.2.8](https://github.com/Robotweax/srt/releases/tag/v0.2.8) from tag commit `09ceab3`; immutable package product source `8126e16`. See [release notes](docs/release-notes-0.2.8.md) for the supported profiles, qualification and remaining limits.

- Add explicitly selected Robotweax-only Control and Sensor transport profiles,
  with versioned peer admission and documented delivery/encryption boundaries.
- Add default-off session authentication version 2 for Caller/Listener key
  exchange, runtime key controls and FEC parity. Both peers must enable it;
  ordinary Haivision-compatible sessions retain their existing wire format.
  This does not authenticate all transport controls or close the compatible
  profile's long-horizon KMREQ replay limitation.
- Harden listener crypto admission, buffer-size conversion, FEC input validation,
  key direction/identity checks and handshake/profile validation. Bound NAK and
  deferred peer-drop work across service turns without reducing receive windows.
- Introduce bounded scheduler shards, sparse receive readiness and indexed setup
  routing; compact sender metadata while preserving packet/window capacities.
- Correct asynchronous connect failure diagnostics and Backup-group ACK handling,
  callback retirement ordering, source-idle liveness and short-outage progress.
- Harden test-fixture privacy, terminal output, immutable CI action references
  and Windows SDK input/signing separation, including independent installer
  reconstruction before signing.
- Keep the public C export inventory and ABI line 0.2; SRT API target remains
  1.5.7. Source-tree C++ consumers must rebuild against matching sources.


- Match the Haivision 1.5.7 Live policy for peers advertising periodic NAKs:
  delayed ACKs no longer trigger blind DATA probes. NAK-driven Live recovery
  remains enabled; complete finite transfers use File mode, whose timeout
  recovery and final-packet delivery contract are unchanged.

- Measure the sender too-late packet drop deadline from a packet's first
  transmission instead of the time it was queued, and never abandon packets
  that were not yet sent (except the unsent tail of an abandoned message).
  A paced backlog, for example after an application burst or with a low
  maximum bandwidth, is now delivered in order instead of being dropped at the
  sender, matching the observed Haivision 1.5.7 behavior.
- Keep Live DATA flowing when a key-rotation response is late: the sender may
  continue on the active key for at most one further refresh period before new
  DATA pauses, instead of pausing at the refresh boundary. Small refresh rates
  relative to rate × round-trip time no longer build a sender backlog that ages
  into too-late drops. Internal runtime statistics count the overrun positions
  and the remaining pause time.
- Add the default-off `ENABLE_MAXREXMITBW` build profile and `SRTO_MAXREXMITBW`
  sender option, with exact protected-packet accounting, immediate zero-limit
  suppression, per-member group templates and UDP-success-only budget commits.
  See the [option contract](docs/socket-options.md#optional-retransmission-bandwidth-limit).

## 0.2.7 — Recovery and Runtime Hardening — 2026-10-02

Published as [v0.2.7](https://github.com/Robotweax/srt/releases/tag/v0.2.7) from
tag commit `1f9cc7c`; the immutable package product source is `f254dd2`.
See [release notes](docs/release-notes-0.2.7.md) for the compatibility contract,
qualification evidence and remaining limits.

- Correct Live/File loss reporting, FEC window admission, directional packet
  drops, ACK cadence, timing origins and transient UDP recovery.
- Harden key-rotation transitions, optional-encryption state, receive-key
  identity/history and bounded KM work/retry budgets. Long-horizon control
  replay remains unresolved; this is not complete replay protection.
- Correct Broadcast/Backup member options, late joins, backpressure, state
  snapshots and logical readiness. Retain complete locally received unread
  messages when an old member is explicitly closed, within documented bounds.
- Correct edge-trigger rearming, receive deadlines, close/drain ordering,
  callback reentry and fork-owned teardown; bound closed-handle history.
- Improve readiness invalidation and group member bookkeeping; add targeted
  pacing, host and group-throughput qualification without general speed claims.
- Preserve C ABI line 0.2, compatible SRT API 1.5.7 and default crypto policy.
  Rebuild direct source-tree C++ consumers with matching headers and library.

## 0.2.6 — Performance Optimization — 2026-09-26

Published as [v0.2.6](https://github.com/Robotweax/srt/releases/tag/v0.2.6) from tag commit `50cba37`; the product
code is identical to the qualified source `7ecb60e`. See the
[release notes](docs/release-notes-0.2.6.md) for compatibility and evidence limits.

- Avoid repeated send-buffer prefix scans and quadratic receive-loss retirement.
- Retry transient UDP backpressure without premature pacing/send commits.
- Bound channel work, rotate connection visits and preserve continuation deadlines.
- Use shared idle readiness, coalesced receive-release notifications and targeted
  epoll updates; avoid unnecessary receive continuations after UDP input drains.
- Reuse payload storage without shrinking configured packet capacity.
- Reuse connect-callback workers and join retired workers outside the runtime
  generation lock to preserve reentrant TLS cleanup.
- Correct channel-affinity allocation on redundant starts and remove a redundant
  timer-cancellation signal without claiming a measured CPU benefit for it.
- Correct positive Live MAXBW handling; strengthen File/group test interpretation
  and benchmark deadline enforcement with opt-in progress diagnostics.
- Keep the public C export inventory and ABI line 0.2; retain SRT API target 1.5.7.
  Rebuild direct source-tree C++ consumers with matching headers and library.

## 0.2.5 — Ecosystem Support — 2026-09-23

Published as [v0.2.5](https://github.com/Robotweax/srt/releases/tag/v0.2.5).
See [release notes](docs/release-notes-0.2.5.md) and the
[qualified ecosystem matrix](docs/compatibility.md#ecosystem-build-profiles).

- Add Windows x64 and Apple Silicon OBS Qt desktop qualification with encrypted
  media input/output, automatic reconnect and isolated profile/provider checks.
- Keep the optional Windows OBS portable preview strictly user-invoked; no OBS
  binary is created or distributed by CI or by the SRT SDK release pipeline.
- Reject mismatched integration source pins and require identified, clean
  Robotweax sources for the optional Windows preview.
- Preserve already acknowledged receiver data when delayed NAKs arrive; keep
  DROPREQ retries for abandoned, unacknowledged packets.
- Add opt-in Linux sender-drop diagnostics with causal trace validation and
  binary provenance checks. A sender-drop counter is not proof of receiver loss.
- Read back effective UDP buffer capacities and bound fallback searches when
  the OS rejects the requested size; retain strict rejection of invalid inputs.
- Correct Lite-ACK receive-window credit and avoid empty-receive-buffer scans.
  Remove the unqualified one-shot paced-poll skip; no new throughput guarantee.
- Preserve CI coverage for renamed sources and new fuzz targets and extend
  fixed-size diagnostic harness coverage.
- Add Azure Artifact Signing and signature checks for both Windows SDK variants.
  Existing v0.2.4 assets remain unsigned and unchanged.
- Reserve the UDP bridge input port before SRT connection setup to prevent an
  ephemeral-port collision, discarding queued input before starting the relay.
- Prepare the unchanged public C export inventory for 0.2.5; ABI line remains
  0.2 and the compatible SRT API remains 1.5.7. Rebuild direct C++ consumers.

- Added an Apple Silicon OBS module build and required macOS CI qualification
  for encrypted native SRT output and FFmpeg media input against an independent
  reference peer. CI retains text diagnostics only, not an OBS package.

- Added a pinned Windows x64 OBS module profile using one shared Robotweax
  compatibility DLL for native SRT output and FFmpeg media input, with a
  separate reference provider, real MPEG-TS/A/V checks and a required CI gate.

- Added OBS desktop automatic-reconnect regression checks and an opt-in
  decoded-media soak with resident-memory evidence. The pinned desktop build
  applies a hash-guarded MPEG-TS state cleanup correction between starts and
  after failed initialization; the headless build remains unpatched.

- Added an isolated Linux OBS Qt desktop build profile, frontend streaming
  smoke tests, PNG support for desktop assets, and interactive acceptance
  criteria without changing the headless profile's default selection.

- Added a pinned headless OBS integration profile with explicit Robotweax
  selection for native SRT output and FFmpeg media sources, real A/V and
  lifecycle qualification, provider checks, and a required Linux CI gate.

- Added a pinned Linux VLC integration build using the existing SRT modules,
  decoded-video and outgoing-media checks, interoperability/lifecycle tests,
  and a required CI gate for the namespaced Robotweax installation.
- Added a hash-guarded compatibility adjustment for the pinned VLC build to
  remove a conflicting obsolete payload option that prevents SRT output.
- Added a pinned GStreamer 1.28.7 integration build and required CI gate using
  the existing `srtsrc`/`srtsink` plugin and opt-in `srt.pc` metadata.
- Added runtime provider verification, MPEG-TS and AES-CTR media checks,
  bidirectional Haivision and FFmpeg interoperability, pipeline stop and
  authenticated listener reconnection tests.
- Documented the controlled live-stream shutdown profile and the boundary
  around immediate sender teardown; no lossless abrupt-EOF claim is made.

## 0.2.4 — 2026-09-11

- Add `SRTO_ROBOTWEAX_CRYPTO_BACKEND`, a read-only runtime backend query
  through the existing socket API, without adding exported symbols.
Published as v0.2.4; installer assets are unsigned. Historical qualification
limits remain applicable.
See [release notes](docs/release-notes-0.2.4.md) for distribution and limitations.

- Add separate OpenSSL and BCrypt Windows SDK installers, each containing
  Debug/Release static libraries for Win32/x64/ARM64, MSBuild integration,
  backend-specific environment variables and side-by-side installation tests.
  Matching version tags prepare both installers and checksums in a draft release.
- Add an optional experimental Windows BCrypt provider, differential and CNG
  failure tests, and a measured CTR XOR-path optimization. OpenSSL stays default.
- Add experimental Android/iOS build support and simulator/emulator smoke examples.
- Namespace installed files by default with an explicit legacy layout option.
- Add Robotweax-specific compile-time and runtime version identification and
  compatible C++ logging level names, without changing the SRT API version.
- Preserve usable UDP buffers when BSD/macOS rejects a larger allocation.
- Correct Live tail recovery when non-progress ACKs recur; bound periodic-NAK
  timeout recovery to a paced tail probe while retaining fallback behavior.

- Install the standalone `<srt/access_control.h>` compatibility header with
  all 21 `SRT_REJX_*` application rejection constants, including
  `SRT_REJX_OVERLOAD`. Add installed C/C++ consumer coverage to prevent
  accidental fallback to another SRT provider's header (issue #4).

- Fix cleanup from an application singleton destructor when sockets, groups,
  or epoll resources are first created after startup returns. Initialize
  dormant cleanup dependencies before the application owner completes
  construction; add process-exit coverage, including static SRT embedded in
  a shared library (issue #5).

- Add the opt-in `robotweax_srt_udp_bridge` demo for continuous raw MPEG-TS
  UDP → SRT → UDP forwarding using the public API. Supports IPv4 unicast/multicast,
  Caller/Listener and Rendezvous in either media direction, configurable
  latency, optional AES-CTR, live statistics and opt-in reconnect;
  includes datagram-integrity/rejection tests and a player/source quickstart.

## 0.2.3 — 2026-09-07

Compatibility-preserving maintenance and security hardening. The public C ABI
remains on line 0.2, the compatible API remains SRT 1.5.7, and the AES-GCM
extension remains explicit and default-off. Independent cryptographic review
and the documented group/timing qualification limits remain outstanding.

### Fixed

- Confirm independent initial transmit key/salt material before encrypted DATA
  transmission in each direction; retain the existing runtime key exchange,
  cipher suites and wire layout. Key-control errors cannot release provisional
  plaintext after encrypted negotiation. This can add startup latency.
- Reject native key refresh intervals above `2^31 - 1` before changing state.
- Reclaim closed public socket records and erase their configured secrets.
- Ignore delayed INDUCTION replies after the caller has advanced its handshake
  exchange, rather than allowing stale replies to disrupt progress.
- Honor explicit AES-CTR/AES-GCM selections in all public transport demos.

- Synchronize the timestamp origin and receive TSBPD clock of connection-group
  members, including late joins and replay across timestamp rollover. Member
  switches no longer substitute an independent handshake-derived delivery
  timebase. The shared clock governs release readiness as well as `srctime`;
  timing validation limits are unchanged. Connection-attempt timeout budgets
  remain independent of the age of the group.
- Preserve the deadline snapshot that authorizes each received message, so a
  concurrent group late join cannot change its returned `srctime` after the
  message has already passed the timing gate.

### Build, documentation and validation

- Include FFmpeg in the required CI gate and enforce fatal UBSan findings with
  an instrumentation canary.
- Retain allowlisted AEAD timing failure diagnostics with short-lived,
  failure-only CI artifacts; do not upload raw payloads or reference binaries.
- Include MIT and third-party notices in Robotweax CI tool archives.
- Correct static C pkg-config linking guidance, control-packet documentation,
  FEC statistics accounting and active reference provenance.
- Document a private security-reporting email fallback for new reporters.

See [0.2.3 release notes](docs/release-notes-0.2.3.md) for upgrade guidance,
qualification limits and release acceptance.

## 0.2.2 — 2026-08-31

Robotweax SRT 0.2.2 is a compatibility-preserving patch release that advances
the default public SRT profile to 1.5.7, corrects no-argument control-packet
encoding, and rejects malformed control and key-management input before it can
affect connection state or peer liveness. The shared-library ABI remains 0.2.

### Changed

- Advanced the default public SRT compatibility profile and
  `srt_getversion()` value from 1.5.5 to 1.5.7 without changing the independent
  Robotweax project version or the 0.2 shared-library ABI line.
- Advertise SRT 1.5.7 in HSv5 and make the current API manifest track the
  immutable Haivision v1.5.7 tag commit
  `899348d8318eb9a3c5a5b6ec43c4a1114288773a`.
- Use Haivision SRT 1.5.7 as the primary reference-interoperability profile;
  retained 1.5.6 security and 1.5.5 backward-encryption lanes are explicitly
  version-scoped.

### Added

- Added the public `SRT_KM_S_E_SIZE = 6` key-management enum sentinel and the
  platform-correct `SYSSOCKET_INVALID` constant from the SRT 1.5.7 header
  surface. Preview-only AEAD declarations remain conditional.
- Added fail-closed tests for empty, unaligned, and noncanonical no-argument
  control payloads, including proof that rejected controls do not refresh peer
  liveness.

### Fixed

- Serialize ACKACK, KEEPALIVE, SHUTDOWN, congestion-warning, and PEERERROR
  controls with the required four-byte zero word. Incoming control payloads
  are now rejected before state or liveness changes unless they are nonempty
  and aligned to the SRT 32-bit word boundary; stricter type-specific checks
  still apply afterward.

### Performance

- Replaced per-sample send/receive buffer byte and timestamp-span scans with
  bounded incremental accounting, and skipped message-expiration scans when
  no buffered packet carries a deadline.
- Avoided the global readiness mutex and condition-variable broadcast when no
  epoll waiter is registered while preserving generation-based wakeups.

## 0.2.1 — 2026-08-29

Robotweax SRT 0.2.1 is a compatibility-preserving maintenance release focused
on public integration, packaging, documentation, examples, and runtime
correctness. It does not change the 0.2 ABI line, the exact 80-symbol public C
surface, the SRT 1.5.5 compatibility target, or any wire behavior.

### Added

- Added an opt-in shared-library `srt.pc` compatibility facade for unmodified
  FFmpeg builds while retaining `robotweax-srt.pc` as the canonical package.
- Added a pinned minimal FFmpeg build gate with unencrypted and AES-CTR
  MPEG-TS caller/listener smoke transfers and elementary-stream validation.
- Added public, public-header-only Message, File/Stream, and Broadcast/Backup
  Connection Group demos with deterministic cross-platform smoke tests.
- Added a standalone installed-package CMake consumer. Release package tests
  build and execute the exact source shipped in the documentation tree against
  both static and shared `RobotweaxSRT::srt` targets.

### Changed

- Restructured the installed documentation around public build, integration,
  testing, compatibility, limitation, and migration guides while moving
  internal research and planning material out of the public source package.
- Expanded adjacent Doxygen contracts on the exported C API, machine-readable
  MIT licensing on installed public sources, third-party provenance, DCO
  enforcement, and the prohibition on publishing Haivision binaries as
  Robotweax artifacts.
- Split and selectively scheduled reference-interoperability profiles so
  unrelated pull requests do not always run the complete reference matrix.
- Documented isolated installation, provider verification, and the initial
  FFmpeg qualification boundary.

### Fixed

- Initialized Winsock through the public SRT startup/socket lifecycle so clean
  Windows consumers no longer depend on unrelated process initialization.
- Deferred peer-shutdown epoll errors until TSBPD-buffered input is drained,
  preventing event-driven consumers from truncating a received stream tail.
- Enabled bounded linger on the public Connection Group demo members so its
  final protocol acknowledgement is drained before orderly shutdown.

### Performance

- Avoided scanning an empty receive window while producing statistics,
  reducing direct `srt_bistats` cost on connected sockets with no buffered
  receive data without changing counter or reset semantics.

### Compatibility and ABI

- The project version is `0.2.1`; the shared-library ABI remains `0.2` and the
  exact public C export set remains unchanged from `0.2.0`.
- `srt_getversion()` continues to report the independent SRT API compatibility
  target `1.5.5`; HSv5, AES-CTR defaults, and the opt-in AES-GCM contract are
  unchanged.
- The `0.2.0` AES-GCM release manifest remains the frozen authority for the
  extension contract. This maintenance release adds no Robotweax-specific API
  or protocol extension.

See `docs/release-notes-0.2.1.md`, `docs/compatibility.md`, and
`docs/limitations.md` for the complete release boundary.

## 0.2.0 — 2026-08-27

Robotweax SRT 0.2 establishes
the `0.2` pre-1.0 ABI line, retires positive HSv4 production establishment,
consolidates the supported handshake runtime on HSv5, and completes the
version-pinned AES-GCM extension profile without changing the default
Haivision SRT v1.5.5/AES-CTR compatibility surface.

### Included

- deterministic HSv5-only Caller, Listener, and Rendezvous establishment with
  explicit rejection of genuine legacy HSv4 attempts;
- provider-neutral authenticated encryption plus OpenSSL AES-128/192/256-GCM
  primitives, exact negotiation and key-material validation, authenticated
  DATA, immutable retransmission, replay protection, and acknowledged key
  rotation;
- opt-in AES-128-GCM Live/Message interoperability against the pinned capable
  Haivision revision over IPv4/IPv6 Caller/Listener and Rendezvous;
- Robotweax-to-Robotweax GCM File/Stream, protected-byte Row/Column/Matrix FEC,
  Broadcast/Backup groups, failover/replay, and binary/MPEG-TS timing gates;
- malformed key-material and authenticated-DATA fuzzing with fail-closed
  plaintext and output-buffer invariants;
- Linux, macOS, and Windows static/shared Release packages, installed C/C++
  consumers, exact 80-symbol exports, lifecycle tests, sanitizers, and fuzz;
- a complete migration guide, compatibility report, release manifest, and
  release notes with explicit capability boundaries.

### Compatibility and ABI

- The project version is `0.2.0` and its shared-library ABI line is `0.2`.
  Binary compatibility with the pre-1.0 `0.1` line is not promised, even
  though both releases currently export the same exact 80 C symbols.
- `srt_getversion()` continues to report the independent default API target
  `1.5.5`. `SRTO_CRYPTOMODE` is available only when the library and consumer
  are built with `ENABLE_AEAD_API_PREVIEW=ON`.
- Existing AES-CTR behavior remains the default and is covered by the full
  regression matrix. Explicit GCM never silently falls back to CTR.
- Positive HSv4 source and interoperability evidence remain available only in
  the immutable `v0.1.0` release.

### Known limits

- The released GCM extension is default-off and is not a claim of complete
  SRT 1.6 API or wire compatibility.
- Pinned-reference AES-GCM transfer evidence is AES-128 and Live/Message only.
  AES-192/256 reference transfer and pinned-reference Caller/Listener rotation
  remain unclaimed.
- Cross-implementation GCM File/Stream is rejected by the pinned reference's
  TSBPD requirement; encrypted mixed-reference groups are also unclaimed.
- The general 0.1 production-readiness limits remain: dedicated-host scale and
  performance targets, long-duration soak/fuzz campaigns, physical two-node
  faults, hardware timestamp evidence, and conservative partial API entries.

See `docs/release-notes-0.2.0.md`, `docs/migration-0.2.md`,
`docs/compatibility.md`, and `compat/robotweax-0.2-aead.json` for the complete
release boundary.

## 0.1.0 — 2026-08-26

The first evidence-backed development release of Robotweax SRT. It establishes
the `0.1` pre-1.0 ABI line while retaining Haivision SRT v1.5.5 source, ABI,
and behavioral compatibility as the selected public target.

### Included

- a compatible public C API and exact 80-symbol shared-library export boundary;
- HSv5 Caller, Listener, and Rendezvous establishment over IPv4 and IPv6;
- isolated legacy HSv4 interoperability profiles against checksum-pinned
  Haivision SRT v1.2.3;
- Message/Live and Stream/File transport with reliability, flow control,
  congestion control, TSBPD, statistics, epoll, callbacks, and file helpers;
- AES-128/192/256 HaiCrypt interoperability, acknowledged key rotation, and
  fail-closed hostile key-material handling;
- Row, Column, Matrix, Even, and Staircase FEC foundations with bounded memory,
  deterministic recovery, rollover, fuzz, and retained-chain evidence;
- Broadcast and weighted Main/Backup Connection Groups with bounded replay,
  encrypted local failover and late joining;
- bounded process-wide scheduling, completion, and deferred-close services;
- relocatable CMake and pkg-config packages, static and shared builds, exact
  versioned ABI validation, and installed C/C++ consumer tests;
- cross-platform builds and packages, sanitizers, fuzz smoke tests,
  deterministic protocol tests, and version-pinned interoperability checks.

### Compatibility boundary

- The project version is `0.1.0`, its shared-library ABI line is `0.1`, and
  `srt_getversion()` reports the independently selected compatibility target
  `1.5.5`.
- Compatibility claims apply only to the documented platform, role, direction,
  mode, option, and version-pinned peer profiles. Unqualified combinations are
  not implied by the presence of a public declaration.
- Conditional upstream preview APIs `SRTO_CRYPTOMODE` and
  `SRTO_MAXREXMITBW` are outside the selected v1.5.5 default profile and are not
  silently approximated.

### Known limits

- This release is not yet a universal production replacement for arbitrary
  `libsrt` deployments.
- Dedicated many-socket CPU, memory, thread, wakeup, throughput, and tail-
  latency scorecards on controlled hosts remain outstanding.
- Long-duration soak and adversarial fuzz campaigns, physical two-node fault
  evidence, hardware NIC/PHC timestamp validation, and oscillator-grade timing
  evidence remain outstanding.
- Some public functions and socket options remain conservatively partial for
  untested platforms, modes, or edge cases; that release used the then-current
  1.5.5 inventory, now superseded by `compat/srt-1.5.7-api.json`; the current
  boundary is summarized in `docs/api-compatibility.md`.
- Broader mixed-reference encrypted Connection Group failover and suitable
  external evidence for newer FEC/group combinations remain outstanding.

See `docs/compatibility.md`, `docs/api-compatibility.md`, and
`docs/limitations.md` for the supported and remaining-work boundary.
