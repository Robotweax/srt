# Known limitations

Robotweax Transport 0.4.0 is a pre-1.0 release, with an explicit
support boundary. This document summarizes limits that application developers
and integrators should account for. Unsupported operations are intended to fail
with defined errors rather than being silently approximated.

## Version and ABI boundaries

- The project version is 0.4.0 and the shared-library ABI line is 0.4.
- Binary compatibility with the 0.1, 0.2 or 0.3 ABI is not promised. Rebuild
  applications and dependencies against the 0.4 package.
- The default compatible API target and `srt_getversion()` value are 1.5.7;
  they do not report the Robotweax release number.
- Before 1.0, do not assume binary compatibility across minor ABI lines.
- The stable installed integration boundary is the public C API. Native
  source-tree C++ interfaces are not a promised shared-library ABI.

## Compatibility scope

Robotweax implements a substantial SRT 1.5.7-compatible surface, not every
behavior of every `libsrt` release. Some declarations remain available so an
application receives a defined unsupported-operation result. Do not infer
feature support only from the presence of a symbol or enum value; consult the
[API compatibility](api-compatibility.md) and [Socket options](socket-options.md)
documents.

Qualify the exact peer version, topology, transport mode, and encryption
profile used in production. Self-interoperability does not prove universal
third-party interoperability.

The primary compatibility evidence uses the official Haivision SRT v1.5.7
tag at commit `899348d8318eb9a3c5a5b6ec43c4a1114288773a`. A successful test
against that profile does not imply automatic compatibility with preview,
fork-specific, or future SRT extensions.

Pinned Haivision v1.5.5 and v1.5.7 file helpers can publish successful,
byte-complete size-to-EOF transfers before their sender statistics include the
final one to three packets. Qualification accepts this bounded statistics lag
only for those exact versions, only when payload files are byte-identical, and
never as evidence for missing transport data.

## HSv5-only connection establishment

Robotweax Transport 0.3 supports positive connection establishment through HSv5.
Positive HSv4 establishment is not supported and there is no automatic
downgrade. An integrated HSv5 peer must identify coherently as SRT 1.3.0 or
newer.

The initial HSv5 discovery exchange contains a version-4 induction value as
part of the protocol; applications must not interpret that field alone as a
successful HSv4 connection.

## Encryption boundaries

AES-CTR is the default security profile. It provides payload confidentiality
but does not authenticate the payload. Applications requiring authenticated
payloads should evaluate the released Robotweax 0.2 AES-GCM extension and its
peer compatibility.

AES-GCM is opt-in at build time through the historical
`ENABLE_AEAD_API_PREVIEW` flag. Default and GCM-enabled builds have different
header-visible contracts and must not be mixed. The extension is version-pinned
and does not imply a general SRT 1.6 compatibility claim.

Current positive cross-implementation GCM evidence is narrower than
Robotweax-to-Robotweax coverage. In particular, do not infer positive
cross-implementation GCM support for File/Stream, encrypted groups, every key
length, or every rotation profile. Review [Encryption](encryption.md) and test
the exact peer profile.

Key-material (KM) rollback protection is bounded. Known duplicate announcements
can be answered again without reinstalling old keys. Known key material must
retain its original salt, selector and cipher mode across current receive slots
and the retired-key history (four generations per key parity); relabelled
material is rejected. Requests containing only retired keys are rejected while
those generations remain in the history. A captured KM announcement older than
both histories is indistinguishable from a fresh announcement and can install
an old key and disrupt reception. Recovery at the next rotation is not guaranteed. See
[Encryption and key rotation](encryption.md) for the bounded rollback rules.

Delayed DATA that arrives after the announcement replacing its key selector is
routed by accepted sequence position. If a receiver accepts nothing of an
entire companion generation, the first packets of the replacement generation
are ambiguous with late packets of the retired generation. AES-GCM resolves
this by verifying the tag against the generations the position rules still
allow; AES-CTR cannot and applies a documented policy until one
companion-generation packet is accepted or the companion generation is itself
retired, so the packets routed before that, at most one key generation, can
decrypt to wrong bytes without an error. A retired generation is never used once the frontier has advanced half
the sequence space past its retirement; the receiver relies on the sender
rotating keys within that distance, as the default refresh rate does.

Control packets, including KM, ACK, NAK, DROPREQ and KEEPALIVE, are not
authenticated by the protocol. AES-CTR provides payload confidentiality only;
AES-GCM additionally authenticates protected DATA packets. GCM authentication
does not extend to these runtime control packets.

Optional [session authentication](session-authentication.md) authenticates
initial/runtime key material and FEC parity. It requires a passphrase and
enforced encryption on both Robotweax Caller/Listener peers; Rendezvous is
unsupported. It does not authenticate all ACK/NAK/DROPREQ/SHUTDOWN controls.

File/Stream plus packet-filter FEC is not a supported combination. GCM payloads
also reserve a 16-byte authentication tag, reducing the application payload
budget relative to AES-CTR for the same MSS and address family.

## MSS and datagram size

`SRTO_MSS` accepts values from 76 through 1,500 bytes. Jumbo MSS values above
1,500 are not supported by the fixed receive-datagram storage. A truncated UDP
datagram is discarded as a whole and is not passed to packet decoding.

The application payload ceiling depends on:

- negotiated MSS;
- IPv4 versus IPv6 header overhead;
- Message versus Stream mode;
- AES-CTR versus AES-GCM;
- packet-filter recovery headers.

Do not use one fixed payload ceiling across all combinations. Query negotiated
settings and follow the calculations in [Socket options](socket-options.md).

## Platform-specific socket options

- `SRTO_BINDTODEVICE` is implemented through `SO_BINDTODEVICE` on Linux. It is
  unsupported on macOS and Windows and may require operating-system privileges.
- Winsock does not expose a settable IPv6 traffic-class option equivalent to
  `IPV6_TCLASS`. An explicitly configured IPv6 `SRTO_IPTOS` therefore fails on
  Windows; IPv4 TOS and IPv4/IPv6 TTL remain available.
- Native socket buffer sizes can be adjusted or doubled by the operating
  system. Robotweax reports its portable effective SRT values rather than
  promising identical kernel bookkeeping on all platforms.

Always test binding, dual-stack behavior, interface selection, and packaging
on every target operating system.

## Connection-group scope

The compatible group API supports Broadcast and Backup policies for documented
Live Caller/Listener use cases. The following are not supported compatibility
profiles in 0.3:

- balancing group policies;
- multicast dispatch groups with packet-filter FEC, Rendezvous, File/Stream
  mode or a Haivision peer (the experimental Robotweax-to-Robotweax profile,
  including its one-key-per-group encryption and
  [completed source review](security-review-2026-11-04.md), is described in
  [Connection groups](connection-groups.md#multicast-dispatch-groups));
- group Rendezvous;
- group File/Stream or FileCC;
- treating a group as one shared cryptographic session;
- inferring encrypted mixed-implementation group support without an exact
  peer qualification.

Members configured with `SRTO_MESSAGEAPI=false` are accepted by the group
option setter but do not take part in group receive; group I/O requires the
message API on every member.

When an explicitly closed member still holds complete unread messages, the
group copies them into bounded receive-only storage (8,192 packets,
11,927,552 payload bytes, 16 batches, 120 s unread lifetime; see
[Connection groups](connection-groups.md)). Exceeding a bound or expiry drops
retained receive data; allocation failure discards the affected batch. The
closed-member copy keeps the earliest complete messages within its packet and
byte budget and skips individually oversized messages. At group capacity, older
batches are evicted to make room for newer ones. Receive and readiness inspection
check expiry. The group advances past data no remaining path can supply and
counts the skipped packets in `pktRcvDropTotal`. This receive-side loss does not
break healthy members or the group send path. Haivision SRT discards a closed
member's unread data outright; Robotweax retention can preserve a bounded prefix
but cannot guarantee delivery after its limits are reached.

Group members retain per-path connection, security, and statistics state.
Applications own topology, link diversity, path health inputs, member
replacement, and recovery policy. A single-host test does not prove physical
path independence.

See [Connection groups](connection-groups.md) for option ownership and member
lifecycle rules.

## Packet-filter FEC scope

The built-in packet filter supports Row, Column, and Matrix FEC for documented
Live profiles. FEC cannot repair arbitrary loss patterns: recovery depends on
geometry, available parity, group expiry, and whether ARQ remains enabled.

Robotweax deliberately accepts `cols` values from 2 through 128. Haivision
v1.5.7 accepts a wider 16-bit geometry range, but mirroring that range would
allow a peer configuration to multiply decoder group, bitmap, XOR-buffer, and
reconstruction allocations. The 128-column ceiling is retained as bounded
resource protection and means that complete FEC option-range parity is not
claimed. The qualified common geometries remain interoperable.

Packet filtering reduces payload capacity and changes statistics. Applications
must validate expected loss bursts and overhead rather than enabling a filter
without a traffic-specific geometry. See [Packet-filter FEC](packet-filter.md).

## Live drift correction

The receiver drift tracer deliberately omits Haivision SRT v1.5.7's RTT term
(half of the RTT change since the first sample). Robotweax corrects from the
lower envelope of arrival samples instead. A constant dispatch offset or
delay confined to one sampling window leaves the delivery clock unchanged.
A rise across consecutive windows can trigger a bounded correction, including
during a sustained receive stall. See
[Live timing](live-timing.md#tsbpd-negotiation-and-origin).

## Live recovery with periodic NAKs

A Live sender does not schedule timer-based DATA retransmissions when its peer
advertises periodic NAK reports. This follows the documented Haivision SRT
v1.5.7 [Live transmission policy](https://github.com/Haivision/srt/blob/899348d8318eb9a3c5a5b6ec43c4a1114288773a/docs/API/API.md#transmission-method-live).
The peer's receive policy controls this decision independently of local NAK
settings and the efficient/aggressive retransmission option. NAK-selected
retransmissions remain paced and bounded; delayed ACKs alone do not cause a
blind DATA probe. Packet-filter loss selection and Sensor's no-ARQ contract
remain separate policies.

The receiver detects a missing sequence when later DATA exposes the gap.
Therefore a lost final Live packet, or a lost burst followed by a source pause,
is not guaranteed to recover without subsequent DATA. Live prioritizes its
playout deadline rather than lossless completion of a finite transfer. Sending
file bytes through a Live socket does not give those bytes the File contract.

FileCC retains NAK and sender-timeout recovery, including the final packet,
and does not expire data at a Live playout deadline. Use `SRTT_FILE` for reliable
file transfer; see [File recovery](file-mode.md#retransmission-timeout-and-recovery)
and [close/drain semantics](file-mode.md#eof-shutdown-and-linger). Peers without periodic
NAK support retain the existing Live timeout fallback. This is a version-scoped
policy match, not complete parity with every congestion-control behavior.
See [Recovery validation](testing.md#live-and-file-recovery-contracts).

## Timing and media scope

Robotweax provides SRT pacing, TSBPD delivery, source-time metadata, and timing
measurement support. It is not a media parser, MPEG-TS muxer, PCR generator, or
general-purpose PCR repacer. Applications remain responsible for media clock
discipline and for generating coherent source timestamps.

Loopback timing evidence does not cover every NIC, kernel scheduler, virtual
machine, clock source, or wide-area network. Validate timing on representative
two-node hardware and define workload-specific limits.

## Performance and production qualification

The release does not constitute a universal throughput, socket-count, or
latency guarantee. Results depend on compiler, OpenSSL build, CPU topology,
payload distribution, MSS, encryption, FEC, socket buffers, and network
impairments.

Production users should add:

- representative two-node and multi-path tests;
- long-duration soak and reconnect campaigns;
- workload-specific sanitizer and fuzz coverage;
- dedicated-host throughput and scalability measurements;
- hardware or kernel timestamp validation where required;
- monitoring thresholds for loss, retransmission, delay, buffer use, and key
  state.

## Application responsibilities

Robotweax implements transport behavior; the application still owns:

- endpoint discovery and authorization;
- passphrase storage, rotation, and redaction;
- reconnect and backoff policy, including
  [rapid terminal rejection](api-compatibility.md#error-contract);
- connection-group topology and failover policy;
- media framing and timestamp generation;
- resource limits and admission policy;
- telemetry retention and privacy;
- deployment-specific production qualification.

Review the [Integration guide](integration.md) and [Testing guide](testing.md)
before declaring a deployment supported.

## Experimental ACP1 prototype

A separate default-off [experimental ACP1 build](experimental-acp1.md) adds
strict session-authentication version 3 for Caller/Listener, version 4 for
Rendezvous, version 5 for Broadcast/Backup Caller/Listener group members, or
version 6 for Group Rendezvous members, with authenticated runtime controls;
`AES-GCM` (`SRTO_CRYPTOMODE=2`) becomes mandatory starting in `0.4.0` (unreleased;
`0.3.7` and earlier experimental ACP1 builds still permitted `AES-CTR`). It is
experimental and outside the supported security and Haivision interoperability
boundary. SESSIONAUTH alone continues to use version 2; ordinary connections
retain their existing behavior.
