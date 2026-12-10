# Compatibility status

This document describes the public compatibility boundary of Robotweax Transport
0.4.0. A listed capability is part of the supported boundary only for the
roles, transport mode, address family, and encryption profile stated here.

Robotweax Transport is an independent implementation. Compatibility means that the
documented public behavior and wire exchange have been validated against the
stated SRT profile; it does not imply shared implementation code or universal
drop-in compatibility with every `libsrt` deployment.

See the [0.4.0 release notes](release-notes-0.4.0.md) for changes and migration.
Applications linked to ABI line 0.3 must rebuild for 0.4, because several API
results changed. Existing 0.3 C exports and layouts are preserved; source-tree
C++ consumers must rebuild.

## Version boundary

| Axis | Robotweax Transport 0.4.0 |
| --- | --- |
| Project version | `0.4.0` |
| Shared-library ABI line | `0.4` |
| Default public SRT API profile | Haivision SRT `1.5.7` |
| `srt_getversion()` | `1.5.7` |
| Production handshake | HSv5 |
| Default encryption | AES-CTR |
| Authenticated-encryption extension | AES-GCM, explicit and default-off |

Project version, shared-library ABI, public SRT API version, handshake
generation, and encryption profile are independent. In particular,
`srt_getversion()` reports the selected public SRT compatibility profile, not
the Robotweax release number.

The primary external reference is the unmodified official Haivision SRT
v1.5.7 tag at commit
`899348d8318eb9a3c5a5b6ec43c4a1114288773a`. Focused 1.5.5 backward and 1.5.6
security lanes remain separate evidence; they do not replace the 1.5.7 gate.

Robotweax Transport 0.4.0 does not establish positive HSv4 sessions. Applications
that require genuine HSv4 must remain on the immutable 0.1 line or upgrade the
peer. Valid unsupported legacy establishment attempts fail deterministically
instead of causing an automatic downgrade.

## Status terminology

- **Supported** means the capability is implemented for the stated scope and
  is covered by public behavior and interoperability validation.
- **Foundation** means the public contract is implemented, but not every
  behavior of every external SRT release is claimed.
- **Partial** means the listed subset is available; applications must not
  assume complete API or behavioral parity.
- **Not claimed** means the combination may be rejected or unqualified and
  must not be used as an interoperability guarantee.

## Transport and protocol matrix

| Capability | Status | Public scope in 0.4.0 |
| --- | --- | --- |
| HSv5 Caller/Listener | Supported | Blocking and nonblocking establishment, admission callbacks, connection completion, Stream ID, IPv4 and IPv6 |
| HSv5 Rendezvous | Supported | IPv4 and IPv6 simultaneous open with deterministic role resolution |
| Live/Message transport | Supported | Message boundaries, ordered and unordered delivery, ACK/NAK recovery, retransmission, pacing, TSBPD, TLPKTDROP, and DROPREQ |
| File/Stream transport | Supported | Caller/Listener and Rendezvous, partial reads/writes, FileCC, public file helpers, shutdown and zero-byte stream EOF |
| Sequence rollover | Supported | Wrap-safe DATA, ACK, NAK, retransmission, File/Stream, encryption, and FEC behavior across the 31-bit sequence boundary |
| IPv6 | Supported | Caller/Listener and Rendezvous, asymmetric MSS negotiation, Stream ID, statistics, Live/Message, File/Stream, encryption, and FEC |
| TSBPD and source time | Foundation | Negotiation, source-time mapping, release scheduling, clock-skew correction, and live timing behavior |
| LiveCC | Partial | Pacing and runtime bandwidth changes are implemented; [Live recovery](limitations.md#live-recovery-with-periodic-naks) follows the peer periodic-NAK policy without blind timeout probes. Complete parity with every reference congestion-control behavior is not claimed |
| FileCC | Supported | Clear and AES-CTR transfer in the default compatibility profile; Robotweax-to-Robotweax AES-GCM transfer in an extension-enabled build; Caller/Listener and Rendezvous, loss recovery, delayed ACK/flow-window handling, runtime bandwidth changes, and rollover. Cross-implementation GCM File/Stream is not claimed. |
| Packet filters and FEC | Supported | Row, Column, and recursive Matrix geometries, negotiation, recovery, rollover, clear and encrypted Live/Message operation |
| Broadcast groups | Supported | Member admission, mirrored messages, late join, redundant receive suppression, member callbacks, and group metadata |
| [Standby RTT monitoring](standby-rtt-foundation.md) | Supported opt-in since 0.3.7 | Robotweax-to-Robotweax Backup Live Message Caller/Listener groups with TSBPD in both directions. Off by default. |
| Backup groups | Supported | Weighted selection, stable failover, bounded replay, path replacement, a shared group timestamp origin/receive clock, and member-local encryption |
| ACK/NAK/KEEPALIVE | Supported | Periodic control, ACKACK/RTT sampling, receive-window updates, bounded loss reports, rollover-safe ranges, and stale-loss handling |
| Per-message TTL | Foundation | Finite and infinite TTL, expiry, DROPREQ, rollover, and repeated-NAK handling |
| TLPKTDROP/DROPREQ | Supported | Negotiated sender expiry and receiver-side gap skipping with cumulative progress |
| Statistics | Foundation | Stable public ABI, cumulative and interval snapshots, packet/byte/rate/buffer/RTT/loss/retransmission/FEC/encryption counters |

## Public API compatibility

| API area | Status | Boundary |
| --- | --- | --- |
| Startup, cleanup, sockets, bind, listen, accept, connect, close | Foundation | Normal lifecycle and concurrent use are implemented; complete process-level parity with all historical releases is not claimed |
| Message and Stream I/O | Partial | Supported modes and blocking/nonblocking behavior are available; unsupported flag combinations fail explicitly |
| Socket options | Supported for the current feature set | Option state, phase restrictions, inheritance, and connected getters follow the documented Robotweax 0.2 contract |
| Epoll | Partial | SRT sockets, groups, system sockets, level/edge readiness, timeouts, release wakeups, async connect/accept, message/error readiness, and group update events |
| Listener and connect callbacks | Supported | Pre-connection admission and notification of asynchronous setup failure or subsequent connection loss without invoking user code while internal socket/group locks are held |
| Logging control | Supported | Public log level, facilities, handler, stream, and flags with secret-safe cryptographic diagnostics |
| Connection Groups API | Supported for Broadcast and Backup | Group creation, configuration, connect, accept, membership, send/receive, state with independent receive activity, read-only group type, callbacks, and epoll integration |

Applications should treat Robotweax Transport as a capability-defined implementation,
not infer support from the presence of a similarly named upstream function.
Unsupported or incoherent combinations return an explicit error.

## Encryption compatibility

### AES-CTR default profile

The default build exposes the SRT 1.5.7-compatible API and supports
AES-128/192/256-CTR with HSv5 KMREQ/KMRSP, even/odd keys, acknowledged runtime
rotation, immutable encrypted retransmission, Caller/Listener, Rendezvous,
Live/Message, File/Stream, FEC, and supported Connection Group behavior.

AES-CTR provides confidentiality but does not authenticate DATA payloads.

### AES-GCM extension profile

AES-GCM is released in 0.2.0 as an explicit Robotweax extension. It remains
absent from the default header profile and must be selected when building both
the library and its consumers:

```sh
cmake -S . -B build-gcm \
  -DCMAKE_BUILD_TYPE=Release \
  -DENABLE_AEAD_API_PREVIEW=ON
```

The flag name is historical; it is the supported build switch for the 0.2.0
extension. An extension-enabled package exposes `SRTO_CRYPTOMODE`, propagates
the required compile definition to CMake consumers, and publishes it through
pkg-config where available. Do not mix extension-disabled headers with an
extension-enabled binary interface.

The released Robotweax-to-Robotweax GCM scope includes:

- AES-128/192/256-GCM primitives and key slots;
- IPv4 and IPv6 Caller/Listener and Rendezvous;
- Live/Message, File/Stream, and Robotweax Control/Message and Sensor/FEC transport;
- public Stream I/O and file helpers;
- acknowledged key rotation and immutable retransmission;
- Row, Column, and Matrix FEC over authenticated protected payloads;
- Broadcast and Backup groups with member-local keys and ciphertext; and
- binary and MPEG-TS/PCR timing profiles.

Positive interoperability with the pinned GCM-capable reference profile is
limited to AES-128-GCM Live/Message scenarios. Cross-implementation GCM
File/Stream, AES-192/256-GCM transfer, encrypted mixed-implementation groups,
and reference-side Caller/Listener rotation are not claimed.

The normative GCM option, negotiation, wire, authentication, retransmission,
FEC, and group rules are defined in the
[AES-GCM contract](aes-gcm-contract.md). Operational configuration is covered
by [Encryption and key rotation](encryption.md).

## Known limits

- Robotweax Transport 0.4.0 is a pre-1.0 release and does not promise binary
  compatibility with 0.1, 0.2 or 0.3. Applications must be rebuilt against ABI line 0.4.
- The default public header intentionally matches the SRT 1.5.7 profile;
  AES-GCM does not constitute a complete SRT 1.6 API or ABI claim.
- Positive HSv4 establishment is not supported in the 0.4 release.
- Complete behavioral parity for every lifecycle, epoll, statistics,
  congestion-control, and uncommon flag combination is not claimed.
- AES-GCM combinations outside the explicit matrix above are not qualified.
- Single-host and automated interoperability evidence does not replace
  application-specific validation on the intended network, operating system,
  workload, latency, and failure model.

For upgrades from 0.1, see the [0.2 migration guide](migration-0.2.md).

## Ecosystem build profiles

For the consolidated 0.4.0 wire-interoperability and direct-replacement table
across protocol implementations, media servers, applications, and language
bindings, see the [Interoperability matrix](interoperability-matrix.md).

These 0.2.5 source-build profiles use the existing upstream SRT interfaces.
They qualify only the pinned, adapted builds and the cases below, not arbitrary
installed binaries. See [0.2.5 release acceptance](release-notes-0.2.5.md#qualification-limits-and-release-acceptance).

| Application | Platform / backend | Qualified profile | Required adjustment / boundary |
| --- | --- | --- | --- |
| [srt-live-transmit 1.5.7 recipe](srt-live-transmit.md) | Apple Silicon macOS locally; CI matrix Linux/macOS/Windows | Installed-SDK Live UDP↔SRT, Caller/Listener, Rendezvous (self and cross-Haivision), Matrix FEC, ARQ-first, AES-CTR and invalid-option checks | Optional external application; source/hash guarded. `arqfirst=yes` rejects explicit/implicit Rendezvous. JSON evidence only; no app redistribution or broader mode qualification. |
| [GStreamer 1.28.7](gstreamer-integration.md) | Linux / OpenSSL | IPv4 Live, Caller/Listener in both directions, cleartext/AES-128-CTR, byte/media checks, listener reconnect and rejection tests. Self and cross-Haivision Rendezvous were verified separately on Robotweax `5730a3ec` (Ubuntu 24.04 aarch64). | Unmodified plugin; namespaced Robotweax selected by opt-in `srt.pc`. macOS recipe is not a current macOS CI gate; Windows not qualified. No lossless abrupt EOF claim. |
| [VLC 3.0.24-rc1 pin](vlc-integration.md) | Linux headless / OpenSSL | IPv4 Live MPEG-TS/MPEG-2 video, input Caller/Listener, output Caller, cleartext/AES-128-CTR, media and reconnect checks | Hash-guarded obsolete payload-option removal. Upstream lacks Rendezvous and output Listener. No GUI, audio, Windows or macOS qualification. |
| [OBS 32.2.2 Linux](obs-integration.md), [desktop](obs-desktop.md) | Linux Xvfb/Mesa / OpenSSL | Modules and Qt frontend, H.264/AAC, cleartext/AES-128-CTR, both module roles, desktop duplex/reconnect and short soak; dual-loopback native-output Rendezvous added in CI harness (pending CI execution) | Restricted plugins/FFmpeg; pinned lifecycle fix for desktop only. Upstream `obs-ffmpeg-srt.h:511` ignores parsed `localport` in Rendezvous mode. |
| [OBS 32.2.2 Windows](obs-windows.md), [desktop](obs-windows-desktop.md) | Windows x64 / BCrypt | Modules and Qt frontend, encrypted duplex/reconnect and normal exit; 4/4 Caller/Listener symmetry and dual-loopback native-output Rendezvous added in CI harness (pending CI execution) | One isolated legacy `srt.dll`, pinned dependency FFmpeg. No OpenSSL-SDK-in-OBS or Windows ARM64 claim. |
| [OBS 32.2.2 macOS](obs-macos.md), [desktop](obs-macos-desktop.md) | Apple Silicon / OpenSSL | Modules and Qt frontend, encrypted native output/media input, duplex/reconnect and normal exit; 4/4 Caller/Listener symmetry added in CI harness (pending CI execution) | Locally built app; pinned desktop lifecycle fix. Single-host Rendezvous blocked on stock macOS by upstream `obs-ffmpeg-srt.h:511`. No Intel, signing/notarization or distributable app claim. |

Immutable application source pins:

- GStreamer: `070125524a8422e29d3b69a372ed4f62fd343ffa`.
- VLC: `6de05adcbaf2e8b85fe86aad4169393098628119`.
- OBS: `ba2f32bdf791005443988a4955e963663e16b1ed`.
- Source-built FFmpeg: `3acec0a1af2dda0a0838689b8b8649e7deb080a0`.

Individual guides pin reference peers and dependency archives separately.
Windows uses the OBS dependency archive's FFmpeg. Keep one SRT provider per
application process; never infer provider identity solely from a connection.
The [Windows preview](obs-windows-preview.md) is a manual development recipe,
not a CI-produced or official release artifact. Third-party licenses continue
to apply to adapted application builds.

IPv6, groups, FEC (outside `srt-live-transmit`), AES-GCM, device capture,
hardware encoders, physical-network resilience, long-duration operation and
quantitative A/V sync are not established by this matrix. Rendezvous is
qualified only for the specific ecosystem profiles that explicitly list it
above (`srt-live-transmit` and GStreamer, plus TSDuck in the
[Interoperability matrix](interoperability-matrix.md); OBS Linux/Windows
Rendezvous harness cases are pending CI execution, and upstream FFmpeg and VLC
do not provide usable Rendezvous support at the pinned revisions). Existing
core support for a feature does not extend the application's qualification.
Reconnect checks demonstrate media resuming, not preservation of every frame
during interruption.

## Optional session authentication (since 0.2.8)

Since 0.2.8 the library provides default-off
`SRTO_ROBOTWEAX_SESSIONAUTH`. Its private version-2 protocol authenticates
session key controls and FEC parity. Both peers must opt in and support the
same version; version-1 peers are rejected without fallback. It is outside the
Haivision interoperability boundary. Enabling it does not select AES-GCM;
select GCM separately for source-DATA integrity. The standard wire format and
optional AES-CTR clear-receive behavior remain unchanged when it is disabled.
See [session authentication](session-authentication.md) for the wire contract,
40-byte parity overhead, replay window, and coordinated upgrade requirement.

## Established endpoints and NAT rebinding

An established 0.4.0 connection retains its peer IP address and UDP port.
Packets from another endpoint cannot migrate it or refresh its idle timer,
including when their destination socket ID matches. Applications recover through
a new handshake or replacement group member after ordinary transport failure.
This behavior also applies with AES-GCM and optional session authentication.
See the canonical [peer endpoint and NAT-rebinding contract](connect-variants.md#established-peer-endpoint-and-nat-rebinding)
for liveness, admission and application-recovery timing.

## Empty DATA payloads and File/Stream drop requests

Zero-byte `DATA` packets on the wire—including tag-only zero-plaintext AEAD
`DATA` packets and zero-length FEC recoveries—are rejected rather than buffered
as empty application reads or premature stream EOF. Stream EOF continues to be
signaled only by orderly peer shutdown or connection close.

In File stream mode (`SRTT_FILE` with `SRTO_MESSAGEAPI=0`), an in-window
`DROPREQ` covering one or more unreceived sequence numbers breaks the
connection immediately rather than silently creating a byte-stream hole or
stalling in infinite NAK retries. This is an intentional stream-integrity
deviation from Haivision `1.5.7`, which applies peer drop requests (for
example when a stream sender uses `srt_sendmsg2` with a finite `msgttl`) and
continues delivering a truncated byte stream. Malformed, out-of-window, or
already-received `DROPREQ` ranges are ignored without breaking the stream.

## Backup and Broadcast member acknowledgements

A Backup or Broadcast group's delivery cursor may retire a prefix received
through another member. That retirement advances the local receive window
without advancing the other member's wire ACK. Each Backup or Broadcast member
limits its cumulative ACK to DATA or a validated peer drop observed on that
member. For Broadcast this keeps a member that lags behind its sibling from
acknowledging DATA its sender has queued but not yet transmitted, which the
sender refuses. This preserves standby state for a
Haivision 1.5.7 Backup caller when its primary path disappears. A late DATA packet
can acknowledge only its own sequence prefix. A newly attached member starts
this ACK boundary at its negotiated wire ISN, independently of any group delivery
rebase. The common group delivery cursor remains unchanged.

A send-side Backup probe runs alongside the current authority. After one full
member stability interval, fresh group DATA ACK progress and a recent response
qualify promotion. If it cannot qualify and another eligible member exists, the
coordinator probes the next member in cyclic weight/socket-ID priority order;
a failed preferred path cannot indefinitely block a third fallback. Each new
attempt starts its own interval and ACK cursor. A responsive authority permits
only better-priority failback probes and cancels a lower-priority probe on
recovery. With no alternative candidate, the existing probe continues waiting
for ACK qualification. Probe rotation alone does not change sender authority.

An established connection exceeding both its `SRTO_PEERIDLETIMEO` budget
and the [response-expiration guard](idle-readiness.md#short-peer-idle-liveness-budgets) makes one best-effort
SHUTDOWN send attempt before publishing terminal failure. Forward DATA can keep
a Backup receiver alive while reverse control traffic is lost; the notice lets
that receiver stop sending ACK/NAK after the local member expires. It bypasses
obsolete queued DATA and consumes one channel send-budget slot, without retrying
or extending the idle deadline. Other members sharing the UDP channel remain
usable. A blocked, failed or lost notice cannot delay failure publication and
cannot guarantee that the peer learns of the close or eliminate every late UDP
packet.

Automatic teardown of an idle-failed group member removes its protocol route
and public socket immediately. Its UDP channel can remain reserved for one
additional local peer-idle budget, capped at 30 seconds, to consume delayed
control traffic when the close notice was lost during an outage. This deadline
starts at the idle failure, not a later application close, and incoming traffic
cannot renew it. The retirement pool holds at most 256 distinct channels, never
the old connection runtime or crypto session; a full pool or worker failure
falls back to immediate release. Shared channels remain usable by live routes
and compatible reusable bindings, while a non-reusable rebind can conflict
until the native endpoint is released. Cleanup releases all retired owners
immediately. Application close, peer close and hard transport failure do not
acquire this additional lifetime. This finite policy cannot guarantee zero late
UDP for arbitrary peer idle settings or network delay.

## Robotweax Control and Sensor profiles

Since 0.2.8, Control/Message (`control-v1`) and Sensor/Message
(`fec-sensor-v1`) are explicit Robotweax profiles. Both support the GCM bundles
in the [AES-GCM contract](aes-gcm-contract.md#valid-transport-bundles), with a
passphrase and enforced encryption required. They are outside ordinary
Haivision interoperation. See [Control](control-profile.md) and
[Sensor FEC](packet-filter.md#authenticated-sensor-samples).

## Group admission callback migration (since 0.2.8)

A listen callback admitting a group member must authorize it and set a nonzero
`uint64_t` `SRTO_ROBOTWEAX_GROUPDOMAIN` on the provisional socket before
returning success. Returning zero alone rejects the group member, unlike the
Haivision callback contract. Use `SRTO_ROBOTWEAX_PEERGROUP` only as proposed
peer metadata, never as proof of authorization. Later members must match the
application's admission domain. Ordinary non-group callbacks are unaffected;
listeners without a callback use the documented automatic group admission.
See [group admission](connection-groups.md) for the complete domain contract.

## Development Mbed TLS backend

The optional Mbed TLS 3.6.7+ provider preserves existing crypto/wire behavior.
Local macOS ARM64 validation includes known-answer/failure tests, static/shared
installed consumers, OpenSSL cross-backend CTR/GCM rotation and session
authentication, and the established pinned Haivision CTR/GCM harnesses.
Linux/macOS jobs are included in the required CI gate; they must pass before
platform qualification is complete. Windows/mobile/custom hardware builds and
application integrations are not newly qualified. See
[Cryptographic backends](crypto-backends.md) for dependency constraints, exact
reference pins, and performance evidence. Released 0.2.9 artifacts do not contain
this provider.

## Experimental null packet deletion

Default-OFF [experimental NPD](null-packet-deletion.md) is implemented for
individual Live/Message Caller/Listener sockets and first included in 0.3.4.
Its identifiers are provisional and it is outside the supported boundary. Self-peer validation covers clear/CTR/GCM and FEC;
stock peers do not implement NPD, and REQUIRED explicitly fails against them.
An IF_OFFERED listener preserves ordinary SRT for stock callers. The contract
records the pinned black-box evidence and remaining qualification;
there is no RIST or general relay-interoperability claim.

## Remote implementation identity

Since v0.3.7, Robotweax supports opt-in remote implementation identity for
Robotweax-to-Robotweax HSv5 Caller/Listener and Rendezvous connections.
Advertising defaults to off.
The peer snapshot reports unknown when the peer omits a valid label, including
when connecting to Robotweax v0.2.9. The CONFIG identifier `0x7f13` remains
provisional. Third-party identity exchange is outside the supported scope.
See the [identity contract and qualification results](implementation-identity.md).

## Experimental ACP1 prototype

A separate default-off [experimental ACP1 build](experimental-acp1.md) adds
strict session-authentication version 3 for Caller/Listener, version 4 for
Rendezvous, version 5 for Broadcast/Backup Caller/Listener group members, or
version 6 for Group Rendezvous members, with authenticated runtime controls. It is experimental and outside the supported
security and Haivision interoperability boundary. SESSIONAUTH alone continues
to use version 2; ordinary connections retain their existing behavior.
