# Experimental ACP1 runtime-control authentication

ACP1 is an **experimental, unstable prototype**, behind
`ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_ACP1=ON` (default `OFF`). It is not a supported
security profile or a release compatibility promise. The wire values below
are provisional.

**Qualification and provenance ([issue #190](https://github.com/Robotweax/transport/issues/190)):**
Symbolic protocol properties—confidentiality of initial and rotated `AES-GCM`
keys, mutual injective agreement on the canonical two-peer handshake transcript
(Caller/Listener `v3` and `v5`, and Rendezvous `v4` and `v6` with both cookies
in the agreement), directional `0x7f05` runtime-control authenticity in both
directions, `#112` key-rotation binding with its `KMRSP` reply, and authentic
`FEC` parity, paired with negative non-vacuity mutants
(`formal/mutants/acp1_unauthenticated_transcript_mutant.pv`,
`formal/mutants/acp1_rendezvous_unauthenticated_transcript_mutant.pv`)—are
machine-checked in CI with checksum-pinned ProVerif 2.05
(`formal/acp1_session_auth.pv`, `formal/acp1_rendezvous.pv`,
`tools/run_proverif.py`). The models do not keep counters as state, so the
replay rules for `KMRSP`, `FEC` and controls are outside these claims, and
Rendezvous role resolution is not modelled. C++20 implementation properties are qualified via
deterministic known-answer and wire-tampering suites, `LibFuzzer`
(`fuzz_acp1_control_open`), `ASan`/`UBSan`, cross-provider (`OpenSSL` /
`Mbed TLS` / `BCrypt`) interop, the
[whole-repository security source review](security-review-2026-11-04.md), and
maintainer + AI-assisted cryptographic source audit. **Provenance disclosure:**
ACP1 has **not** undergone an external third-party human cryptographic audit.
Default unauthenticated passphrase sessions intentionally retain
Haivision-compatible wire behavior (bounded-history replay rejection plus
recovery on subsequent rotation); see the
[long-horizon KMREQ replay compatibility boundary](encryption.md#long-horizon-kmreq-replay-compatibility-boundary).
Live-UDP qualification covers long-horizon (`>= 36` rotations) `0x7f05`
`KMREQ`/`KMRSP` replay rejection across Caller/Listener (`v3`), Rendezvous
(`v4`), Broadcast/Backup Groups (`v5`, including per-member key/counter
isolation and cross-member replay rejection), and Group Rendezvous (`v6`), as
well as rejection of a stale inner `0x7f03` `KMREQ` re-wrapped inside a fresh
outer `0x7f05` control sequence.

## Opt-in and compatibility

Build both peers explicitly:

```sh
cmake -S . -B build-acp1 -DENABLE_AEAD_API_PREVIEW=ON -DROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_ACP1=ON
cmake --build build-acp1 --parallel
ctest --test-dir build-acp1 -R acp1 --output-on-failure
```

Enable both boolean options and `SRTO_CRYPTOMODE=2` (`AES-GCM`) before
connection setup, configure a high-entropy passphrase, and keep enforced
encryption enabled:

```c
bool enabled = true;
int aes_gcm = 2;
/* Check all return values; configure SRTO_PASSPHRASE securely as well. */
srt_setsockflag(socket, SRTO_CRYPTOMODE, &aes_gcm, sizeof(aes_gcm));
srt_setsockflag(socket, SRTO_ROBOTWEAX_SESSIONAUTH, &enabled, sizeof(enabled));
srt_setsockflag(socket, SRTO_ROBOTWEAX_ACP1_REQUIRED, &enabled, sizeof(enabled));
```

| Private option | Contract |
| --- | --- |
| `SRTO_ROBOTWEAX_ACP1_REQUIRED` (`0x0100000c`) | PRE boolean, default false; inherited by accepted sockets and group members |
| `SRTO_ROBOTWEAX_ACP1_ACTIVE` (`0x0100000d`) | Read-only boolean; established ACP1 connection, or required group with at least one connected member and every connected member ACTIVE |

Both options return `SRT_EINVOP` in builds without the experimental gate, and
configuring `ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_ACP1=ON` requires
`ENABLE_AEAD_API_PREVIEW=ON`.
Enabling REQUIRED does not implicitly enable SESSIONAUTH, encryption or
`AES-GCM` (`SRTO_CRYPTOMODE=2`); missing prerequisites, `AUTO` (`0`) or
`AES-CTR` (`1`) fail connect/listen/group-connect with `SRT_ESECFAIL`, and
setting `SRTO_CRYPTOMODE` away from `2` while ACP1 is enabled is rejected.
Multicast dispatch groups (`ROBOTWEAX_SRT_GTYPE_MULTICAST`) and multicast socket
options (`SRTO_ROBOTWEAX_MCAST_*`) reject both ACP1 and `SRTO_RENDEZVOUS`.
Listener admission revalidates final callback settings. Required policy uses strict
negotiation with no Prefer mode or fallback. ACTIVE remains false during setup,
in a listener callback, on a listening socket and after failed/terminal setup.

The prototype supports ordinary Caller/Listener and Rendezvous sockets,
including synchronous and asynchronous setup, plus Broadcast and Backup
Caller/Listener groups. Set REQUIRED and SESSIONAUTH on the caller group and
GROUPCONNECT listener before opening them. Each join or replacement inherits
that group policy; endpoint ACP1 overrides must match it. A registered member
cannot change REQUIRED individually, and a listener callback cannot disable
its listener's required group policy. Mirrored groups reject joins across
ACP1 policies, including across bonded listeners. Experimental Group Rendezvous
is supported only with ACP1 required on both groups, as described below.
Multicast dispatch groups and dispatch listeners refuse ACP1 (`SRT_EINVOP` on
the group, `SRT_EINVPARAM` at listen), and a multicast group refuses
Rendezvous: version 5 does not bind the dispatch group, source or initial
sequence that a member learns during setup.

Group ACTIVE is false for an empty group or a group without REQUIRED. It is
true when at least one member is connected and every connected member reports
ACTIVE. Pending, broken and closed members do not count; surviving protected
members can keep the group ACTIVE during join, replacement or failover.
The query observes members individually and may conservatively return false
during concurrent closure. It is an observation, not an authorization token.
For Rendezvous, enable ACP1 before enabling SESSIONAUTH on an already configured
Rendezvous socket, or before enabling Rendezvous on a SESSIONAUTH socket.
SESSIONAUTH alone remains incompatible with Rendezvous. Disabling ACP1 while
both Rendezvous and SESSIONAUTH are enabled is rejected.
ACP1 requires MSS at least 256;
setting either MSS or ACP1 rejects an incompatible existing value. Negotiation
cannot lower an ACP1 connection below that limit.

With REQUIRED false, standard connections keep their existing API and wire
behavior, including Haivision 1.5.7 interoperability. SESSIONAUTH alone still
uses version 2 byte for byte. ACP1 requires version 3 for ordinary Caller/Listener,
version 4 for Rendezvous, version 5 for Caller/Listener group members, or version 6
for Group Rendezvous members on both peers: version-2
SESSIONAUTH peers and stock Haivision peers cannot establish protected
connections. These strict failures are part of the protection contract.
Existing exported C functions and `SRTO_E_SIZE` are unchanged. The build gate
is propagated through the installed CMake target and pkg-config Cflags.

## Threat model and coverage

The intended property is connection-bound integrity, sender-direction binding
and bounded replay rejection for runtime controls against a network attacker
without the passphrase. Authentication precedes reliability, key installation,
statistics and liveness mutations. Tags do not encrypt control content.

| Traffic | Experimental protection |
| --- | --- |
| ACK, ACKACK, NAK, DROPREQ | Complete original header and payload inside ACP1 envelope |
| KEEPALIVE, SHUTDOWN, PEERERROR, congestion warning | Same envelope, including normally unused header fields/padding |
| Runtime KMREQ/KMRSP | Existing session-bound KM counters/tag, additionally inside ACP1 |
| FEC parity | Existing separate session-bound FEC envelope, with the negotiated version-3/4/5/6 root/domain |
| Backup standby RTT request/echo (`0x7f12`) | Version-5 ACP1 envelope before monitoring state; no reliability/liveness mutation |
| Source DATA | Mandatory `AES-GCM` (`SRTO_CRYPTOMODE=2`); ACP1 rejects `AUTO` and `AES-CTR` |
| Handshake | Nonce/socket-ID/role/initial-KM proofs plus canonical two-peer handshake transcript (`v3`–`v6`) |

Nested envelopes, unknown envelope versions and other user-defined runtime
controls are rejected. New runtime subtypes must receive an explicit coverage
decision before they are enabled. Existing semantic/window validation still
applies after successful authentication; a valid MAC is not permission to
ignore packet bounds or sequence rules.

ACP1 mandates `AES-GCM` (`ENABLE_AEAD_API_PREVIEW=ON`, `SRTO_CRYPTOMODE=2`) so
unauthenticated malleable `AES-CTR` source DATA cannot elicit authentic receiver
controls or truncate streams. On real `v3`–`v6` handshakes, both proofs also
bind a canonical two-peer handshake transcript covering Caller/Initiator and
Listener/Responder `initial_sequence`, `maximum_transmission_unit`,
`flow_window`, `encryption_field`, `syn_cookie`, `HSREQ`/`HSRSP` (`srt_version`,
`flags`, receiver/sender TSBPD delays), `congestion_controller`, `npd`,
`stream_id`, and negotiated `packet_filter` (compressed under `RWSRT-SESSION-<v>`
domain `5` and bound with `KM_0` under domain `6`). Informational
`implementation_identity` remains outside the proof, and ACP1 still should not
be described as a reviewed general-purpose transport security layer.

Other limits include denial of service, traffic analysis, packets withheld or
reordered beyond the replay window, malicious peers/passphrase holders, weak
passwords and compromised endpoints. Shared-secret holders can impersonate
one another; there is no forward secrecy. The existing 2048-iteration PBKDF is
not a password-storage recommendation. Do not use this experimental design as
a replacement for a reviewed network security layer.

**Passphrase assumption.** Standalone ACP1 authenticates both peers and all
runtime controls only as strongly as its shared secret. Its handshake proofs
are derived from the passphrase through PBKDF2-HMAC-SHA1 with 2,048 iterations
over public nonces. Anyone who records a single handshake can therefore test
candidate passphrases offline. With a provisioned random secret of 128 bits or
more (for example 32 random bytes encoded as 64 hex characters, which fits the
10–80 byte passphrase limit), offline guessing is infeasible. With a
human-chosen passphrase, offline guessing is a practical attack, and standalone
ACP1 then gives no better assurance than that passphrase. Human-chosen
passphrases remain accepted for compatibility but are not a supported
production configuration. Deployments that need human-memorable credentials or
per-peer identity should use pinned-key
[peer authentication](peer-authentication.md) (`0x7f16`), where the passphrase
enters only after pinned-key authentication and ephemeral ECDH. Operators
enforce the entropy assumption through provisioning (such as per-stream
passphrase generation and policy bounds) and not through the library, which
cannot measure passphrase entropy.

## Session negotiation and key separation

All integers are network order. The existing `0x7f10` CONFIG extension remains
100 bytes: uint32 version, caller nonce[32], listener nonce[32], proof[32].
ACP1 selects **version 3**, with the same offer/challenge/AGREEMENT ordering as
[SESSIONAUTH version 2](session-authentication.md). Both nonces must be nonzero.
The caller verifies the listener proof; the listener verifies the final caller
proof before publication. Each endpoint requires its configured version.

Version 3 changes the root PBKDF salt and handshake/KM/FEC MAC label to the
16 bytes `RWSRT-SESSION-3` followed by NUL. The remaining salt inputs and
proof fields are unchanged: both 32-byte nonces, caller/listener socket IDs
encoded as uint64, sender role, proof domain and initial KM body. An attacker
cannot change the version to 2 while retaining a valid version-3 proof.

Rendezvous selects **version 4** in the same 100-byte CONFIG record. The
Initiator occupies the caller nonce/role position, and the Responder occupies
the listener position; these roles do not imply application DATA direction.
Version 4 uses `RWSRT-SESSION-4` followed by NUL in the root salt and all
handshake/KM/FEC MAC domains. Its salt is 112 bytes: the label, the two nonces,
Initiator and Responder socket IDs as uint64, then Initiator and Responder
cookies as uint64. Cookies must be nonzero and different. Version 2/3 roots do
not accept cookie arguments. Version 3 Caller/Listener wire bytes are unchanged.

WAVEAHAND and empty CONCLUSION retain their normal layouts. Once roles resolve,
the Initiator sends a version-4 nonce offer with HSREQ/KMREQ. The Responder
returns its nonce and proof with HSRSP/KMRSP. The Initiator verifies that proof
and sends its own proof in AGREEMENT. The Responder verifies it before becoming
connected. Retries keep the same nonces and initial KM; modified offers, proof
reflection, foreign-session proofs and version changes cannot complete setup.
No DATA or runtime control, even with a valid ACP1 MAC, substitutes for the
final handshake proof. An asynchronous ACP1 Rendezvous socket publishes
CONNECTED only after its protected runtime is installed; ACTIVE is then true.
Lost AGREEMENT is recovered by the Responder's authenticated HSRSP retry and
the connected Initiator's cached authenticated AGREEMENT.

In both version-4 Rendezvous and version-6 Group Rendezvous, the Responder
validates and unwraps the incoming `KMREQ` before latching session
authentication so an observer without a valid passphrase-wrapped `KMREQ` cannot
pin a forged `caller_nonce` or abort setup on a single spoofed `CONCLUSION`. If
an on-path observer copies a genuine Initiator `KMREQ` into a `CONCLUSION` with
a modified `caller_nonce` that arrives first, the Responder latches that
modified nonce (`KMREQ` does not bind `caller_nonce`), causing subsequent
genuine retransmissions and handshake proof verification to mismatch and
aborting the setup attempt (so an on-path observer can still force a setup
failure, though without authenticating or learning keys). Symmetric with
Initiator spoof resistance, up to 4 unverified, bad-passphrase, or
incompatible-filter Responder `CONCLUSION` packets are ignored locally without
sending a wire rejection before setup fails closed on the 5th attempt with
`SRT_ESECFAIL` (`SRT_REJ_BADSECRET` or `SRT_REJ_FILTER`). On either role, the
same allowance covers a failed group membership check or a `CONCLUSION` with
the wrong handshake extension type (`HSREQ` at the Initiator or `HSRSP` at the
Responder). A wire rejection can still end setup immediately. Consequently, a
misconfigured passphrase combined with a very short `SRTO_CONNTIMEO` (fewer than
4 retransmissions) can end as a connection timeout (`SRT_ENOSERVER` /
`SRT_REJ_TIMEOUT`, or `SRT_ETIMEOUT` on `srt_epoll_wait`) instead of
`SRT_ESECFAIL`, and an honest Initiator offering an incompatible or oversized
packet filter (or offering a packet filter to a Responder on the `control`
congestion controller) observes a connection timeout without receiving a wire
`SRT_REJ_FILTER` reason while the Responder fails locally after 4 ignored
attempts.

The 32-byte PBKDF result is used as the pseudorandom key for two single-block
[HKDF-Expand](https://www.rfc-editor.org/rfc/rfc5869) operations:

```text
K_caller   = HMAC-SHA256(root, info16 || uint8(1) || uint8(1))
K_listener = HMAC-SHA256(root, info16 || uint8(2) || uint8(1))
info16     = ASCII("RWSRT-ACP1-1") || four zero bytes
```

For version 4, `K_caller` means Initiator and `K_listener` means Responder.
The last byte is the Expand block index. No additional Extract is performed:
under [RFC 5869 §§3.3–3.4](https://www.rfc-editor.org/rfc/rfc5869), using the
32-byte PBKDF2 output directly as the `HKDF-Expand` PRK is suitable when the
passphrase carries at least 128 bits of provisioned randomness (spreading
uniform entropy across all 32 bytes), whereas an extra `HKDF-Extract` cannot
increase the entropy of a human-chosen passphrase. External audit review of
using the PBKDF2 output directly as PRK remains tracked for graduation.
The direction keys are separate from DATA keys and from the root used by
handshake/KM/FEC domains. They remain fixed for the connection lifetime and are
securely erased with the session. Each new connection derives new keys from
fresh nonces and the socket identities.

## Group-member session binding

Broadcast and Backup members select **version 5** in the same CONFIG record.
Its root salt starts with `RWSRT-SESSION-5` and NUL, both 32-byte nonces and
caller/listener socket IDs encoded as uint64, followed by this canonical
88-byte group context. All integers use network order; absent fields are zero.

| Offset | Bytes | Meaning |
| --- | --- | --- |
| 0 | 8 | Caller membership: uint32 group ID, uint8 type, uint8 flags, uint16 weight |
| 8 | 8 | Listener membership with the same layout |
| 16 | 4 | Path-label byte length, zero if absent |
| 20 | 32 | Path-label bytes, padded with zeros |
| 52 | 4 | Standby identity present: uint32 0 or 1 |
| 56 | 16 | Caller standby nonce, zero if absent |
| 72 | 16 | Listener standby nonce, zero if absent |

The salt is 184 bytes. Handshake, KM and FEC MAC labels use version 5; directional
control-key expansion is unchanged. Both proofs therefore bind both memberships,
the path label and both standby identities through their member root. The
listener reserves its mirror membership and standby nonce before computing the
proof; rejection rolls the reservation back. The callback-only local GROUPDOMAIN
is never serialized. Stream ID and the rest of the handshake retain the limits
listed above.

Every member owns a fresh nonce exchange, root, two control keys, KM counters,
FEC counters and control replay window. No authentication state is shared with
the group's DATA sequence cursor. Joining or replacing a member creates fresh
state even when its path label and group ID are reused. DATA key rotation does
not reset that state. Valid controls from another member fail authentication.

Standby requests and echoes use the same per-member control counter/window as
other runtime controls. The monitoring send path seals before its direct UDP
send, preserves its skip-on-backpressure policy, and never queues probe retries.
Skipped sends consume counters; later controls are still accepted within the
normal bounded replay window. Versions 3 and 4 reject this group-only subtype; group Rendezvous version 6 also permits it.

## Group Rendezvous

Experimental **version 6** combines the cookie binding of version 4
with the member binding of version 5. Both endpoints own groups of the same type;
each paired member resolves Initiator/Responder roles independently. The peers
use their own directional group sequence cursors and group timestamp origins.
The role on one member imposes no role on another member.

The root salt is `RWSRT-SESSION-6` and NUL, the Initiator/Responder nonces,
uint64 socket IDs and uint64 cookies in that order, followed by the version-5
88-byte context in Initiator/Responder order, then uint32 Initiator and Responder
initial sequences. This makes a 96-byte context and 208-byte salt. The KDF and
one-block directional key expansion retain the existing experimental contracts;
version-specific domains separate it from versions 2 through 5. Standby controls
remain inside each member's control counter and replay window.

HSREQ, HSRSP and AGREEMENT must carry matching memberships, optional path labels,
optional standby identities and version-6 proofs. The owner validates and binds
the canonical context before establishing keys; retries cannot replace it.
A group member becomes usable only after authenticated peer group admission and
runtime attachment. No DATA or runtime control can substitute for the final
proof. Missing group metadata, mismatched paths/types, changed cookies/sequences
or a different peer group on a later join must reject without fallback.

Group Rendezvous requires explicit ACP1, SESSIONAUTH and encryption policy on
both groups, plus an explicit local address for every paired member. The build
gate remains off by default; existing non-ACP1 group Rendezvous remains rejected.
The profile is experimental and outside the supported Haivision interoperability
boundary. Ordinary groups retain their existing behavior.

Configure both groups before opening them: REQUIRED, SESSIONAUTH, passphrase,
then `SRTO_RENDEZVOUS=true`. Path labels and standby RTT are optional bilateral
profiles and may be configured before or after Rendezvous. Standby RTT requires
Backup Live Message groups. Groups with different types or path/profile settings
reject instead of falling back. Membership weights can differ between endpoints
and are authenticated in Initiator/Responder order.

Use `srt_prepare_endpoint()` with both source and destination addresses for each
paired path, then call `srt_connect_group()` on both peers. For a synchronous
first join, start both calls concurrently; for asynchronous setup, set group
RCVSYN false before starting both sides. Joining or replacing a path requires
both applications to start the corresponding member. Per-member connect
callbacks and group readiness use the existing API. ACTIVE keeps the group
semantics described above while a new path connects or an old path fails.

Handshake deadlines use the connection start time independently of the shared
group timestamp origin. A late join therefore cannot inherit an expired
handshake deadline. Publication keeps CONNECTING until runtime attachment.
Final-proof loss recovers through the authenticated response/AGREEMENT retry;
bare or signed controls and DATA cannot complete the pending Responder.

## Runtime envelope

The envelope uses SRT user-defined control type `0x7fff`, provisional subtype
`0x7f05`. Its type-specific word is zero. Timestamp and destination socket ID
must equal those of the inner control.

```text
outer SRT control header[16]
uint32 envelope_version = 1
uint64 counter
original complete SRT control packet[16 + body_length]
HMAC-SHA256 tag[32]
```

This adds 60 bytes to the original datagram. The tag covers:

```text
ASCII("RWSRT-ACP1-MAC") || two zero bytes
|| outer_header || envelope_version || counter || original_packet
```

The key is the sender's direction key. The body length is determined by the
complete datagram length. Both header copies, all original payload bytes and
the version/counter are authenticated. Receivers enforce canonical outer fields,
header agreement, allowed inner types, packet shape and the 1500-byte global
bound before committing replay state. There is no heap allocation in envelope
encoding, decoding or MAC preparation.

## Replay, retries and lifecycle

Each direction has an independent uint64 send counter starting at one, and a
highest received counter plus a 64-bit replay bitmap. Zero is invalid. A packet
at most 63 positions behind the highest counter is accepted once; older packets
and duplicates are rejected indefinitely, without retaining packet histories.
Forged high counters and invalid tags never advance the window. Provider
failures and sender counter exhaustion fail closed, with no bare-control
fallback. The receiver drops a bad packet without terminating the connection.

A UDP retry after EAGAIN retains the exact sealed bytes and counter; when a
queued cumulative `ACK`, `NAK`, or `ACKACK` is superseded while deferred sends
are pending, the replacement moves to the tail of the pending FIFO so wire
transmission preserves monotonically increasing outer counters. A protocol
retry, including KM timer retries, gets a new outer counter. Inner KM counters
still increase only when material changes; retries retain the inner ID/body,
and responses echo that ID. This permits recovery from a lost KMRSP while
rejecting raw recorded envelopes. The KM counter rules separately prevent an
out-of-order old announcement inside the general replay window from rolling
back a DATA key. Neither replay state nor control keys reset on DATA rotation.

NAKs are split to reserve envelope space within the negotiated MSS and a
conservative 48-byte IPv6 IP/UDP allowance. Deferred NAK rearming and queued KM
comparison inspect the original inner body without opening or resealing a
local envelope. The pending FIFO retains its existing bounded capacity.

Runtime handshake retries remain outside the envelope. A connected caller
may resend only its cached AGREEMENT for a matching authenticated response;
ACP1 limits those replies to one per 100 ms and does not let captured handshake
retries refresh peer liveness. Invalid, replayed and bare runtime controls do
not refresh the idle timer. Normal close, queued close drain and the one-shot
idle-expiry SHUTDOWN all use authenticated envelopes.

## Evidence and review still required

Tests cover an independently computed Python hashlib/hmac wire vector, every
byte tampering, reflection/session/profile separation, truncation and packet
bounds, replay-window edges, forged high counters, provider failures, strict
legacy rejection, sync/async sockets, CTR/GCM rotations, deferred UDP bytes,
MSS-bounded sparse NAKs, runtime state/liveness admission and KM retries.
Rendezvous tests cover cookie binding/profile separation, final-proof loss,
bare and signed early-packet rejection, bad proofs, both resolved roles,
IPv4/IPv6, synchronous/asynchronous setup, rotation and unsupported peers.
Group tests cover Broadcast/Backup, CTR/GCM rotation, late joins, replacements,
strict policy, UDP membership/path/standby tampering, member replay isolation
and standby authentication before monitoring mutations. Installed cross-provider
peers additionally cover both group types with all key sizes and replacement.
Group Rendezvous tests cover IPv4/IPv6, CTR/GCM, synchronous/asynchronous setup,
independent sequence origins, opposite member roles, late joins, replacement,
clock/deadline separation, final-proof loss and real-wire tampering. The isolated
provider matrix creates a fresh paired member during a 512-message bidirectional
transfer and retires the original path.
The optional fuzz target exercises raw and locally signed envelope inputs under
ASan/UBSan. OpenSSL/Mbed TLS cross-provider peers exercise bidirectional rotation
for 16/24/32-byte DATA keys in Caller/Listener, Rendezvous and both group modes. Windows BCrypt qualification remains CI-dependent.

These are implementation checks, not independent cryptographic review. Review
must assess KDF strength/key separation, negotiation/transcript coverage,
replay/loss behavior, lifecycle ordering, coverage of future controls and
resource/performance limits before any supported-profile decision. No upstream
implementation source or private ACP draft was used; the code is independently
authored from the public issue and [RFC 2104](https://www.rfc-editor.org/rfc/rfc2104)
/[RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) primitive contracts.
