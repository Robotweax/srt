# RTP over SRT (Live Message carriage and external dual-path merge)

This document defines the tested carriage profile for transporting RFC 2250 §2
RTP/MPEG-TS datagrams over Robotweax Transport's existing Live Message API without
SRT wire-protocol extensions, summarizes verified interoperability boundaries
against pinned Haivision SRT `v1.5.7`, and outlines the bounded external
dual-path merge pattern.

**Qualification baseline:** Local evaluation dated 7 December 2026 against
Robotweax Transport `v0.3.7` (`9b5d629dd3da6e08508aa8f2cbe460c5e1fc1e69`),
development `main` (`fd404edfbd7b6ecd201d7575ed31259c938ad9db`), and unmodified
Haivision SRT `v1.5.7` (`899348d8318eb9a3c5a5b6ec43c4a1114288773a`).
All tests used unencrypted, non-FEC, constant-bitrate H.264/AAC MPEG-TS
(20 Mbit/s CBR, 90 kHz RTP clock, PT=33) over single-host loopback (macOS) and
single-host 1,500-byte MTU Docker routed bridges (Linux `aarch64`).

This document does **not** claim:

- SMPTE ST 2022-7 compliance or third-party vendor gateway interoperability;
- physical WAN path diversity from single-host container tests; or
- coverage for RTCP, SRTP, RTP header extensions/padding/CSRC, dynamic session
  signalling, encryption, FEC, or jumbo `SRTO_MSS > 1500`.

## 1. Single-leg carriage contract

Carry **one complete RTP datagram** (RTP header plus payload, without outer
IP/UDP headers) in **one SRT Live Message** using `srt_sendmsg2` and
`srt_recvmsg2`. Do not rewrite RTP headers, strip padding, repacketize TS
packets, or split a single RTP datagram across multiple SRT messages.

Required socket configuration on **both** sender and receiver (order matters):

```c
int transtype = SRTT_LIVE;
bool msgapi = true;
int payload_size = 1328; /* 7 TS packets (1316 B) + 12 B RTP; or 1140 for 6 TS */
int mss = 1500;
int npd = ROBOTWEAX_SRT_EXTENSION_OFF;

srt_setsockflag(sock, SRTO_TRANSTYPE, &transtype, sizeof(transtype));
srt_setsockflag(sock, SRTO_MESSAGEAPI, &msgapi, sizeof(msgapi));
srt_setsockflag(sock, SRTO_MSS, &mss, sizeof(mss));
/* MUST be set AFTER SRTO_TRANSTYPE, which resets SRTO_PAYLOADSIZE to 1316. */
srt_setsockflag(sock, SRTO_PAYLOADSIZE, &payload_size, sizeof(payload_size));
/* Keep null-packet deletion OFF for RTP-encapsulated payloads. */
srt_setsockflag(sock, SRTO_ROBOTWEAX_NPD_POLICY, &npd, sizeof(npd));
```

Additional receiver requirement:

- Pass a receive buffer of **at least `1,456` bytes** (or the full configured
  maximum message size, e.g. `2,048` bytes) to `srt_recvmsg2`. Never pass a
  `1,316`-byte buffer when a peer might transmit `1,328`-byte RTP datagrams;
  see the Haivision silent-truncation boundary below.
- `SRTO_PAYLOADSIZE` is **not** negotiated during the SRT handshake. Both ends
  must be provisioned with explicit matching sizes. Never rely on
  `SRTO_PAYLOADSIZE=0`.
- Keep `SRTO_ROBOTWEAX_NPD_POLICY` set to `OFF` (its default): NPD targets
  raw aligned 188-byte MPEG-TS and reduces the `SRTO_PAYLOADSIZE` ceiling by
  one byte when enabled.
- Treat `SRT_MSGCTRL.srctime` as a process-local monotonic clock; it is not a
  wall-clock timestamp and must not be compared directly against packet capture
  timestamps or RTP media timestamps.
- If the sender runs in SRT **Listener** mode and interoperates with a
  Haivision `v1.5.7` **Caller**, allow a short post-`srt_accept()` settle delay
  (e.g. `25 ms`) before transmitting single-packet or non-continuous bursts;
  see §3.

## 2. Size trap and MTU / overhead accounting

Seven 188-byte MPEG-TS packets equal `1,316` bytes **before** RTP — exactly
the stock SRT Live default (`SRT_LIVE_DEF_PLSIZE`). Adding a minimal 12-byte
RTP header makes the SRT message **`1,328` bytes**, exceeding the default by
12 bytes.

Header overheads for Live DATA packets (no AES-GCM tag, no FEC header):

- **IPv4:** `20 B` IPv4 + `8 B` UDP + `16 B` SRT DATA = **`44 B`**
- **IPv6:** `40 B` IPv6 + `8 B` UDP + `16 B` SRT DATA = **`64 B`**

| Profile | TS pkts | RTP payload (B) | IPv4 packet (B) | IPv6 packet (B) | Fits 1,500 B MTU | Fits 1,350 B tunnel | Fits 1,280 B IPv6 min |
| --- | :---: | ---: | ---: | ---: | :---: | :---: | :---: |
| 7 TS raw (control) | 7 | 1,316 | 1,360 | 1,380 | Yes | No | No |
| **7 TS + 12 B RTP** | **7** | **1,328** | **1,372** | **1,392** | **Yes** | **No** | **No** |
| **6 TS + 12 B RTP** | **6** | **1,140** | **1,184** | **1,204** | **Yes** | **Yes** | **Yes (+76 B)** |
| IPv4 Live max (`MSS=1500`) | — | 1,456 | 1,500 | — | Yes | No | — |
| IPv6 Live max (`MSS=1500`) | — | 1,436 | — | 1,500 | Yes | No | No |

If a path carries tunnel/PPPoE/IPsec overhead, traverses a `1,280`-byte IPv6
minimum MTU link, or uses RTP CSRC lists / header extensions, reduce
packetization (for example, `6 TS = 1,140 B` RTP) rather than assuming
`1,328 B` fits unfragmented. AES-GCM adds a 16-byte authentication tag and
reduces the payload ceiling accordingly.

### Path MTU and IPv4 fragmentation

By default on Linux, neither Robotweax `v0.3.7` nor Haivision `v1.5.7` sets
`IP_PMTUDISC_DO` (`Don't Fragment` forced). Over a routed `1,350`-byte egress
hop, sending `1,328`-byte RTP (`1,372`-byte IPv4) triggered one ICMP
Fragmentation Needed (`MTU=1350`) message, after which Linux's default
`IP_PMTUDISC_WANT` silently fragmented every subsequent SRT packet into two
IPv4 fragments (`DF=0`) with zero SRT API error (`1,500 → 3,000` frames). The
`1,140`-byte (6-TS) profile passed the same hop with zero fragmentation
(`max_ip=1,184 B`, `DF=1`).

An accepted `SRTO_PAYLOADSIZE` socket option only enforces the local API limit;
it does not verify path MTU. To fail visibly instead of fragmenting silently,
verify the path with captures or enable the opt-in Don't-Fragment socket option
(`SRTO_ROBOTWEAX_DONTFRAG = 1`, `PRE_BIND`, default `0`) and monitor
`SRTO_ROBOTWEAX_PMTU_STATS` (`ROBOTWEAX_SRT_PMTU_STATS_V1`), which counts
datagrams refused with `EMSGSIZE` / `WSAEMSGSIZE` (dropped as lost without
breaking the connection) alongside `dontfrag_active`, `last_refused_bytes`, and
`last_system_error`. See [Socket options](socket-options.md) and
[Statistics](statistics.md).

## 3. Verified interoperability boundaries (`v0.3.7` / `main` ↔ Haivision `v1.5.7`)

Single-leg transfers passed across all four provider pairings (`rw→rw`,
`rw→hv`, `hv→rw`, `hv→hv`) and both caller/listener orientations with explicit
equal `SRTO_PAYLOADSIZE`. The following boundary behaviors differed and must be
accounted for by applications:

| Boundary | Robotweax Transport | Haivision SRT `v1.5.7` | Operational guidance |
| --- | --- | --- | --- |
| `1,328 B` sent to default `1,316 B` RX with `1,316 B` buffer | **Truncates** to `1,316 B`, consumes packet, and returns `1316` with no API error (matching `v1.5.7` when buffer `>=` local `SRTO_PAYLOADSIZE`; Live socket and group buffers `<` the selected receiver’s `SRTO_PAYLOADSIZE` fail unconsumed with `SRT_EINVALMSGAPI`) | **Silently truncates** to `1,316 B`, consumes packet, returns `1316` with no API error (logs `copied only 1316/1328 bytes`) | Always set explicit `SRTO_PAYLOADSIZE` on both peers and pass `>=1,456 B` RX buffers |
| `SRTO_PAYLOADSIZE = 0` | Readback and connected limit = `1,316 B` | `0` pre-connect; `1,456 B` when connected | Never use `0`; always pass an explicit byte size |
| `SRTO_TRANSTYPE = SRTT_LIVE` after `SRTO_PAYLOADSIZE` | Resets `SRTO_PAYLOADSIZE` to `1,316 B` | Resets `SRTO_PAYLOADSIZE` to `1,316 B` | Always set `SRTO_TRANSTYPE` first |
| IPv6 `SRTO_PAYLOADSIZE = 1456` (`MSS=1500`) | Clamps to `1,436 B` (64 B overhead) | Leaves readback at `1,456 B`; `hv→hv` IPv6 self-dropped `1,456 B` in `6/6` probes | Cap IPv6 payload at `<= 1,436 B` |
| Negotiated reduced `MSS = 1280` vs `PAYLOADSIZE = 1328` | Clamps readback to `1,236 B`; rejects `1,237`/`1,328 B` with `SRT_EINVALMSGAPI` (`5009`) | Keeps readback at `1,328 B`; rejects `1,237`/`1,328 B` with `SRT_ELARGEMSG` (`5012`) | Neither splits Live messages |
| Listener sends immediately after `srt_accept()` to remote Caller | `0` packet-0 drops when Robotweax is caller | Haivision **as caller** drops immediate packet 0 (`rtx=1` in continuous streams; lost in single-packet probes) | Wait `~25 ms` after `srt_accept()` before sparse/single-packet sends |
| `0`-byte `srt_sendmsg2` | Fails with `SRT_EINVPARAM` (`5003`) | Returns `0` | Never transmit empty Live messages |
| `SRTO_MSS > 1500` | Rejected (fixed receive storage ceiling is `1,500 B`) | Accepted | Do not configure jumbo MSS with Robotweax `0.3.x` |

## 4. Dual-path RTP merge pattern (external adapter)

Redundant RTP-over-SRT delivery duplicates packets **after** RTP packetization
so both independent SRT Live sessions carry identical SSRC, RTP sequence
numbers, timestamps, and payload bytes. De-duplication, reordering, conflict
detection, and deadline management belong in a **bounded external gateway
adapter** outside the SRT core:

- **Independent identity spaces:** Deduplicate by `(generation, extended_rtp_seq)`
  using RFC 3550 16-bit rollover extension (`34.50 s` per wrap at `1,899.70 pps`),
  **never** by SRT sequence number.
- **Separate time and packet bounds:** Size both explicitly for the measured
  packet rate; do not inherit another vendor's constants blindly. At
  `20 Mbit/s` CBR TS (`7 TS = 1,328 B` RTP, `1,899.70 pps`), a `1,024`-packet
  window spans **`539.03 ms`** (observed cutoff: `1,023 pkts / 539.0 ms`),
  while `750 ms` of skew requires **`1,425` packets** (`~1.85 MB`).
- **Fail closed on ambiguous identity:** A sender restart (changed SSRC or
  discontinuous sequence jump) must not silently splice old and new epochs.
  Either reject unexpected SSRCs (`reject`) or require an explicit, logged
  confirmation sequence (`confirm-N`) before incrementing `generation`.
- **Exact-byte conflict detection:** Keep a bounded post-emission byte history
  ring (e.g. `4,096` packets) alongside the reorder buffer. If the second leg
  delivers differing bytes for the same `(generation, extended_rtp_seq)`, count
  and alarm on the conflict. Never report a conflicted stream as hitless or
  assume the earliest copy is authoritative.
- **Bandwidth budgeting and shared bottlenecks:** Dual-path doubles base wire
  rate (`20.85 → 41.71 Mbit/s` IPv4 at `20 Mbit/s` TS, before ARQ). On an
  oversubscribed shared `30 Mbit/s` bottleneck, single-leg SRT ran lossless
  while dual-path surged to `~52.3 Mbit/s` offered load with severe losses on
  both `failover` (`2,955–5,163` missed / `9,498`) and `merge`
  (`1,456–1,653` missed / `9,498`, `+300 ms` delay).
- **`SRTO_MAXBW` vs latency stalls:** Unthrottled `SRTO_MAXBW=-1` can mask an
  `800 ms` single-leg outage with `0` SRT drops by bursting retransmissions at
  up to `1 Gbit/s`, hiding a `~707 ms` end-to-end delivery stall (`max ~848 ms`
  vs `~133 ms` merged). Under a realistic `1.25×` rate cap (`26 Mbit/s`), SRT
  drops late packets via `TLPKTDROP` and merge recovers `100%` of the gap from
  the healthy leg with `0 ms` steady-state delay.
- **Compare against single-leg and failover honestly:** For mild random loss
  (`2%`), single-leg SRT ARQ recovers without dual-path cost. For asymmetric
  links where the fast leg fails and returns, simple silence-triggered
  `failover` stays stuck on the slow leg (`+200 ms`), whereas `merge` returns
  to the fast leg once the gap is filled. For simultaneous dual-leg outages,
  merge bounds queue age and reports the exact unrecoverable sequence range.

## 5. Related documents

- [Socket options](socket-options.md)
- [Known limitations](limitations.md)
- [Live UDP/SRT bridge](udp-srt-bridge.md)
- [Statistics](statistics.md)
- [Null packet deletion draft](null-packet-deletion.md)
