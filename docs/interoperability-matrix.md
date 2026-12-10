# Interoperability matrix (Robotweax Transport 0.4.0)

**Baseline:** Robotweax Transport **`v0.4.0`** (`31c0293bb99a0a25e6ff5ee3a71ed259913b56ab`, shared-library ABI `0.4`, public SRT API profile `1.5.7`)  
**Last updated:** `2026-12-10`

Robotweax Transport is an independent, open-source implementation of the Secure
Reliable Transport (SRT) protocol. Haivision created, open-sourced, and
maintains the SRT protocol; SRT is a trademark of Haivision.

This matrix summarizes independently reproduced (`E3`) wire interoperability
and direct `libsrt`-replacement results for **Robotweax Transport `0.4.0`**
against pinned external implementations, media servers, applications, and
language bindings. For protocol capability boundaries and build profiles, see
[Compatibility status](compatibility.md), the
[0.4.0 release notes](release-notes-0.4.0.md), and
[Known limitations](limitations.md).

## Status legend

- **Verified** — Independently reproduced over live UDP or direct `libsrt`
  replacement against pinned builds.
- **Verified (with note)** — Interoperates cleanly under a documented socket
  option, role, or upstream version boundary.
- **Gateway only / N/A** — Interoperates through a gateway/bridge; not a native
  SRT wire-protocol target.
- **Untested / Blocked** — Hardware or licensing prerequisite not available.

## 1. SRT protocol implementations (wire interoperability)

| Peer implementation | Tested versions / pins | Integration mode | Status on `v0.4.0` | Verified scope and notes |
| :--- | :--- | :--- | :---: | :--- |
| **Haivision SRT** | `v1.5.7` (`899348d8`), `master` (`266dfb10`), `dev` (`c017a8a3`) | Wire interop (reference `1.5.7` profile) | **Verified** | Caller/Listener, Rendezvous, IPv4/IPv6, Live/Message, FileCC, Stream ID, AES-128/192/256-CTR (with runtime key rotation), 1D/2D FEC, Broadcast and Backup groups (`#3474`/`#3481` reconnect, `#3479`/`#3480` link selection, `#3484`/`#3485` `srt_sendmsg2`, `#3482` closed-listener `CONCLUSION` retry on `dev`; `#3483` remained open on Haivision `master` at test time). `0.4.0` includes Backup cold-replacement replay ([#574](https://github.com/Robotweax/transport/pull/574)), Live linger TSBPD drain ([#579](https://github.com/Robotweax/transport/pull/579)), and `CONCLUSION` socket-ID / replay-ISN hardening ([#599](https://github.com/Robotweax/transport/pull/599)). |
| **GoSRT (`datarhei/gosrt`)** | `v0.11.0`, `v0.13.0`, `main` (`50791e0`, `677e9d5d`) | Wire interop | **Verified (with note)** | Plaintext Live, Stream ID, FEC, and GoSRT `#183` receive telemetry (`50791e0`). `0.4.0` includes zero-length FEC parity rejection ([#497](https://github.com/Robotweax/transport/pull/497)), deferred listener directional `KMREQ` for encrypted GoSRT publishers ([#575](https://github.com/Robotweax/transport/pull/575)), and parity-packet retransmission stat exclusion ([#577](https://github.com/Robotweax/transport/pull/577)). Encrypted reads from single-key-state GoSRT senders require opt-in `SRTO_ROBOTWEAX_SHARED_HANDSHAKE_KEY=1`. |
| **Pure-Rust `srt-rs`** | `569288e8` | Wire interop | **Verified** | `18/18` direct wire suite plus `10/10` bonding group tests (including `srt_accept_bond()`), plaintext, AES-128-CTR, and Stream ID rejection (`1401`). |
| **Go `zsiec/srtgo`** | via `SRS` (`38429be5`) | Wire interop | **Verified** | Plaintext and AES-CTR publish/play; compatible with zero-cookie rejection responses. |
| **Robotweax Transport (self)** | `v0.4.0` | Self-interop | **Verified** | Full HSv5 matrix: Live/File, IPv4/IPv6, Caller/Listener/Rendezvous, AES-128/192/256-CTR and opt-in AES-GCM (including FileCC and 1D/2D FEC over GCM), Broadcast and Backup groups, Standby RTT monitoring, Don't-Fragment / PMTU reporting, and opt-in `SRTO_ROBOTWEAX_SESSIONAUTH`. |

## 2. Media servers, applications, and language bindings

| Ecosystem target | Tested version / pin | Integration class | Status on `v0.4.0` | Verified scope and notes |
| :--- | :--- | :--- | :---: | :--- |
| **MediaMTX** | `v1.22.1` (`1ac538a0`), `main` (`ce2e6605`) | Wire interop (`GoSRT v0.13.0`) | **Verified (with note)** | Static pull, publish, forwarding, H.264/AAC, AES-128-CTR (`SRTO_ROBOTWEAX_SHARED_HANDSHAKE_KEY=1` for encrypted reads). MediaMTX `main` preserves literal `#!::` Stream IDs (`#6653`), redacts listener Stream ID logs (`#6631`), and rejects paths containing `//` (`#6661`). |
| **[FFmpeg](ffmpeg-integration.md)** | `3acec0a1` (source build) | Direct `libsrt` replacement | **Verified** | Live MPEG-TS, plaintext and AES-CTR (`ffprobe` verified); `0.4.0` adds Live linger TSBPD drain on finite streams ([#579](https://github.com/Robotweax/transport/pull/579)). |
| **[GStreamer](gstreamer-integration.md)** | `1.28.7` (`07012552`, Linux) | Direct `libsrt` replacement | **Verified** | Unmodified `srtsrc`/`srtsink` (`srt.pc`), IPv4 Live Caller/Listener, plaintext and AES-128-CTR, reconnect and rejection (`19/19`). |
| **[OBS Studio](obs-integration.md)** | `32.2.2` (`ba2f32bd`, Linux / Win x64 BCrypt / macOS arm64) | Direct `libsrt` replacement | **Verified** | Modules and Qt desktop profiles, native SRT output plus FFmpeg media source, H.264/AAC, plaintext and AES-128-CTR, duplex and reconnect. |
| **[VLC](vlc-integration.md)** | `3.0.24-rc1` (`6de05adc`, Linux headless) | Direct `libsrt` replacement | **Verified** | Live MPEG-TS input Caller/Listener and output Caller, plaintext and AES-128-CTR, reconnect checks. |
| **TSDuck** | `48b54402` (`ROBOTWEAX_SRT_DIR`) | Direct `libsrt` replacement | **Verified** | Live MPEG-TS (`7/7`), plaintext and AES-CTR; `0.4.0` includes Live linger TSBPD drain ([#579](https://github.com/Robotweax/transport/pull/579)). |
| **[`srt-live-transmit`](srt-live-transmit.md)** | `1.5.7` recipe (Linux / macOS / Windows) | Direct `libsrt` replacement | **Verified** | Installed-SDK Live UDP-to-SRT, Caller/Listener, Matrix FEC, ARQ-first, AES-CTR, and invalid-option checks. |
| **SRS** | `38429be5` | Direct `libsrt` replacement and wire interop | **Verified (with note)** | Plaintext, AES-CTR (`libsrt`, `zsiec`, `srt-rs`), Stream ID, IPv4/IPv6. `0.4.0` resolves GoSRT encrypted publish ([#575](https://github.com/Robotweax/transport/pull/575)) and `SRTO_TSBPDMODE=0` send-flag parity ([#576](https://github.com/Robotweax/transport/pull/576)). IPv6 `SRTO_MSS` deducts accurate `64 B` wire overhead (use `MSS >= 1004` for `5 × 188 B` TS payloads). |
| **Lynx Edge** | `8cae6fb6` | Direct `libsrt` replacement | **Verified** | Full parity with Haivision `v1.5.7` (multi-publisher/subscriber, 5 rejection codes, zero leaks). |
| **Gammity** | `f21a97f3` | Direct `libsrt` replacement | **Verified** | `50/50` end-to-end and Linux ABI checks (two Haivision-specific stderr text assertions excluded; wire rejections match). |
| **Restream** | `4d532ef2` (`srt-rs` / `io_uring`) | Wire interop | **Verified** | Live publish, AES-CTR, reconnect. |
| **ZWFM** | `620edf28` (`GoSRT v0.13.0`) | Wire interop | **Verified** | `-race`-clean audio fanout and caller ingest (`1316 B` payloads). |
| **HaishinKit (Swift)** | `0640e1de` | Direct `libsrt` replacement | **Verified** | `43/43` Swift tests unmodified; multi-output fault isolation. |
| **Bilbycast (`bilbycast-libsrt-rs`)** | `052482a7` | Direct `libsrt` replacement (`SrtGroup`) | **Verified** | `51/51` tests (Broadcast caller group initialization fixed before `0.4.0`). |
| **KitePlayer** | `6b8f7520` | Wire interop | **Verified (JVM)** | `23/23` JVM tests including encrypted + lossy paths on default settings. Physical Android device **Untested / Blocked**. |
| **SRTLA (`srtla2`)** | `fbb14592` | Separate multipath / gateway | **Gateway only / N/A** | `3/3` 2-link blackout gateway arms (`300/300`); native SRTLA wire protocol is distinct from SRT Connection Groups. |
| **Nginx Media** | `3d57e82b` | External framework | **Untested / Blocked** | Requires root license grant and isolated x86 performance host. |

## 3. Compatibility boundaries

- **HSv5 only:** Legacy HSv4 connections are rejected deterministically without silent downgrade.
- **Encryption profiles:** The default ABI `0.4` build exposes SRT `1.5.7` (`AES-128/192/256-CTR`). `AES-GCM` requires `-DENABLE_AEAD_API_PREVIEW=ON`; cross-implementation GCM qualification is scoped to `AES-128-GCM` Live/Message, while full `AES-128/192/256-GCM` (including FileCC, FEC, and groups) is qualified Robotweax-to-Robotweax. See [AES-GCM contract](aes-gcm-contract.md).
- **Connection Groups:** Connection groups default to off. Confirmed peer-group IDs stay pinned for the lifetime of a caller group handle (matching Haivision `v1.5.7`; close and create a fresh handle to connect to a recreated peer group, see [Connection groups](connection-groups.md)). Group `srt_listen_callback` requires a nonzero `SRTO_ROBOTWEAX_GROUPDOMAIN`.
- **Single-key-state peers (`GoSRT` / `MediaMTX`):** Set `SRTO_ROBOTWEAX_SHARED_HANDSHAKE_KEY=1` when reading encrypted streams from single-key-state peers.
- **Established endpoints and NAT rebinding:** Established connections retain their authenticated peer IP and UDP port; recover through a new handshake or replacement group member.
- **Experimental features:** Group Authentication (AG1), pinned-key peer authentication, ACP1, hybrid control, and UDP segmentation remain experimental, default-off, and outside the standard Haivision SRT interoperability profile.

## 4. Evidence records

Sealed multi-peer qualification campaigns and compatibility alert addenda are maintained in `Robotweax/srt_network_lab`:

- Initial qualification campaign (`2026-12-07`, 66 planned IDs / 96 records): [`qualification/2026-12-07/10_final_report_and_backlog.md`](https://github.com/Robotweax/srt_network_lab/blob/main/qualification/2026-12-07/10_final_report_and_backlog.md)
- Compatibility alert addendum (`2026-12-08`, 67 runs across 12 builds): [`results/2026-12-08-compatibility-alert-interop/README.md`](https://github.com/Robotweax/srt_network_lab/blob/main/results/2026-12-08-compatibility-alert-interop/README.md)
- Compatibility alert addendum (`2026-12-09`, 90 checks across 8 builds): [`results/2026-12-09-compatibility-alert-interop/README.md`](https://github.com/Robotweax/srt_network_lab/blob/main/results/2026-12-09-compatibility-alert-interop/README.md)
