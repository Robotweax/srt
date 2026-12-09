# Robotweax Transport v0.4.0 preparation profile

Use this profile for the unreleased source pin `6bebc3dc2bb676b347df97815dc96529f2e558e0` on `main`, after the release-prep PR merged. The tested build declares product/package version **0.3.7**, has ELF SONAME `librobotweax-srt.so.0.3`, and targets Haivision SRT API **1.5.7**. The commit and artifact hashes identify this build. The product version and API version alone do not distinguish it from the published v0.3.7 build. Resolve the final package version, ABI, and evidence from the eventual tag and artifacts. [Pinned build definition][cmake] · [Changelog][changes] · [Release preparation PR][prep]

## Build and verify the provider

Use the namespaced installed package and headers from the selected prefix. For this exact candidate, point `RobotweaxSRT_DIR` at that installation's `RobotweaxSRTConfig.cmake` directory and verify both provenance and the running provider before accepting the build.

```cmake
find_package(RobotweaxSRT 0.3.7 EXACT CONFIG REQUIRED)
target_link_libraries(my_application PRIVATE RobotweaxSRT::srt)
```

OpenSSL is the configured default and the backend used by the local checks. The candidate's static pkg-config metadata now includes the C++ runtime for C linkers. Where used, verify `pkg-config --static --libs robotweax-srt` against the selected install and check the link inputs. Verify the provider even when the API versions match. [Candidate integration guide][integration] · [Provider verification](integration.md#provider-verification)

## Migration checks

| Area | Candidate behavior and qualification |
| --- | --- |
| Nonblocking connect and epoll | Subscribe to `SRT_EPOLL_OUT \| SRT_EPOLL_ERR` and confirm `srt_getsockstate(sock) == SRTS_CONNECTED` before using the socket. Failed setup can signal OUT. The connect callback reports asynchronous setup failures and established breaks. Success and local close cancellation have no callback. A callback can be installed, replaced, or cleared while connecting or connected. Test success, rejection, cancellation, and terminal epoll delivery with the application's actual polling API. If using `srt_epoll_wait`, bound array iteration by the capacities you supplied and use the returned per-array counts. The overall return may count events beyond those arrays. [Candidate API guide][api] · [Changelog][changes] |
| gosrt 0.11.0, encrypted one-way Live | With AES-128-CTR, default key mode, `SRTO_SENDER=0` on the Robotweax receiver, and no rotation, the receiver defers its directional KMREQ until it sends. `SRTO_SNDKMSTATE` can stay `SRT_KM_S_SECURING` on that receive-only socket. The Linux harness verifies this receive profile in both handshake roles. Bidirectional traffic or setting `SRTO_SENDER=1` on the receiver changes the key behavior. Evaluate a supported common profile for that case. The explicit shared-key mode gives up directional key and IV separation. [Candidate encryption guide][crypto] · [v0.3.7 behavior](release-0.3.7.md) |
| Finite Live shutdown | With `SRTO_LINGER` enabled, close can wait for the peer's TSBPD delivery window after the final ACK, bounded by the configured linger time in seconds. Live still defaults to linger off. Verify final media at the real receiver and measure close with the deployed latency and linger values. The native tests cover drain timing, timestamp wrap, and concurrent send. [Changelog][changes] |
| Don't-Fragment, path MTU, and RTP | Qualify `SRTO_ROBOTWEAX_DONTFRAG` and read `SRTO_ROBOTWEAX_PMTU_STATS` on the actual OS, IP family, and network path before selecting a payload budget. For MPEG-TS in RTP use the bridge's `--payload-format rtp` and account for RTP headers. The local RTP fixture checks loopback framing, Don't-Fragment configuration, and rejection. Treat raw TS smoke and real-path qualification as separate checks. [Candidate RTP guide][rtp] |
| Scheduling | The two-shard default and UDP channel affinity still apply at this pin. Size using the [shard decision guide](shards.md) and measure the actual topology. [Pinned scheduler guide][scheduler] |

## Evidence boundaries

Use the [Linux candidate results](validation-linux-0.4.0.md) and [compatibility matrix](compatibility-matrix.csv) for the exact builds and scenarios. The local smoke covers the listed Haivision, packaged GStreamer, and raw-data FFmpeg peers. The pinned FFmpeg, GStreamer, VLC, and OBS ecosystem recipes and customer builds require separate qualification. The Linux VLC release recipe is video-only. The candidate's normal [main CI][ci] passed and skipped those ecosystem jobs. Preserve the [v0.3.5](integration.md) and [v0.3.7](release-0.3.7.md) evidence under their original pins.

## Experimental features

Keep AG1 authenticated Backup, pinned-key peer authentication, and ACP1 in separate experimental scenarios. They require exact feature gates and compatible peers. The experiment descriptions and evidence are scoped to their cited revisions. Consult the candidate [group documentation][groups], [peer authentication guide][peerauth], and [ACP1 guide][acp1]. The [older development snapshot](development.md) has its own pin.

[cmake]: https://github.com/Robotweax/srt/blob/6bebc3dc2bb676b347df97815dc96529f2e558e0/CMakeLists.txt
[changes]: https://github.com/Robotweax/srt/blob/6bebc3dc2bb676b347df97815dc96529f2e558e0/CHANGELOG.md
[prep]: https://github.com/Robotweax/srt/pull/587
[integration]: https://github.com/Robotweax/srt/blob/6bebc3dc2bb676b347df97815dc96529f2e558e0/docs/integration.md
[api]: https://github.com/Robotweax/srt/blob/6bebc3dc2bb676b347df97815dc96529f2e558e0/docs/api-compatibility.md
[crypto]: https://github.com/Robotweax/srt/blob/6bebc3dc2bb676b347df97815dc96529f2e558e0/docs/encryption.md
[rtp]: https://github.com/Robotweax/srt/blob/6bebc3dc2bb676b347df97815dc96529f2e558e0/docs/rtp-over-srt.md
[scheduler]: https://github.com/Robotweax/srt/blob/6bebc3dc2bb676b347df97815dc96529f2e558e0/docs/scheduler-shards.md
[ci]: https://github.com/Robotweax/srt/actions/runs/48172805160
[groups]: https://github.com/Robotweax/srt/blob/6bebc3dc2bb676b347df97815dc96529f2e558e0/docs/connection-groups.md#experimental-authenticated-backup-members
[peerauth]: https://github.com/Robotweax/srt/blob/6bebc3dc2bb676b347df97815dc96529f2e558e0/docs/peer-authentication.md
[acp1]: https://github.com/Robotweax/srt/blob/6bebc3dc2bb676b347df97815dc96529f2e558e0/docs/experimental-acp1.md
