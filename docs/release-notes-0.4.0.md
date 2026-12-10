# Robotweax Transport 0.4.0 — Haivision 1.5.7 alignment, path MTU and transport fixes

Robotweax Transport is the new name for Robotweax SRT. It independently implements
the Secure Reliable Transport (SRT) protocol. SRT is a trademark of Haivision.

To upgrade from 0.3.7, keep the same package identifier (including the
`robotweax-srt` Homebrew formula). On Windows, run the 0.4.0 SDK installer
for each installed crypto backend. It reuses the registered installation
directory and backend-specific SDK environment variable.

The shared-library ABI moves to **0.4** and `srt_getversion()` still reports
SRT API 1.5.7. The exported C symbols and existing C layouts are unchanged from
0.3.7, but several API results changed to match Haivision SRT 1.5.7, so
applications and dependencies must be rebuilt against the 0.4 package.
Connection groups default to off. OpenSSL remains the default crypto backend.
The [changelog](../CHANGELOG.md) lists every change with its pull request.

## Migration checks

| Area | What changed and what to check |
| --- | --- |
| `srt_connect_callback` ([#551](https://github.com/Robotweax/transport/pull/551), [#580](https://github.com/Robotweax/transport/pull/580)) | The callback reports asynchronous setup failures and established-connection breaks only. It no longer fires on a successful non-blocking connect or on local `srt_close`. Wait for `SRT_EPOLL_OUT \| SRT_EPOLL_ERR` and confirm `SRTS_CONNECTED` with `srt_getsockstate`; a failed setup can also signal OUT. The callback can now be installed, replaced or cleared while connecting or connected. |
| Epoll | A closed socket or group reports `SRT_EPOLL_ERR` once, if watched, and its subscription is then removed. `srt_epoll_wait` returns the number of all ready events, including those that did not fit the output arrays; use each output array’s returned count to iterate over the descriptors written. `srt_epoll_add_usock` and `srt_epoll_update_usock` fail with `SRT_EINVSOCK` for a closed socket. |
| `srt_listen` and send limits | Calling `srt_listen` again on a listening socket replaces its backlog and returns 0. With Live congestion control and `SRTO_TSBPDMODE=0`, `srt_sendmsg` rejects a message above the LiveCC payload limit with `SRT_EINVALMSGAPI`. `srt_sendmsg2` rejects a non-zero `srctime` earlier than the connection start time. |
| Short message reads | LiveCC and TSBPD message receives need a buffer of at least the configured maximum payload; a smaller buffer returns `SRT_EINVALMSGAPI` and leaves the message queued. |
| Live close with linger | With `SRTO_LINGER` enabled, a Live TSBPD sender allows time for peer playout after the final ACK, within the linger deadline. With `SRTO_SNDSYN=true` the close call waits. With `SRTO_SNDSYN=false` it can return in `SRTS_CLOSING` and the lifecycle worker waits. Live defaults to linger off. |
| Static linking from C | The static `robotweax-srt.pc` lists the C++ runtime in `Libs.private`. Use `pkg-config --static --libs robotweax-srt`. |
| Deferred send key ([#575](https://github.com/Robotweax/transport/pull/575)) | An encrypted socket that has not queued outbound DATA reports `SRTO_SNDKMSTATE == SRT_KM_S_SECURING` until its first send (unless `SRTO_SENDER=1`, session authentication, peer authentication, or a shared multicast transmit schedule is active; `SRTO_SENDER` set on a listener is inherited by accepted sockets). Require `SRTO_RCVKMSTATE == SRT_KM_S_SECURED` and accept `SRT_KM_S_SECURED` or `SRT_KM_S_SECURING` for `SRTO_SNDKMSTATE` (queued DATA is held until key confirmation with no plaintext fallback), or set `SRTO_SENDER=1` on both sides. |
| Windows CMake target macros ([#494](https://github.com/Robotweax/transport/pull/494)) | The installed `RobotweaxSRT::srt` CMake target no longer exports `NOMINMAX` or `WIN32_LEAN_AND_MEAN` to consumers. `<srt/srt.h>` still defines both when included before `<winsock2.h>` / `<windows.h>`; Windows consumers that include Windows headers earlier must define them themselves. |

## Transport and interoperability

- **Live timing.** The TSBPD drift tracer no longer moves the delivery clock
  for dispatch delay or short receiver stalls; real drift is still corrected
  within the existing bounds ([#585](https://github.com/Robotweax/transport/pull/585)).
  With `SRTO_TSBPDMODE=0` the socket still sends TSBPD timestamps, as Haivision
  SRT does ([#576](https://github.com/Robotweax/transport/pull/576)).
- **Don't-Fragment and path MTU.** New `SRTO_ROBOTWEAX_DONTFRAG` and read-only
  `SRTO_ROBOTWEAX_PMTU_STATS` options, with IPv6 and Windows dual-stack support.
  A datagram refused for its size counts as sent and lost instead of breaking
  the connection, as in Haivision SRT 1.5.7. The UDP bridge validates RTP
  framing with `--payload-format rtp`. See the [RTP-over-SRT guide](rtp-over-srt.md).
- **Security.** Rendezvous cookies are keyed by a random secret instead of an
  unkeyed hash of public values ([#578](https://github.com/Robotweax/transport/pull/578)).
  The public listener drops HSv5 `CONCLUSION` requests with socket ID 0.
  A caller reports `SRT_REJ_ROGUE` for a zero-ID response. The listener replays
  its handshake response only for a request with the admitted initial sequence
  number ([#599](https://github.com/Robotweax/transport/pull/599)). Socket-option
  passphrase copies are cleared once the session is established. An active
  passphrase-based crypto session retains its own copy for key derivation.
- **Close.** After the final ACK, SHUTDOWN is sent ahead of queued DATA, as in
  Haivision SRT ([#591](https://github.com/Robotweax/transport/pull/591)).
- **Encryption.** A receive-only encrypted socket sends its directional KMREQ
  when it first sends, which avoids unsolicited key exchanges with gosrt
  ([#575](https://github.com/Robotweax/transport/pull/575)). Session authentication
  works with OpenSSL 3.0.2 as shipped by Ubuntu 22.04 ([#540](https://github.com/Robotweax/transport/pull/540)).
- **Groups.** A Backup replacement member replays messages sent during an
  outage from the oldest unacknowledged message still held
  ([#574](https://github.com/Robotweax/transport/pull/574)).
- **FEC.** A rejected recovery no longer stops the remaining reconstructions or
  their loss reports ([#593](https://github.com/Robotweax/transport/pull/593)).
- **Performance.** The socket registry is sharded and hot paths avoid
  allocations ([#535](https://github.com/Robotweax/transport/pull/535) and related
  changes).

## Experimental features

Group Authentication (AG1) for Backup groups, pinned-key peer authentication,
ACP1, hybrid control and UDP segmentation remain experimental. Each needs its
build option and compatible peers, and all default to off. AG1 members never
refresh their traffic keys: a member ends cleanly with a reported reason after
2^24 sequence numbers. See [connection groups](connection-groups.md),
[peer authentication](peer-authentication.md) and [ACP1](experimental-acp1.md).

## Qualification

Run full CI, including the FFmpeg, GStreamer, VLC and OBS suites, and qualify
the unsigned Windows SDK installers on the frozen product commit. Pin the
0.4.0 source manifest and packaging recipes to that commit, merge them to
`main`, and qualify them with the Packaging workflow. Push the annotated
`v0.4.0` tag only after these checks pass. The tag must point to the frozen
product commit named in the manifest. See the [0.4.0 packaging
checklist](release-process-0.3.5.md#5-subsequent-workflow-and-minor-version-packaging-notes-037--040).
