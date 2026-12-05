# Robotweax SRT v0.3.7 integration profile

Pin product v0.3.7 at `9b5d629dd3da6e08508aa8f2cbe460c5e1fc1e69`. The shared-library ABI is 0.3 and the compatible SRT API is 1.5.7. Verify the archive or installed artifact and its loaded provider. For the evidence from v0.3.5, use the [historical profile](integration.md) and its matrix rows. [Release and artifacts][release] · [Tagged release notes][notes] · [Provider verification](integration.md#provider-verification)

## Build and select a provider

Use the installed package and `<srt/srt.h>` from the exact selected prefix.

```cmake
find_package(RobotweaxSRT 0.3.7 EXACT CONFIG REQUIRED)
target_link_libraries(my_application PRIVATE RobotweaxSRT::srt)
```

OpenSSL remains the default. Windows x64 BCrypt is supported as an explicit build choice in v0.3.7. Win32 and ARM64 BCrypt remain experimental. The qualified OBS Windows adapter uses its own isolated legacy-layout `srt.dll`. Preserve the isolation and check the loaded DLL. The platform and backend decision does not extend the OBS profile to other builds. [Installed integration][integration] · [Crypto backends][crypto] · [Windows BCrypt][bcrypt] · [OBS Windows recipe][obs-win]

Use the pinned platform recipes for [FFmpeg][ffmpeg], [GStreamer][gst], [OBS Linux][obs], [OBS macOS][obs-mac], or [VLC][vlc]. The eight ecosystem jobs on the [v0.3.7 final-tag CI][ci] passed at this release commit. The [compatibility matrix](compatibility-matrix.csv) links the exact jobs and records their scope. Treat installed third-party binaries as separate peers, identify their provider, and qualify their actual role, direction, mode and security options. [Compatibility boundary][compat]

## Opt-ins and changed behavior

| Requirement | v0.3.7 decision |
| --- | --- |
| gosrt 0.11.0 Live interoperability | The qualified encrypted lane uses AES-128-CTR without rotation. In default key mode the Linux harness verifies Robotweax sends in both handshake roles. Receiving from the single-key-state peer needs explicit pre-connect `SRTO_ROBOTWEAX_SHARED_HANDSHAKE_KEY`; the harness exercised both roles and directions with it. Shared keys give up directional key and IV separation. Keep that option off unless receive compatibility requires it and the application accepts the trade-off. AES-GCM, groups, Rendezvous, SESSIONAUTH and ACP1 refuse the option. [Tagged encryption guide][encryption] · [Matching-commit gosrt run][gosrt] |
| Standby RTT diagnostics | Supported opt-in for Robotweax-to-Robotweax Backup Live/Message Caller/Listener groups with TSBPD in both directions. Configure participating peers before setup. Read the standby request/echo snapshot for diagnostics. DATA and ACK progress still control failover, and the echo does not authenticate the peer. [Standby RTT contract][rtt] |
| Remote implementation identity | Supported opt-in for Robotweax-to-Robotweax HSv5 Caller/Listener and Rendezvous. Advertising is off by default. Treat the observed name and release as self-reported diagnostics and keep provider proof, capabilities, and authentication independent. [Implementation identity contract][identity] |
| Automatic relative Live pacing | With `MAXBW=0` and `INPUTBW=0`, unfiltered Live without null packet deletion counts SRT DATA framing and the applicable authentication tag. This covers standalone sockets and Backup/Broadcast members, including group history replay. The estimate excludes IP/UDP headers. Externally imported group originals still use payload-only accounting. [Socket options][options] |
| Shutdown | Stop and join application threads that can enter SRT, then release all startup references with `srt_cleanup` before exit. Qualify shutdown and reconnect separately in the normal application. [API compatibility][api] |

For scheduling, use the [shard decision guide](shards.md). The [tagged scheduler guide][shards] retains the two-shard default and fixed UDP channel affinity. For controlled media checks, use the [local smoke](qualification.md#local-clear-live-smoke). Keep that clear loopback evidence separate from encrypted interoperability and production qualification. ACP1, null packet deletion and pinned-key peer authentication remain experimental for this release. [Release boundaries][notes] · [Tagged peer authentication][peer-auth]

[release]: https://github.com/Robotweax/srt/releases/tag/v0.3.7
[notes]: https://github.com/Robotweax/srt/blob/v0.3.7/docs/release-notes-0.3.7.md
[integration]: https://github.com/Robotweax/srt/blob/v0.3.7/docs/integration.md
[compat]: https://github.com/Robotweax/srt/blob/v0.3.7/docs/compatibility.md
[crypto]: https://github.com/Robotweax/srt/blob/v0.3.7/docs/crypto-backends.md
[bcrypt]: https://github.com/Robotweax/srt/blob/v0.3.7/docs/windows-bcrypt.md
[ffmpeg]: https://github.com/Robotweax/srt/blob/v0.3.7/docs/ffmpeg-integration.md
[gst]: https://github.com/Robotweax/srt/blob/v0.3.7/docs/gstreamer-integration.md
[vlc]: https://github.com/Robotweax/srt/blob/v0.3.7/docs/vlc-integration.md
[obs]: https://github.com/Robotweax/srt/blob/v0.3.7/docs/obs-integration.md
[obs-mac]: https://github.com/Robotweax/srt/blob/v0.3.7/docs/obs-macos.md
[obs-win]: https://github.com/Robotweax/srt/blob/v0.3.7/docs/obs-windows.md
[ci]: https://github.com/Robotweax/srt/actions/runs/47157149026
[gosrt]: https://github.com/Robotweax/srt/actions/runs/47147006239
[encryption]: https://github.com/Robotweax/srt/blob/v0.3.7/docs/encryption.md
[rtt]: https://github.com/Robotweax/srt/blob/v0.3.7/docs/standby-rtt-foundation.md
[identity]: https://github.com/Robotweax/srt/blob/v0.3.7/docs/implementation-identity.md
[options]: https://github.com/Robotweax/srt/blob/v0.3.7/docs/socket-options.md
[api]: https://github.com/Robotweax/srt/blob/v0.3.7/docs/api-compatibility.md
[shards]: https://github.com/Robotweax/srt/blob/v0.3.7/docs/scheduler-shards.md
[peer-auth]: https://github.com/Robotweax/srt/blob/v0.3.7/docs/peer-authentication.md
