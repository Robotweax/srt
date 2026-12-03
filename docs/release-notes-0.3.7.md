# Robotweax SRT 0.3.7 — Supported opt-ins and transport fixes

The shared-library ABI remains 0.3 and `srt_getversion()` reports SRT API
1.5.7. Connection groups and identity advertising default to off. OpenSSL
remains the default crypto backend.

## Three supported opt-ins

| Feature | Supported configuration and behavior |
| --- | --- |
| [Windows x64 BCrypt](windows-bcrypt.md) | Select `-DROBOTWEAX_SRT_CRYPTO_BACKEND=bcrypt` to build against Windows CNG. The support decision covers x64. Win32 and ARM64 BCrypt remain experimental. |
| [Standby RTT monitoring](standby-rtt-foundation.md) | Robotweax-to-Robotweax Backup Live Message groups using Caller/Listener with TSBPD in both directions. Monitoring defaults to off. Its request/echo measures RTT for diagnostics. DATA and ACK progress still determine failover. |
| [Remote implementation identity](implementation-identity.md) | Robotweax-to-Robotweax HSv5 Caller/Listener and Rendezvous. An application can advertise a name or a name and release. These self-reported values are for diagnostics and confer no authentication or capability. |

## Transport and interoperability

- Backup rechecks an outstanding DATA response at its deadline, including
  between application writes. Broadcast can acknowledge held DATA when group
  retirement discards the preceding gap. [Backup change](https://github.com/Robotweax/srt/pull/447) and [Broadcast change](https://github.com/Robotweax/srt/pull/449).
- Encrypted connections wait for confirmation before using a new directional
  key. In AES-CTR groups, late copies spanning a whole key generation can no
  longer cause a member to deliver incorrectly decrypted DATA. [Encryption guide](encryption.md).
- Handshake compatibility improves for gosrt peers. For encrypted Caller/Listener
  applications that need to receive from a single-key-state peer, the optional
  `SRTO_ROBOTWEAX_SHARED_HANDSHAKE_KEY` uses the same key and IV in both
  directions. The gosrt 0.11.0 qualification covers AES-128-CTR without key
  rotation. Review the security trade-off and restrictions before enabling it.
  [Interoperability and key selection](encryption.md).
- Receive-gap scanning skips unarmed gaps and avoids repeated walks during
  sensor FEC repair. The 20 ms repair window is unchanged. [Receive-gap change](https://github.com/Robotweax/srt/pull/466).
- Socket, epoll and default-provider lifetime fixes address calls during process
  finalization. Applications should still stop and join threads that can enter
  SRT, then release startup references with `srt_cleanup` before exit.
  [Shutdown contract](api-compatibility.md).

## Experimental features

ACP1 and MPEG-TS null packet deletion (NPD) remain experimental. One Ubuntu
ACP1 Broadcast Rendezvous replacement failed at message 256 on the Mbed TLS
caller / OpenSSL listener AES-192-CTR path. The same-commit retry, 60 traced
repetitions, and all 12 Backup cases passed. The original cause remains open.
[Original job](https://github.com/Robotweax/srt/actions/runs/47114594264/job/144282076256) and [replacement traces](https://github.com/Robotweax/srt/actions/runs/47130172744).

In a Linux ARM64 test with default Live 2×2 FEC, dropping the last nine
originals and their covering parity left messages 132–140 undelivered
through six seconds without further writes, with NPD on and off. Applications requiring proof of delivery need receiver confirmation.
[Terminal-loss test and controls](arq-first-fec.md).

Group Authentication is deferred to v0.4.0. [PR #445](https://github.com/Robotweax/srt/pull/445).
