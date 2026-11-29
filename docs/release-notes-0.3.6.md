# Robotweax SRT 0.3.6 — Sparse Live pacing and listener setup

Connection groups remain off by default. The shared-library ABI is 0.3 and
`srt_getversion()` reports the compatible SRT API version, 1.5.7.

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
