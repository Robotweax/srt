# Windows BCrypt backend

Version 0.3.7 supports Windows x64 BCrypt as an explicit opt-in. Select
`ROBOTWEAX_SRT_CRYPTO_BACKEND=bcrypt` to use Windows CNG. OpenSSL is the
default on every platform. Win32 and ARM64 BCrypt remain experimental.

The x64 review covered HMAC and CNG failure paths, encrypted interoperability,
installed consumers and provider teardown. A historical setup timeout remained
unexplained after 40 successful direct transfers on the tested commit.
[Qualification and sign-off](https://github.com/Robotweax/transport/issues/450#issuecomment-7382249285).

Starting with 0.2.4, applications can identify the loaded library's backend
with the read-only `SRTO_ROBOTWEAX_CRYPTO_BACKEND` extension through
`srt_getsockflag()`. See [runtime backend identification](socket-options.md#identify-the-loaded-crypto-backend).
Do not infer the loaded backend from version numbers or installed headers.

```powershell
cmake -S . -B build-bcrypt -A x64 -DROBOTWEAX_SRT_CRYPTO_BACKEND=bcrypt
cmake --build build-bcrypt --config Release --parallel 2
```

Use a separate build directory for each backend. BCrypt is rejected on non-Windows
platforms and unknown backend values are errors. BCrypt builds link the native
`bcrypt` system library and do not discover or require OpenSSL. Installed CMake
and pkg-config metadata reflect the selected provider.

The Windows SDK has separate BCrypt and OpenSSL installers. Each contains
public headers, static Debug and Release libraries for Win32, x64 and ARM64,
and an MSBuild property sheet. The BCrypt SDK links the Windows system
library. The OpenSSL SDK bundles its dependency and license.
[Windows SDK packaging](https://github.com/Robotweax/transport/blob/main/packaging/windows/README.md).

## Implementation boundary

The existing internal `CryptoProvider` contract is used unchanged:

- System-preferred CNG RNG and PBKDF2-HMAC-SHA1 for SRT key establishment.
- AES-CTR constructed from batched AES-ECB counter blocks, incrementing the
  entire 128-bit counter big-endian. No padding and no packet-path C++ allocation.
- RFC 3394 AES key wrap/unwrap using the AES block primitive and A6 integrity
  register. Temporary unwrapped material is erased and is not exposed before
  integrity validation succeeds.
- Native AES-GCM with 12-byte IV, 16-byte tag, AAD and exact in-place operation.
  Authentication failures erase the entire destination, as required by the
  existing provider contract. Enabling the backend does not enable the separate
  experimental AEAD public API option.
- Per-cipher CNG key handles, destroyed before their algorithm handles. No shared
  mutable key or packet state. Session ownership rules remain unchanged.
- Under `ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_PEERAUTH=ON`, NIST P-256 ECDH
  (`BCRYPT_ECDH_P256_ALGORITHM` with `BCRYPT_KDF_RAW_SECRET` little-endian to
  big-endian conversion) and ECDSA (`BCRYPT_ECDSA_P256_ALGORITHM` fixed-width
  64-byte `r || s`), paired with constant-time scalar/point validation and
  fixed-base public-key derivation (`src/p256_math.hpp`) for complete
  `BCRYPT_ECCPRIVATE_BLOB` imports without OpenSSL. Temporary key blobs,
  digests, and shared secrets are erased with `SecureZeroMemory`.

## Qualification status

The `windows_bcrypt` job in `.github/workflows/ci.yml` (`Required CI gate`)
builds x64 Release variants (and `Win32`/`ARM64` cross-builds on full
validation) with OpenSSL discovery explicitly disabled. Win32/x64 run existing provider known-answer tests
and crypto-session tests. ARM64 is compile/link-only. Installed C/C++ consumers
also build without OpenSSL discovery. A separate x64 test-only executable links
both providers for byte-for-byte comparison, including counter rollover, partial
blocks, batch boundaries, all AES key sizes, key wrap, GCM tags, in-place data and
bad-tag rejection. OpenSSL in that executable is an oracle, not a runtime
dependency of the BCrypt SRT library.

The dedicated CI also covers x64 Shared/Release and Shared/Debug builds of both
Robotweax backends, installed C/C++ consumers and separately linked public-API
peers. Each peer loads its own adjacent Robotweax DLL. Existing harnesses test
bidirectional CTR with rotation, GCM (including rendezvous), and the encrypted
FileCC base profile. For experimental `PEERAUTH` (`ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_PEERAUTH=ON`),
the `windows_bcrypt` job also runs the `peer_auth_*` (including M2 Gate 1
crypto/replay, M2 `GROUP_BOUND` handshake/deferred admission, and M4
cookie-valid flood hardening), `parallel_listener_setup_*`, and `acp1_*` CTest
suites natively on x64 BCrypt, differential OpenSSL/BCrypt P-256 comparisons
and CNG P-256 fault-injection/handle-leak checks (`compare_providers` and
`provider_failures`), and a `2x2` OpenSSL/BCrypt public-API interoperability
matrix covering unicast (`HYBRID_PSK + ACP1`, `PASSWORDLESS + ACP1`,
`COMPAT_NO_ACP1`), M2 public `GROUP_BOUND` Broadcast/Backup (`0x05`/`0x07`),
mixed `GROUPCONNECT=1` listeners, and mode-mismatch rejections. The Release job additionally builds the pinned Haivision
1.5.7 reference (`899348d8318eb9a3c5a5b6ec43c4a1114288773a`) locally and runs
CTR interoperability. No reference binaries are uploaded.

The dedicated `robotweax_srt_peer_auth_flood_tests` process checks media
delivery while the listener reports pending setups. It records unanswered
attempts as inconclusive. A separate deterministic test verifies callback
counts and admission decisions. On Windows the unicast case compares peak
working set with the pre-workload working set, allowing 16 MiB of growth.
Linux and macOS use peak resident memory. Sanitizer runs report the memory
check as excluded because instrumentation changes allocation costs.

The original BCrypt qualification jobs passed for commit
`5c428c82f25e20f77806cd37fe448d9ef56e4ca2` in
[PR #19](https://github.com/Robotweax/transport/pull/19), and their results were reviewed
on 2026-09-10. The selected standard CI checks, including platform builds,
sanitizers, reference interoperability and FFmpeg integration, also passed.
This supports merging the opt-in experimental backend; it is not a production
qualification or an independent cryptographic audit.

### Open intermittent setup observation

[Run 34444279850](https://github.com/Robotweax/transport/actions/runs/34444279850)
failed in the first Release AES-128 CTR baseline: the BCrypt caller timed out
(`reject_reason=16`), while the OpenSSL listener had accepted a connection but
received no payload. This is an unresolved setup observation, not a confirmed
cryptographic calculation failure or a proven fix.

On commit `087d3a3866870a17ab3af31e7deab27596c749f1`,
[diagnostic run 34444918718](https://github.com/Robotweax/transport/actions/runs/34444918718)
completed ten alternating direct/handshake-proxy pairs, each in both directions:
20 invocations and 40 successful transfers, with no reproduced failure. The
regular CI also passed. The proxy changes scheduling, so traced successes do
not replace direct controls. These results do not establish a failure-rate
bound or resolve the original timeout. The temporary repetitions were removed
to avoid recurring CI costs; normal baseline checks and timeouts remain intact.
The diagnostic recipe remains available in that commit. Reinvestigate with
direct controls and handshake traces if the setup failure recurs.

Before recommending or making this the Windows default, complete:

1. Broader error-path/input-size parity review, including injected CNG failures.
2. Expanded encrypted public-API interoperability with OpenSSL/Haivision peers,
   including rotation, retransmission, file mode and AEAD preview.
3. Non-x64 Shared/Debug coverage beyond the existing compile/link and static tests.
4. Serial benchmarks against assembler-enabled OpenSSL on the same hardware;
   no speedup is claimed from the historical numbers in issue #13.
5. Native ARM64 execution and a focused cryptographic implementation review.

## Planned Windows-default transition

### Manual runtime and performance evidence

Dispatch `timing-diagnostics.yml` with `investigation=windows-bcrypt-qualification`
on the revision under review. This runs only the two Windows BCrypt
qualification jobs:

- Native `windows-11-arm` builds and executes ARM64 provider/crypto tests and
  injected CNG failures in Release and Debug. This is not full ARM64 application
  or network qualification.
- The x64 job builds checksum-identifiable, pinned, assembler-enabled OpenSSL
  using the SDK recipe, runs comparison tests, then measures the providers
  serially. Five rounds alternate provider order. CSV reports median, nearest-rank
  p95 and mean of 2,000 calls after 200 warm-ups for each AES key size, 1,200/1,316
  byte payload, CTR transform and GCM seal/open. Cipher preparation is excluded;
  clock overhead is included. Synthetic keys/nonces are used only for this test.

Logs, build settings and CSV are retained for seven days; no dependency binaries
are uploaded. Preserve reviewed evidence before expiry. Shared-runner scheduling,
CPU frequency and power management are not controlled. These measurements are
diagnostics, not an automatic performance gate, throughput guarantee or proof of
equivalence under production load. No default is changed by a successful run.

The Windows comparison project includes a separate `provider_failures` test
executable that injects an unsuccessful CNG status into algorithm opening,
property setup, key creation, encryption/decryption, RNG and PBKDF2 calls.
It checks setup failure, handle cleanup, CTR failure after a completed batch,
GCM destination/tag erasure and key-wrap failure with no committed output.
The interposition is compiled only into that executable; production binaries
contain no injection hooks. It does not simulate every CNG status, allocation
failure, cleanup failure or provider implementation, and is not an independent
cryptographic review. Execution evidence must come from Windows CI.

The transition is not enabled yet. Qualification must precede changing the
default; a successful retry of a setup timeout does not explain its cause.
The provider comparison also checks invalid GCM nonce/tag lengths, short
output buffers and failed authentication, comparing both errors and output
storage against OpenSSL. These checks do not inject CNG failures.

Implementation acceptance criteria:

- Select BCrypt only for fresh Windows configurations. Preserve explicit
  `ROBOTWEAX_SRT_CRYPTO_BACKEND=openssl` and existing cache selections; never
  silently fall back between providers. Other platforms retain OpenSSL.
- Exercise the implicit Windows default with OpenSSL discovery disabled,
  including installed static/shared consumers. Keep a smaller explicit OpenSSL
  compatibility job and the cross-provider interoperability tests.
- Make SDK construction, MSBuild properties and package validation backend-aware.
  BCrypt bundles must neither require nor ship `libcrypto.lib`; OpenSSL bundles
  retain their exact dependency and license. Record the backend in build metadata
  and reject mixed-backend variant bundles.
- Keep the installer candidate designation until installer qualification is
  complete. A backend-default change alone does not qualify the installer.
- Record native ARM64 execution, failure-injection and performance evidence
  separately. Compile/link success is not runtime validation, and no performance
  advantage over OpenSSL is assumed.

References: [Issue #13](https://github.com/Robotweax/transport/issues/13),
[BCryptEncrypt](https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/nf-bcrypt-bcryptencrypt),
[CNG key ownership](https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/nf-bcrypt-bcryptgeneratesymmetrickey).
