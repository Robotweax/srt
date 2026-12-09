# Testing

Robotweax Transport combines deterministic protocol tests, public API tests,
real-socket integration tests, packaging checks, sanitizers, fuzz targets, and
interoperability profiles. External integrators should run the layers relevant
to their build and deployment rather than treating one loopback transfer as
complete qualification.

## Multicast test interfaces

The IPv6 multicast socket test uses interface index 1 by default. Some Linux
hosts permit joining a group on loopback but do not deliver multicast there.
Select an existing multicast-capable interface explicitly when qualifying such
a host, for example a configured Linux lab interface named `mcast0`:

```sh
export ROBOTWEAX_SRT_TEST_IPV6_MULTICAST_IFINDEX="$(cat /sys/class/net/mcast0/ifindex)"
./build/robotweax_srt_tests --include multicast
```

The value must be a nonzero unsigned interface index; malformed values fail the
test. Selecting an index also makes this case mandatory: missing IPv6 loopback,
an unavailable native send route, or a failed membership is a failure, not a
skip. This setting changes only the test's interface selection and destination
scope. It does not create interfaces, configure multicast routes, or turn an
unsupported environment into a passing qualification. Record route and
interface configuration, failures and skips with the results. A designated
multicast qualification environment must execute its required cases without
skips. IPv6 socket primitive tests alone do not qualify IPv6 dispatch groups.
The IPv4 primitive uses loopback explicitly for membership and sending. On
every platform, an independent native IPv6 socket send probes route availability
before the IPv6 primitive runs. Without an explicit interface selection, only
native send errors `ENETUNREACH`, `EADDRNOTAVAIL` or `ENODEV` (Winsock:
`WSAENETUNREACH` or `WSAEADDRNOTAVAIL`) permit an environment skip. On macOS,
`EHOSTUNREACH` also permits a skip: Darwin reports an unreachable destination
with this [native send error](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/sendto.2.html).
The message records the interface index and system error. Native socket/option errors and
other send errors fail. Once the probe succeeds, every library membership,
send, receive and leave assertion remains mandatory.
Linux native CI jobs create a job-local dummy interface and select its index
through this variable, because Linux loopback need not deliver IPv6 multicast.

The required CI multicast job checks IPv4 loopback dispatch and the public
MPEG-TS sample in plain, CTR and GCM modes on OpenSSL Linux/macOS/Windows,
Mbed TLS Linux, and BCrypt Windows. It requires every named
dispatch regression to execute and rejects skips of required cases, missing
cases, unsuccessful processes and incomplete summaries. A non-required case may
be skipped only for a host limitation listed in `tools/qualify_multicast.py`
with its exact reason; today that is the independent source-IP rejoin case on
hosts without a second assigned IPv4 address, such as hosted Windows runners.
Such a skip is recorded under `environment_skips` in the evidence and leaves
that case unqualified on that host. Evidence records the exact source SHA,
platform, configured backend and logs. Its result participates in the required
CI gate. To run this matrix alone, dispatch the `CI` workflow on the candidate
branch with the `multicast_only` input set to `true`. That focused run does not
replace the full CI suite or qualify IPv6 dispatch, physical networking, scale
or independent cryptographic review.

## Build and run the default suite

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

For multi-config generators:

```sh
cmake -S . -B build
cmake --build build --config Release --parallel
ctest --test-dir build -C Release --output-on-failure
```

Tests are enabled by default through `ROBOTWEAX_SRT_BUILD_TESTS=ON`. Python
3.10 or newer is required when the suite and interoperability harnesses are
built.

## Discover and select tests

List registered tests and labels before selecting a subset:

```sh
ctest --test-dir build -N
ctest --test-dir build --print-labels
```

Run a name-matched subset:

```sh
ctest --test-dir build -R 'package|abi' --output-on-failure
```

Run tests carrying a label:

```sh
ctest --test-dir build -L package --output-on-failure
ctest --test-dir build -L timing --output-on-failure
```

Selection is useful while iterating, but run the complete suite before
publishing a library or changing shared public behavior.

The unfiltered `robotweax_srt_tests` run includes the compatibility cases;
CTest does not repeat that subset in a second invocation. To diagnose only
compatibility cases in a static build, run `./build/robotweax_srt_tests compat_`
(or the executable in the configuration directory of a multi-config build).
An inclusion or exclusion that selects no native cases exits with an error.
Malformed runner arguments also fail instead of silently selecting cases.

CTest runs key-length negotiation, runtime key rotation, GCM public profile
scenarios, paced Sensor sample streams per AES key size, and bounded closed-member
retention cases in separate native partitions. Each case runs
exactly once across the partitions, each retaining a 30-second process deadline.
`robotweax_srt_transport_runtime_tests` selects ordinary `compat_runtime_`
cases while excluding the separately budgeted crypto and loss-range cases.
The main native aggregate excludes that prefix. This avoids cumulative suite
timeouts on Windows Debug and Linux ASan without changing individual assertions,
traffic parameters or the 30-second limit. The Python build-scope guard checks
every registered native case has exactly one partition, including the optional
retransmission-limit build's selection.
Run `ctest --test-dir build -R '^robotweax_srt_key_length_tests$'` to select the
key-length partition; it is also covered by the `encryption` label. In GCM builds,
`robotweax_srt_gcm_profile_tests` selects the public profile scenarios and retains
its own 30-second budget. The three `robotweax_srt_sensor_gcm_aes*_tests`
partitions each retain all 400 bidirectional samples for one AES key size and a
30-second budget, allowing for platform timer coalescing without changing the
Sensor TTL or correctness assertions. The optional retransmission-limit CI
configuration runs all these partitions.

Multicast dispatch uses separate serial partitions for the common, independent
and coordinated cases. Hybrid-control builds also separate startup, conclusions,
control transitions, source errors and rejoin. The direct `multicast_dispatch`
selector still runs the complete profile used by qualification tools. The hybrid
model and native investigation cases have separate budgets, as do the two
multi-receiver fault scenarios. Each native key scenario also has its own
process. Each new CTest partition has a 30-second process
limit. Case filters change only ownership; operation counts, packet comparisons,
playout, confirmation and recovery deadlines are preserved. The optional
retransmission-limit job includes cases moved out of the general aggregate.

To inspect individual case wall times on a POSIX host, enable runner diagnostics:

```sh
ROBOTWEAX_TEST_TIMING=1 ctest --test-dir build -V -R multicast
```

Each completed case emits `[TIME]` with its name and elapsed microseconds,
including cleanup. These are process-budget diagnostics, not packet latency
measurements. The default output is unchanged.

The correlated-prefix repair test checks the aggregate wire envelope at every
observed physical submission. A slow or coarse host may never exhaust credit;
that does not violate the envelope. Frozen-clock budget/coordinator cases force
exhaustion and verify quota waits, while a coarse-clock case checks that all
repairs can obey the envelope with zero waits.

The native crypto recovery regression also drives 32 key announcements before
replaying recorded initial KMREQ material, then requires exact DATA recovery
through four subsequent legitimate announcements. It covers AES-128/192/256,
CTR/GCM, and ordinary/wrapping packet sequences. The 32-announcement value is a
fixture horizon beyond the current bounded histories, not a protocol epoch or
a general replay-protection threshold. The test permits rejection of the old
request so future freshness protection is not constrained to today's acceptance
behavior. It checks recovery, not prevention of the documented long-horizon
replay exposure; it does not qualify UDP injection, Rendezvous, or group modes.

The stale-KMRSP boundary regression covers both a retained initial response
and one evicted after 32 rotations. Across AES-128/192/256, CTR/GCM, and sequence
rollover, duplicate old responses must preserve the pending request, current
selector, packet count, and DATA hold at preannouncement. Only the matching
current response releases DATA; exact payload checks span the selector switch.
This checks response matching and bounded duplicate handling, not authentication
of the runtime control exchange.

Live-UDP long-horizon `KMREQ`/`KMRSP` replay regressions qualify the runtime
compatibility boundary over real loopback UDP sockets (`SRTO_KMREFRESHRATE = 8`,
`SRTO_KMPREANNOUNCE = 2`, `>= 36` rotations):

- `robotweax_srt_kmreq_long_horizon_tests` (`tests/test_kmreq_long_horizon_replay.cpp`)
  runs in default and sanitizer CI builds. It verifies that `SRTO_ROBOTWEAX_SESSIONAUTH`
  (`AES-CTR` and `AES-GCM`) rejects replayed rotation-1 `0x7f03`/`0x7f04` controls
  after `>= 40` rotations without disturbing active receive keys or exact `DATA`
  delivery, preserves idempotent current-epoch retries and response matching
  across dropped/duplicated controls, handles 31-bit packet sequence wrap
  (`0x7ffffff0 -> 0x00000010`) with strict fail-closed negotiation, and checks the
  legacy Haivision-compatible baseline (`SRTO_ROBOTWEAX_SESSIONAUTH = 0`) for
  short-horizon rejection and post-eviction recovery.
- `robotweax_srt_acp1_kmreq_long_horizon_tests` (enabled with
  `ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_ACP1=ON`) qualifies long-horizon `0x7f05`
  replay rejection across Caller/Listener (`v3`, plus stale inner `0x7f03`
  re-wrapped in a fresh outer `0x7f05`), Rendezvous (`v4`), Broadcast/Backup
  Groups (`v5`, including per-member isolation and cross-member replay rejection),
  and Group Rendezvous (`v6`).
- `peer_auth_kmreq_long_horizon_replay_preserves_key_and_data`
  (`tests/test_peer_authentication_exchange.cpp`, enabled with
  `ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_PEERAUTH=ON`) qualifies long-horizon
  `0x7f03`/`0x7f04` replay rejection in `SRTO_ROBOTWEAX_PEERAUTH` (`AES-GCM`).

macOS CI limits compilation to three concurrent jobs. Its full static suites
run timing-sensitive tests serially, then run the process-isolated crypto setup
fault probes with two concurrent CTest slots. The batching helper discovers the
registered tests first, preserves their deadlines, and fails if discovery or
either batch fails. To reproduce that scheduling locally:

```sh
./tools/python tools/run_macos_ci_tests.py --build build --configuration Debug
```

This filtered command does not replace the complete suite or the separate
lifecycle and process-exit tests.

The isolated `robotweax_srt_connection_affinity_model_tests` executable checks
bounded inbox ownership, FIFO admission, command cancellation, timer generations,
close barriers, readiness epochs, and channel-credit accounting using injected
time and explicit owner turns. Build and run it independently with:

```sh
cmake --build build --target robotweax_srt_connection_affinity_model_tests --parallel
ctest --test-dir build -R '^robotweax_srt_connection_affinity_model_tests$' --output-on-failure
```

The model uses a mutex to serialize transitions and a simulated reserved wake
lane. It is excluded from the library and installed headers; its results do not
qualify UDP dispatch, scheduler wake delivery, public API or epoll integration,
or transport performance. It also runs in the thread-sanitizer CI suite.

The separate `robotweax_srt_connection_affinity_allocation_tests` executable
checks the setup allocation and absence of subsequent pool-operation allocations
by interposing global `new`/`delete`. It runs in ordinary and ASan/UBSan builds.
In TSan builds this probe reports a skip because TSan owns those interceptors;
the model's transition tests still run with TSan's own allocation instrumentation.

## CI workflow architecture and build scope

Continuous integration is consolidated into five focused workflows in
`.github/workflows/` (one required core gate, two path-scoped packaging
workflows, and two manual release/diagnostic workflows):

- `.github/workflows/ci.yml` (`Required CI gate`): single source-code pull-request
  and `main` gate governed by `interop/ci_changes.py`, compiler-cached on Linux
  and macOS via `.github/actions/compiler-cache`, covering OpenSSL, Mbed TLS 3.6,
  and supported Windows x64 BCrypt backends.
- `.github/workflows/packaging.yml` and `.github/workflows/windows-sdk.yml`:
  path-scoped DEB/RPM, Homebrew, vcpkg, and Windows SDK packaging checks on
  `packaging/**` pull requests, `v*` release tags, and manual dispatch.
- `.github/workflows/release-integrations.yml` and
  `.github/workflows/timing-diagnostics.yml`: on-demand `workflow_dispatch`
  suites for full media-ecosystem qualification and isolated Linux/macOS/Windows
  timing, throughput, group, 50x identity (`macos-identity-50x`), native Windows
  ARM64/performance (`windows-bcrypt-qualification`), and Windows NPD
  (`windows-npd`) investigations.

`ci.yml` and `interop/ci_changes.py` organize validation into three cadence tiers:

1. **Tier 1 (every C++ PR and `main` push)**: fast hygiene (`changes`, `dco`,
   `documentation`, `format_check`, `python_tests`), default Release builds and
   full `ctest` on Linux/macOS/Windows, consolidated shared-ABI + AEAD preview
   gate (`aead_platform`, running `ENABLE_MAXREXMITBW` static unit partitions,
   the default-configuration shared library, and the shared export manifest
   with PeerAuth on and off on Linux), GCC 15 `-Werror` epoll checks, unified `sanitizers` (ASan + fatal
   UBSan with AEAD, Controllers, Filters, ACP1, Hybrid Control, PeerAuth, AG1
   P1, and AG1 live with its fixtures enabled), concurrency-scoped
   `thread_sanitizer`, and unified `fuzz_smoke` building and exercising all 12
   libFuzzer targets (10,000 runs each; 50,000 seeded runs for peer
   authentication).
2. **Tier 2 (subsystem path-scoped gates)**: `formal_verification` (both ACP1
   and PeerAuth/AG1 ProVerif models when `formal/**` or `tools/*proverif*.py`
   changes), `experimental_qualification` (targeted ACP1, `-L hybrid` + soak,
   PeerAuth/AG1, legacy wire SHA-256, the ACP1 unit tests on Mbed TLS, and
   cross-provider (including Group Rendezvous) and legacy peer harnesses
   when experimental subsystems change, adding Windows timer-off + hybrid checks
   when timer/scheduler files change), `udp_batching` (targeted UDP, multicast,
   and transport partitions on socket/UDP/multicast/epoll changes),
   `mbedtls_backend` (Linux Mbed TLS 3.6 targeted crypto/auth/package checks on
   crypto or package changes), `openssl_floor` (session-authentication and ACP1
   unit tests built against Ubuntu 22.04's OpenSSL 3.0.2 in a container, on the
   same changes; the other Linux jobs link the runner's current OpenSSL),
   `windows_bcrypt` (supported Windows x64 BCrypt
   static, differential comparison, shared consumers, and OpenSSL/Haivision
   encrypted interop on crypto or package changes), `multicast_qualification`
   (5-leg backend matrix on multicast/group/UDP/crypto changes),
   `reference_interop` (21 profiles packed into at most 5 domain shards),
   `gosrt_interop`, and `live_transmit_integration` (Linux on internal `src/`
   edits; 3-OS on public headers, package metadata, or harness edits).
3. **Tier 3 (`v*` release tags, weekly Monday `schedule`, and `workflow_dispatch`)**:
   3-OS `debug_matrix`, macOS Mbed TLS 3.6, Windows BCrypt Shared Debug plus
   experimental `Win32`/`ARM64` cross-builds, cross-OS `experimental_qualification`,
   and 3-OS `live_transmit_integration`. Release tags and manual runs add the
   full ecosystem builds (`FFmpeg`, `GStreamer`, `VLC`, and Linux/Windows/macOS
   `OBS`); the weekly run does not.

Reference preparation builds only the peers required by the selected profiles,
with `ROBOTWEAX_SRT_BUILD_TESTS=ON` (for rollover fixtures) and development tools
explicitly enabled while compiling only the selected peer targets. Unit and
public API tests run in their dedicated validation jobs. The standard interop
peer remains in the artifact bundle; handshake/group and scalability peers are
added when those profiles are selected. Reference Haivision binaries are not
included in workflow artifacts.

Changes confined to the Python launcher and explicitly listed CI unit tests
run Python validation without selecting protocol builds. Changes to the
documentation checker additionally execute the documentation check. These
exceptions do not suppress checks selected by any other changed file.

Public consumer validation distinguishes scopes without losing ABI coverage:

| Changed input | Validation scope |
| --- | --- |
| Public demos and their test harnesses only | Build the demos; run example tests with the default library and with AES-GCM enabled on Linux, macOS, and Windows. Do not build the unrelated native suite or shared AEAD package. |
| Explicitly listed package templates, export/ABI manifests, or package-consumer fixtures | Static and shared package/ABI checks (`aead_platform` including legacy layout relink), Linux Mbed TLS, 3-OS `srt-live-transmit`, and Python/documentation checks. No unrelated protocol interop matrix. |
| Internal `src/` sources | Native Release across Linux/macOS/Windows, unified all-experimental ASan/UBSan, Linux `srt-live-transmit`, and domain-specific subsystem/interoperability gates (`aead_platform` / shared ABI added when `src/compat/` or crypto/API options change). |
| Public `include/` headers | Full 3-OS Release + examples, 3-OS shared ABI + AEAD preview (`aead_platform`), 3-OS `srt-live-transmit`, `gosrt`, and interoperability shards. |
| Top-level CMake, `ci.yml`, classifier, or unknown build/package inputs | Conservative Tier 1 + Tier 2 validation without forcing Tier 3 schedule/release-only matrices (`debug_matrix`, macOS Mbed TLS, OBS platform jobs). |

`core_tests` selects the native suite, while `examples` and `package` select
public-consumer checks. Mixed commits take the union: a demo change never
narrows checks needed by a simultaneous production or timing-harness change.
The `aead_platform` flag independently selects AEAD package/ABI steps; demos
alone still exercise their CTR and GCM modes without those additional builds.
Consumer-only CTest calls reject empty selections, and the required gate rejects
unexpectedly skipped jobs that the classifier selected. Explicit manual runs
always retain the complete validation matrix.

### Explicit full ecosystem validation

OBS Windows integration, OBS macOS integration, OBS Windows desktop and OBS
macOS desktop use the separate `obs_platforms` selection. Ordinary PR and main
pushes never select these four jobs, including broad build-system fallbacks.
They do not select Linux OBS either. To qualify platform integration
changes before merging, dispatch the `CI` workflow manually on that branch.
Manual runs and `v*` release-tag pushes select all four jobs; the weekly run
does not.
Release tags now trigger the core CI matrix as well as the separate SDK workflow.

### Separate pre-release integration suite

A manually requested full `CI` run and a release-tag run already include
FFmpeg, GStreamer, VLC and all OBS profiles.
Do not also dispatch **Release integrations** for the same release merely to
repeat that coverage. Use `release-integrations.yml` when only the complete
ecosystem suite is needed, selecting the exact source ref:

```sh
gh workflow run release-integrations.yml --ref <candidate-branch-or-tag>
```

Automatic pull-request, branch-push and scheduled CI runs exclude the FFmpeg,
GStreamer, VLC and OBS ecosystem builds, even when protocol changes select a
broad test profile. They run only through the explicit Release integrations
workflow, a manually requested full CI run, or a release tag. Required CI uses
the same selection flags, so excluded integration jobs are expected skips.

The workflow runs FFmpeg, GStreamer and VLC on Linux, plus Linux OBS integration
and desktop coverage and the Windows/macOS OBS integration and desktop jobs.
It reuses the pinned sources and test steps from `CI`; there is no second copy
of the integration implementations. The classification summary records the exact
candidate commit. Keep the successful run URL and commit in the release evidence;
any subsequent code change requires a new qualifying run.

This additional workflow has no automatic PR, push, tag, release or scheduled
trigger. Existing selective PR checks and full CI selection remain unchanged.
The required gate fails on a failed, cancelled or unexpectedly skipped integration.
An integration-only run does not count as full core/sanitizer/protocol qualification
or suppress scheduled full CI. Complete the normal release CI and SDK/signing
acceptance separately. This workflow neither publishes artifacts as a release
nor enforces publication approval automatically.

### Avoiding duplicate scheduled full runs

The weekly run checks for a successful full `CI` run on `main` for the exact
same commit, created within the preceding 24 hours. Only push, manual, or
scheduled runs from this repository and workflow qualify. The successful
`Required CI gate` must contain the successful `Full validation selected (v2)`
step, which requires the OBS platform jobs to be selected; a green selective
or broad ordinary PR/main run is not enough. API errors, missing evidence,
unfinished/failed runs, or expired evidence retain the complete matrix.

When evidence qualifies, only classification, the DCO no-op, and the required
gate run. The classification summary links to the original full run. This
scheduled no-op cannot renew the 24-hour window: its full-selection marker is
skipped. Weekly revalidation therefore remains active even on unchanged code.
Deduplication affects scheduled runs only.
Concurrent unfinished runs are not cancelled or treated as evidence; they may
still overlap. Use `workflow_dispatch` when a fresh full run is needed regardless
of recent evidence. No reference binaries or additional artifacts are stored.
Evidence is read through GitHub's [workflow runs API](https://docs.github.com/en/rest/actions/workflow-runs)
and [latest-attempt jobs API](https://docs.github.com/en/rest/actions/workflow-jobs).

## Python harness tests

On POSIX development hosts, the repository launcher prefers `.venv`, rejects
Python versions older than 3.10, and supports an explicit interpreter override.

Create a local environment if needed:

```sh
./tools/python -m venv .venv
```

Run the harness tests:

```sh
./tools/python -m unittest discover -s interop/tests -p 'test_*.py'
./tools/python -m py_compile interop/*.py interop/tests/*.py
```

On other platforms, invoke a verified Python 3.10-or-newer interpreter with the
same modules and arguments.

## Static and shared package validation

Test the linkage model you intend to distribute. Keep static and shared builds
in separate directories:

```sh
cmake -S . -B build-static \
  -DCMAKE_BUILD_TYPE=Release \
  -DROBOTWEAX_SRT_BUILD_TESTS=ON
cmake --build build-static --parallel
ctest --test-dir build-static -L package --output-on-failure
```

```sh
cmake -S . -B build-shared \
  -DCMAKE_BUILD_TYPE=Release \
  -DBUILD_SHARED_LIBS=ON \
  -DROBOTWEAX_SRT_BUILD_TESTS=ON \
  -DROBOTWEAX_SRT_BUILD_BENCHMARKS=OFF \
  -DROBOTWEAX_SRT_BUILD_TOOLS=OFF
cmake --build build-shared --parallel
ctest --test-dir build-shared -L package --output-on-failure
```

Package-consumer tests verify installed headers, the exported CMake target,
pkg-config metadata where available, the public version, and the selected API
contract.

## FFmpeg integration gate

The FFmpeg gate builds the pinned source revision recorded in the CI workflow
against an isolated shared Robotweax installation. It validates the opt-in
`srt.pc`, FFmpeg's C configure probe, dynamic provider selection, protocol
registration, and unencrypted plus AES-CTR MPEG-TS transfers.

To reproduce it, build and install Robotweax with
`ROBOTWEAX_SRT_INSTALL_LIBSRT_PKGCONFIG_COMPAT=ON`, then run:

```sh
tests/ffmpeg/configure.sh /path/to/ffmpeg "$PWD/ffmpeg-srt-stage"
make -C /path/to/ffmpeg -j2 ffmpeg
tests/ffmpeg/run_smoke.sh /path/to/ffmpeg/ffmpeg
```

See [FFmpeg integration](ffmpeg-integration.md) for the complete build and
provider-verification procedure.

## GStreamer integration gate

The pinned GStreamer 1.28.7 gate builds the existing SRT plugin against
isolated Robotweax and Haivision installations. It checks loaded providers,
MPEG-TS payloads, AES-CTR, FFmpeg interoperability, blocked pipeline teardown,
and authenticated listener reconnection. The test uses controlled application
shutdown; it does not qualify immediate sender teardown as lossless EOF.

```sh
tests/gstreamer/build_and_test.sh /path/to/gstreamer-source \
  /path/to/ffmpeg-source /path/to/haivision-srt-source \
  "$PWD/build-gstreamer-qualification"
```

See [GStreamer integration](gstreamer-integration.md) for dependencies,
version pins, individual build commands, and the shutdown boundary.

## VLC integration gate

The [VLC integration](vlc-integration.md) has a separate Linux gate. It builds
the pinned VLC SRT modules, checks actual decoded MPEG-2 frames and outgoing
media, exercises encrypted reference peers and controlled stop/reconnect,
and verifies the runtime provider. Run `tests/vlc/build_and_test.sh` with the
five source/work paths documented in that guide. GUI and platform installers
are outside this initial qualification.

## OBS integration gate

The [OBS integration](obs-integration.md) builds libobs and its production
media modules with a shared FFmpeg profile. The Linux gate exercises native
SRT output and FFmpeg-backed media sources against a separate reference
provider, including simultaneous encrypted send/receive, decoded video and
audio, negative authentication, restart and bounded shutdown. The complete
build command and pinned dependencies are documented in that guide.

The same required job also builds the [OBS Linux desktop](obs-desktop.md)
in a separate source/build/install tree and tests its actual frontend
streaming controls under Xvfb, including three automatic output reconnects
and a short decoded-media soak. It retains diagnostic logs, frame hashes and
memory samples, not third-party binaries or user profiles. A 60-minute soak
is opt-in; longer interactive and adverse-network acceptance cases are not
implied by a successful short desktop regression run.

The full-run-only [OBS Windows integration](obs-windows.md) job builds the
pinned x64 production modules with a shared Robotweax compatibility DLL. It
checks the PE dependency and runtime provider identity, captures coherent
MPEG-TS from native output through a separately loaded reference provider, and
feeds that capture back through encrypted SRT for decoded moving video and
non-silent audio in the FFmpeg media source. It retains text diagnostics only.

## AES-GCM validation

The default build tests the AES-CTR profile. Validate the released AES-GCM
extension in its own build tree:

```sh
cmake -S . -B build-gcm \
  -DCMAKE_BUILD_TYPE=Release \
  -DENABLE_AEAD_API_PREVIEW=ON
cmake --build build-gcm --parallel
ctest --test-dir build-gcm --output-on-failure
```

Also build and run at least one installed consumer against that exact package.
This detects a missing propagated definition or mismatched default/GCM headers
before deployment.

### AEAD timing failure evidence

The AES-GCM timing matrix reports each failed field with its scenario, observed
value and expected value or limit. All 14 scenarios still run, and any failed
scenario keeps the matrix unsuccessful. Missing/non-numeric measurements and
non-finite values are rejected; timing thresholds are not relaxed.

To retain failure diagnostics locally, after building the GCM timing peers:

```sh
./tools/python interop/run_aead_timing_interop.py \
  --timing-peer build-gcm/robotweax_srt_timing_peer \
  --sender-peer build-gcm/robotweax_srt_interop_peer \
  --group-sender-peer build-gcm/robotweax_srt_group_timing_sender \
  --failure-artifacts interop-artifacts/aead-timing
```

Each failing invocation creates a distinct `run-*` subdirectory containing a
scenario diagnostic `.log` and, when available, an allowlisted scorecard `.json`.
The scorecard preserves gate inputs and selected timing summaries, not arbitrary
measurement extensions. Unknown text values are redacted. Raw stdout/stderr,
commands, environment variables, payload captures, and binaries are deliberately
not retained or printed by the matrix's failure reporter. Its log contains field
diagnostics and child exit/timeout status, not raw peer output. If no scorecard
was produced, the log states that limitation; it cannot reconstruct absent
measurements. Failure to write artifacts is also reported without hiding the
original failure. Local artifacts remain until explicitly removed.

The CI `aead-timing` shard uploads only these JSON/log files on failure as
`aead-timing-failure-<run-id>-<attempt>`, with three-day retention. Successful
scenarios create no retained artifacts. This does not change test selection,
acceptance thresholds, or the required CI gate.

## Sanitizers and fuzzing

Sanitizer support depends on compiler and platform. Configure sanitizer flags
in a clean tree, build the test suite, and run the same focused scenarios that
exercise the changed code. Do not combine sanitizer timing results with
Release performance expectations.

UBSan diagnostics must fail the run, not merely print a warning. The CI
Address/undefined job compiles C and C++ with
`-fsanitize=address,undefined -fno-sanitize-recover=undefined` and runs with
`UBSAN_OPTIONS=halt_on_error=1`. Fuzz smoke also sets the fatal UBSan runtime
policy. Recovery is enabled for many checks by default; see the
[UBSan documentation](https://clang.llvm.org/docs/UndefinedBehaviorSanitizer.html).

To verify a sanitizer build's enforcement before running its tests:

```sh
cmake --build build --target robotweax_srt_ubsan_canary
UBSAN_OPTIONS=halt_on_error=1 ./tools/python \
  tests/sanitizers/verify_ubsan.py build/robotweax_srt_ubsan_canary
UBSAN_OPTIONS=halt_on_error=1 ctest --test-dir build --output-on-failure
```

Configure that tree with the sanitizer compile/link flags first. The canary
inherits its compiler and global flags from the same CMake build as the tests;
it does not enable instrumentation itself. Its healthy invocation must succeed,
while an intentional signed overflow must produce the expected diagnostic and
a nonzero exit. An uninstrumented or recoverable build fails this verification,
as does a loader error or unrelated crash. The probe is excluded from the
default build, CTest registration, and installation. Never use sanitizer
instrumentation as a production security boundary.

Fuzz targets are opt-in:

```sh
cmake -S . -B build-fuzz \
  -DROBOTWEAX_SRT_BUILD_FUZZERS=ON \
  -DROBOTWEAX_SRT_BUILD_BENCHMARKS=OFF \
  -DROBOTWEAX_SRT_BUILD_TOOLS=OFF
cmake --build build-fuzz --parallel
```

They require a compatible libFuzzer toolchain, including its runtime library.
The default test targets may remain enabled: consumers of the instrumented SRT
library inherit sanitizer runtime link flags without inheriting libFuzzer's
`main` function. Retain and minimize any failing
input so the failure can become a deterministic regression test.

For experimental congestion-controller builds, enable
`ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_CONTROLLERS=ON` in a fresh build directory.
CTest adds bounded contract tests and a 1000-input deterministic mutation smoke
test. The runtime tests cover bilateral cleartext/CTR delivery and failure
handling alongside the ordinary transport regressions. To run a larger
deterministic campaign:

```sh
build/robotweax_srt_extension_controller_mutations --runs 200000 --seed 21
```

Configure a separate Clang build with `ROBOTWEAX_SRT_BUILD_FUZZERS=ON` and the
controller flag to build `fuzz_extension_controller`. Run it with `-runs=10000`;
retain and minimize any failing input. This target mutates descriptor admission,
configuration names and bounded event sequences. Mutation tests lack coverage
feedback; neither approach qualifies an external native provider or establishes
network performance. Run providers with ASan/UBSan and exercise concurrent
instances under ThreadSanitizer. See the
[provider contract](experimental-controllers.md) for lifecycle and trust rules.

Build the private packet-filter contract tests separately with
`ROBOTWEAX_SRT_BUILD_FILTER_CONTRACTS=ON`, then run
`ctest --test-dir build -R filter_contract --output-on-failure`.
These deterministic tests exercise scope, generations, protection, bounded
storage and lifecycle without transport I/O. Repeat them under ASan/UBSan and
ThreadSanitizer. See [the contract boundary](packet-filter-extensions.md).
They do not establish runtime, wire interoperability or network performance.

Both runtime build flags may be enabled together to test their separate socket
profiles in one build. A socket cannot combine a compiled controller and a
compiled filter in the initial bindings; regressions check rejection in both
option orders and preserve the previously accepted configuration.

## Interoperability qualification

Robotweax-to-Robotweax loopback proves self-consistency, not compatibility
with every third-party SRT build. For each supported deployment profile, test:

- both implementation directions when peers differ;
- Caller/Listener or Rendezvous as actually deployed;
- IPv4 and/or IPv6;
- Message or Stream mode;
- exact encryption mode, key length, and rotation policy;
- MSS and payload sizes at their operational boundaries;
- packet filtering and group policy, if enabled;
- loss, delay, reordering, duplication, shutdown, and reconnect behavior.

Pin the peer release and configuration in your test records. An unspecified
"SRT-compatible" peer is not a reproducible qualification target.

### Isolated group investigations

The `Timing diagnostics` workflow has a manual `group-receive-contract`
selection. It builds clean Release group peers on Ubuntu 26.04 and runs only
Robotweax Caller to Haivision Listener with the Broadcast receive contract,
60 times serially. Haivision 1.5.7 is pinned to commit
`899348d8318eb9a3c5a5b6ec43c4a1114288773a`. Alternatively, select
`group-backup-baseline` to repeat only Robotweax Caller to Haivision Listener
with the Backup baseline, including its existing payload-ready and completion
barriers. Each selection runs only its own scenario, not both. These jobs are
not selected by PR events.

Each failed case remains a failure even if later cases pass. A 40-second
per-case safety bound and a ten-minute series budget prevent an unbounded
investigation; an incomplete series fails. Existing contract assertions and
peer timeouts are unchanged. The artifact retains every case's peer output,
summary, binary hashes, and build metadata for 14 days, including failed
measurements, but contains no reference binaries.

On a POSIX host with matching prebuilt peers, a shorter runner check is:

```sh
./tools/python interop/run_group_diagnostics.py \
  --robotweax-peer /path/to/robotweax_srt_group_peer \
  --reference-peer /path/to/haivision-1.5.7-group-peer \
  --output-directory /path/to/new-evidence-directory --repetitions 2 \
  --scenario group-backup-baseline
```

Use an empty output directory. A successful diagnostic series is evidence for
that host and revision, not proof that an intermittent defect is fixed.

The separate manual selection `group-matrix-context` compares one isolated
Backup baseline, the complete 15-case CI group baseline matrix in its original
order, another isolated Backup baseline, a matrix with opt-in peer phase
timestamps, and a separately identified matrix with those timestamps under
`strace`. Each matrix still stops at its first failure; later scheduled
investigations run without erasing that failure. Isolated cases are bounded at
40 seconds and each matrix at 120 seconds. No peer timeout or assertion changes.

It retains case start/end times, harness PID, endpoint commands, host load and
raw peer logs for the 14 admission/transfer/receive-contract/late-join cases.
The final PEERERROR-isolation case retains its result and any exception text,
plus the matrix stdout/stderr; it does not yet retain separate raw peer files.
The trace follows only the matrix harness and descendants, including process
lifecycle, network calls and waits, without decoding packet/option buffers.
Tracing changes scheduling; do not treat a traced result as an uninstrumented
control or assume a long wait proves a protocol defect. This is group-matrix
context, not a reproduction of every earlier step in the full handshake job.

`interop/run_group_matrix_diagnostics.py` runs this schedule with the same peer
and output-directory arguments. On macOS use `--without-strace` explicitly;
that runs the four investigations without strace and is not a Linux result.
The control sections explicitly disable `ROBOTWEAX_SRT_GROUP_PHASE_TRACE`;
only `matrix-phase` and `matrix-strace` enable it. Phase records contain
monotonic and wall-clock microseconds, operation, begin/end, message index and
API return value, never payloads, hashes or keys. They bracket acceptance,
member readiness, payload receives and hash-reply I/O. Even these small writes
can affect scheduling; `matrix-phase` is not an uninstrumented control. Missing
or unpaired phase evidence cannot qualify an otherwise successful phase run.

## Timing and performance tests

The manual Linux selection `group-strace-stack` compares the original control
matrix, the existing strace matrix, and a separate strace matrix with native
stack unwinding (`-k`, at most 24 frames per syscall). These are three bounded
120-second matrices, not retries; a failure remains a failure even if a later
section passes. Both traced sections use the same syscall selection and phase
markers. The runner retains Release optimization with debug symbols locally;
no reference binaries or cores are uploaded. Logs have a 128 MiB per-file limit.
Stack frames are function names/addresses, not argument values or local-variable
dumps. Missing stack frames fail the stack section. Frames being present does
not prove coverage of the intermittent stall: correlate the exact process,
phase interval and wait call before drawing conclusions. Stack unwinding adds
overhead and can change the symptom. No GDB attachment is used in this mode.

The Linux-only manual `group-receive-stack` investigation runs one unchanged
control matrix and one independent phase-observed matrix, each bounded at 120
seconds. It never attaches a debugger to a strace-controlled process. Both peers
retain Release optimization and add debug symbols on the runner only. If a
reference payload receive remains open for 750 ms, it attempts at most one GDB
snapshot of the verified child process in the entire matrix. The debugger is
limited to two seconds plus one second for forced termination. Stack frames
omit arguments and locals; only selected scalar group receive-state fields are
printed when available. No core dump or reference binary is uploaded.

Attachment pauses the peer and can itself cause a timeout. Treat this matrix as
diagnostic, not timing qualification. A passing matrix with `no-stall-observed`
has no stack coverage and does not close an intermittent finding. Optimized-out
fields are reported as unavailable, not inferred. This mode requires the hosted
runner's passwordless sudo for the narrowly targeted debugger attachment; it
does not alter system-wide ptrace settings or support a silent macOS fallback.

Run timing and throughput tests in Release mode on representative hardware.
Record CPU topology, operating system, compiler, OpenSSL build, NIC, socket
buffers, MSS, latency, payload distribution, and impairment profile.

Single-host loopback results are useful regressions but do not replace
two-node testing, real NIC queues, clock differences, or the production
network. Define pass/fail limits before running a qualification campaign.

## Failure triage

When a test fails:

1. rerun only the named test with `ctest -R` and verbose output;
2. confirm the build directory matches its compiler, linkage, and crypto mode;
3. preserve the first SRT error and peer rejection reason;
4. record the exact peer version and configuration;
5. determine whether the failure is deterministic, timing-sensitive, or
   dependent on external network state;
6. rerun the complete relevant suite after the fix.

Use a clean build directory before attributing a result to source changes.
See [Building](building.md) for cache hygiene and [Known limitations](limitations.md)
for combinations that are intentionally unsupported.

### Pinned reference group receive

The Haivision 1.5.7 group helper is compiled with
`ROBOTWEAX_SRT_REFERENCE_GROUP_RECEIVE=1`. This selects bounded nonblocking
receive only for the helper's payload-range verification. It retries only
`SRT_EASYNCRCV`, retains the five-second per-message deadline and all payload,
hash, sequence and member-metadata checks, then restores the receive mode.
Robotweax's helper and the separate blocking receive-contract probes are
unchanged. This is not a transport-library workaround or a relaxed gate.

The reason is a reproduced Linux reference-side stall: payload was ACKed, but
the reference application remained in `CUDTGroup::recv_WaitForReadReady` /
`CEPoll::swait`; its send queue was empty. The final hash reply appeared only
after the caller timed out and started closing its members. Packet capture
and two post-stall thread snapshots established this distinction from a
Robotweax reply-receive failure. See diagnostic runs
[34282020452](https://github.com/Robotweax/transport/actions/runs/34282020452) and
[34282329261](https://github.com/Robotweax/transport/actions/runs/34282329261).
The precise internal reference readiness race remains unproven; a passing
retry or added logging alone must not be treated as a fix.

With the reference-only nonblocking path, the subsequent
[60-case Linux run](https://github.com/Robotweax/transport/actions/runs/34282747581)
passed without phase logging. This validates the harness mitigation, not a
repair of Haivision's internal blocking implementation.

### Live and File recovery contracts

Live with a periodic-NAK peer relies on reported sequence gaps rather than
sender-timeout probes. `live_session_periodic_nak_late_ack_does_not_duplicate_delivered_data`
delivers all originals before delaying lite/full cumulative ACKs past RTO;
sequence-wrap cases also require no DATA retransmission. Peer/local NAK
asymmetry and both retransmission algorithms are covered separately. An explicit
NAK must still recover its selected packet after an overdue sender timer.
Live peers without periodic reports retain the existing timeout fallback.

The two Live integration tests use 600 source-paced messages, 1200 bytes each,
and 2000-ms TSBPD. The sender stays connected for 2500 ms after drain so the
last messages reach their playout time before shutdown, including a reference
receiver. Payload length, SHA-256, successful peer exits, and complete relay
traces remain mandatory.

- `robotweax_srt_live_nak_gap_recovery` drops three original packets followed
  by a later original DATA packet. Each loss must be named by a NAK before its
  matching retransmission, with a cumulative ACK and complete payload recovery.
- `robotweax_srt_live_delayed_ack_no_retransmission` holds ACK feedback for
  500 ms, beyond the initial sender RTO. It requires the delay to occur, zero
  DATA retransmissions, no NAKs, and complete payload delivery.

```sh
ctest --test-dir build -R '^robotweax_srt_live_(nak_gap_recovery|delayed_ack_no_retransmission)$' --output-on-failure
python3 interop/run_live_recovery_interop.py \
  --sender-peer build/robotweax_srt_interop_peer \
  --receiver-peer /path/to/qualified-reference-peer \
  --scenario delayed-ack --artifacts /path/to/new-results
```

A lost final Live packet without later DATA is not a lossless completion gate.
File mode has the stronger contract: `file_session_rto_retransmits_in_flight_packets_and_exits_slow_start`
retains every unacknowledged packet through timeout recovery, including the
last packet and sequence rollover. The File interoperability matrix's
`rto-flight-tail-drop` cases drop the last original packet of a two-packet
transfer and require sender-timeout recovery, exact payload/SHA, and successful
peer exits in both directions. These File assertions are unchanged.

See [Live limitations](limitations.md#live-recovery-with-periodic-naks) and
[File timeout recovery](file-mode.md#retransmission-timeout-and-recovery).

## Rejection timing diagnostics

Build `robotweax_srt_rejection_probe` with `ROBOTWEAX_SRT_BUILD_TOOLS=ON` in a
static development build. The independently authored source
`interop/rejection_probe.cpp` uses only the public SRT C API; compile the same
source against a separately installed reference library for a black-box
comparison:

```sh
c++ -std=c++20 interop/rejection_probe.cpp \
  $(pkg-config --cflags --libs srt) -o reference-rejection-probe
```

Use an IPv4 loopback listener with a deliberate configuration mismatch and an
otherwise valid live configuration. Arguments are the loopback address, listener
port, number of attempts, expected numeric rejection reason, and delay between
attempts. Optional arguments name a passphrase environment variable (`-` means
no passphrase) and select the caller's message API (`0` or `1`, default `1`). The
probe never prints the passphrase. For example, against a listener requiring a
passphrase, check `SRT_REJ_UNSECURE` (11) with no caller secret:

```sh
build/robotweax_srt_rejection_probe 127.0.0.1 9000 30 11 100 \
  > robotweax-attempts.csv 2> robotweax-summary.txt
./reference-rejection-probe 127.0.0.1 9000 30 11 100 \
  > reference-attempts.csv 2> reference-summary.txt
```

For an isolated retry-amplification experiment, explicitly set the delay to `0`.
The count is bounded to 10,000 and the probe accepts only `127.0.0.1`. Use the same
listener configuration, count, delay, logging level, and probe source for each
comparison. Test wrong secrets (`SRT_REJ_BADSECRET`, 10) and message API mismatch
(`SRT_REJ_MESSAGEAPI`, 12) separately. The handshake timeout is 3,000 ms and each
epoll wait is bounded to 5,000 ms.

Each CSV row records the connect result and error, epoll result and error,
matching descriptor, event flags, socket state, rejection reason, and elapsed
microseconds from connect invocation to epoll return. An attempt is valid only
when connect starts successfully and epoll reports this socket with `ERR`, state
`BROKEN`, and the expected reason. The probe checks option setup and resource
release, stops on the first unexpected result, and emits a timing summary only
after every attempt and final cleanup succeed. It does not register a completion
callback, so callback overhead does not affect this epoll comparison.

Retain the CSV and summary alongside full library revisions, compiler/build
options, OS/kernel, CPU, listener command with secrets redacted, and listener
logs. The reported campaign rate includes socket setup, close, CSV output, and
configured retry delays; it is distinct from the per-attempt failure latency.
An observed reference latency is version- and environment-scoped evidence.
Robotweax applies the [10 ms caller rejection floor](api-compatibility.md#error-contract)
as an explicit compatibility policy; compare every successful rejection row
against that floor as well as its final state and reason. To explain a roughly 250 ms interval,
use a redacted packet capture to distinguish handshake retransmission from
listener admission or application retry policy. Warning-rate suppression alone
does not demonstrate network throttling. See the
[reconnect contract](api-compatibility.md#error-contract).
