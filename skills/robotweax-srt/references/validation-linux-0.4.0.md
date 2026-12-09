# Linux qualification for the v0.4.0 preparation candidate

Validated on 2026-12-08 from a source archive of `6bebc3dc2bb676b347df97815dc96529f2e558e0` in fresh Ubuntu 26.04.1 LTS arm64 containers on the local Docker Desktop Linux VM. The kernel was `7.0.14-linuxkit`, glibc 2.43 (`2.43-2ubuntu2.7`), GCC 15.2.0 (`15.2.0-16ubuntu1`), CMake 4.2.3, Ninja 1.13.2, Python 3.14.4, and OpenSSL 3.5.5 (`libssl-dev` `3.5.5-1ubuntu3.7`). Robotweax builds and all runtime checks used `--network none`. The gosrt dependency fetch ran in a separate build container. [Candidate profile](release-0.4.0.md) · [Per-trial compatibility matrix](compatibility-matrix.csv)

## Builds and results

| Check | Exact build and outcome |
| --- | --- |
| Clear smoke with Haivision | Stock v1.5.7 at `899348d8318eb9a3c5a5b6ec43c4a1114288773a`, shared OpenSSL and `srt-live-transmit`. 8/8 passed. Both endpoints exited 0. |
| Clear smoke with GStreamer | Ubuntu 1.28.2, tools `1.28.2-1ubuntu0.1`, SRT plugin from bad `1.28.2-1ubuntu1.2`, base `1.28.2-1ubuntu0.3`, good `1.28.2-2ubuntu0.4`, `libsrt1.5-gnutls` `1.5.4-3`. 8/8 passed. Both endpoints exited 0. |
| Clear smoke with FFmpeg | `3acec0a1af2dda0a0838689b8b8649e7deb080a0`, raw-data adapter linked to the stock Haivision build above. 8/8 passed. Robotweax exited 0 and the peer exited 255 after controlled SIGINT. |
| Provider mismatch control | Packaged GStreamer with the candidate Robotweax library supplied as the deliberately wrong expected provider. 8/8 trials reported the actual GnuTLS provider mismatch before media. The helper exited 1. |
| Connect callback, epoll, Live linger and PMTU | 38/38 focused native tests passed on the static Release build. Coverage includes nonblocking connect, failure and cancellation, terminal and truncated epoll readiness, linger drain after the final ACK, wrap and concurrent send, Linux dual-stack Don't-Fragment, and PMTU stats options. The linger tests are runtime tests. End-to-end linger-specific tail delivery with a third-party receiver was outside this run. |
| RTP bridge | Shared Release bridge loopback passed byte checks for 1328 B (7 TS packets with Don't-Fragment) and 1140 B (6 TS packets). The fixture rejected four invalid datagrams covering RTP version, payload type, TS sync, and configured size. |
| gosrt 0.11.0 | Candidate static Release interop peer and the pinned Go harness built with Go 1.26.3 for Linux arm64, `CGO_ENABLED=0`. 12/12 one-way Live transfers matched the 263,200-byte fixture. All four role/direction combinations passed in clear, default AES-128-CTR, and explicit shared-key AES-128-CTR modes without rotation. The default-mode receive cases used `SRTO_SENDER=0`. |
| Installed shared CMake package | An external C target used `find_package(RobotweaxSRT 0.3.7 EXACT CONFIG REQUIRED)` and `RobotweaxSRT::srt`. It returned API version 1.5.7 and passed startup/cleanup. Its loader path resolved to the candidate install's `librobotweax-srt.so.0.3`. |
| Installed static pkg-config package | The same C consumer linked with `cc` and `pkg-config --static`, ran successfully, and had no dynamic SRT dependency. The flags supplied `-lstdc++`. The minimal smoke image lacked link dependencies listed by Ubuntu's OpenSSL metadata. Installing `libjitterentropy3-dev` `3.6.3-1`, `zlib1g-dev` `1:1.3.dfsg+really1.3.1-1ubuntu3.2`, and `libzstd-dev` `1.5.7+dfsg-3` allowed the same candidate archive to link. |

For each positive smoke peer, the four Caller/Listener and send/receive combinations ran twice on the same ports after both endpoints exited. All 24 trials matched 75 decoded MPEG-2 video frames and 125 decoded MP2 audio frames using Ubuntu FFmpeg 8.0.1 (`7:8.0.1-3ubuntu2`) as the independent generator and decoder. The profile was clear IPv4 Live/Message, 120 ms latency, and 1316 B MPEG-TS datagrams. Four FFmpeg captures had extra startup TS null packets ahead of the intact fixture. All other captures were byte-identical to it. The helper checked loaded shared images on both endpoint PIDs against the expected library hashes. Each wrong-provider trial reported the real peer image and yielded no captured media.

The local smoke peer builds have their own results. The release ecosystem recipes for FFmpeg, GStreamer, VLC, and OBS were skipped in the candidate's normal [main CI run](https://github.com/Robotweax/transport/actions/runs/48172805160) and are recorded as NOT RUN for this candidate. No final-tag claims follow from these checks.

## Input and artifact identities

The local smoke toolchain image was `sha256:0c42a67fa274af212e36b679dd8e2f8cdde99270913ab7f42153f86c7a93228d`. The candidate builds used a separate fresh build directory. The Go builder was `golang@sha256:386d475a660466863d9f8c766fec64d7fdad3edac2c6a05020c09534d71edb4b`. Peer module pins and sums are in the candidate's [Go module files](https://github.com/Robotweax/transport/tree/6bebc3dc2bb676b347df97815dc96529f2e558e0/interop/gosrt).

| Artifact | SHA-256 |
| --- | --- |
| `smoke_live.py` | `3933e0393876826bee23177a84fac9e1ea4e0affb9122ff08379486fa52abc4b` |
| Candidate shared bridge | `ea85545d9b24cbc7458f0d707465e24bbeb677777f564b79b73a8c35a8ba86b5` |
| Candidate shared library | `c330cb64b6b3f7f6290a688bfad2c91106d74e5b6230b52dc253d9cdff15b610` |
| Candidate static interop peer | `3b2c61e46a2f8d977e2600c6b594bbab90c588a99b78f3c4b1e6b185695aeda5` |
| Candidate native test executable | `8361b5b04b4639e1e13205807d23d478c6fccabe96b0b7214d0e387c881d70d3` |
| gosrt peer | `f3e946f99610622c40c9abd596898cbc7194a343f31b033140958b1df517cf89` |
| Haivision `srt-live-transmit` | `5e31ebca1bd2d10f507dd6b594c5953bdb9c5c8c61f3a8ee49681aec9622ada4` |
| Haivision library | `459b9e02526224b75a2570ea477456b70c3110b21af0f0e9f144de960124b1dc` |
| `gst-launch-1.0` | `cd7e1b17002e70244fc9dc993be864fb7ec2b9cb390378eac812db9b74147133` |
| GStreamer SRT plugin | `d0df593064cb2fcfb32bba4d71ea8140d51cbb0050e58122c31cd34cedd6c62d` |
| GStreamer peer's GnuTLS SRT library | `30809e52a305e43be311944bc95d784af5944d49d247182f7d06ec7160ec4210` |
| Raw-data FFmpeg peer | `cdc4330f39b46c364c6f341be09e35998c93db1e69fd1c82d29d13f33bf38860` |
| Generator and decoder `/usr/bin/ffmpeg` | `bb9604bbc4b83a1ad1d8fe1ca910f81531fcc6bd64210cf11c5c981d0f354aac` |
| Generated `fixture.ts` | `f7be64787ddc14ca9c371d926358eceb0e8f758872f01639d4a1504809672978` |

## Reproduce the candidate checks

Use the recorded smoke toolchain image if available. To rerun the same scenarios without it, build the image from the [original Linux recipe](validation-linux.md#reproduction). That recipe pins the peer source revisions but installs packages from live Ubuntu mirrors. A rebuild can select different packages and produce different binaries. Record the rebuilt image, package versions, artifact hashes and results separately under the new build identity. Use the versions and hashes above when comparing with the original run. For the static consumer, include `libjitterentropy3-dev`, `zlib1g-dev`, and `libzstd-dev` in the image's package installation before starting the offline container.

From a clone containing the candidate commit, use the commands below. If you rebuilt the image, set `smoke_image` to its image ID and update the smoke build labels for the actual Robotweax backend and peer builds.

```bash
candidate=6bebc3dc2bb676b347df97815dc96529f2e558e0
lab=$(mktemp -d)
lab=$(cd "$lab" && pwd -P)
mkdir "$lab/source" "$lab/evidence"
git archive "$candidate" | tar -xf - -C "$lab/source"

docker run --rm --platform linux/arm64 -v "$lab:/candidate" -w /candidate/source/interop/gosrt \
  -e GOFLAGS=-mod=readonly -e GOTOOLCHAIN=local -e CGO_ENABLED=0 \
  golang@sha256:386d475a660466863d9f8c766fec64d7fdad3edac2c6a05020c09534d71edb4b \
  go build -trimpath -o /candidate/gosrt_peer .

smoke_image=${smoke_image:-sha256:0c42a67fa274af212e36b679dd8e2f8cdde99270913ab7f42153f86c7a93228d}
docker run --rm -it --platform linux/arm64 --network none -v "$lab:/candidate" -w /candidate \
  --entrypoint /bin/bash "$smoke_image"
```

Inside the smoke toolchain container:

```bash
set -euo pipefail
export LC_ALL=C

cmake -S source -B shared -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_INSTALL_PREFIX=/candidate/install -DBUILD_SHARED_LIBS=ON \
  -DROBOTWEAX_SRT_CRYPTO_BACKEND=openssl -DROBOTWEAX_SRT_BUILD_EXAMPLES=ON \
  -DROBOTWEAX_SRT_BUILD_TESTS=OFF -DROBOTWEAX_SRT_BUILD_BENCHMARKS=OFF \
  -DROBOTWEAX_SRT_BUILD_TOOLS=OFF
cmake --build shared --parallel 6 --target robotweax_srt_udp_bridge

cmake -S source -B static -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF \
  -DROBOTWEAX_SRT_CRYPTO_BACKEND=openssl -DROBOTWEAX_SRT_BUILD_EXAMPLES=OFF \
  -DROBOTWEAX_SRT_BUILD_TESTS=ON -DROBOTWEAX_SRT_BUILD_BENCHMARKS=OFF \
  -DROBOTWEAX_SRT_BUILD_TOOLS=ON
cmake --build static --parallel 8 --target robotweax_srt_interop_peer robotweax_srt_tests

for filter in srt_compat_epoll_drives_nonblocking_connect_and_accept \
    srt_compat_async_caller_reports_hsv4_rejection_to_epoll_and_callback \
    srt_compat_connect_callback_ compat_epoll_ compat_runtime_live_linger_ \
    compat_runtime_dontfrag_enforces_both_linux_dual_stack_policies \
    compat_runtime_dontfrag_and_pmtu_stats_options; do
  static/robotweax_srt_tests "$filter"
done
python3 source/interop/run_gosrt_interop.py --robotweax-peer static/robotweax_srt_interop_peer \
  --gosrt-peer gosrt_peer
python3 source/examples/test_udp_bridge.py --demo shared/robotweax_srt_udp_bridge --rtp-only
```

Run the four smoke invocations inside the same toolchain container:

```bash
rw_lib="$PWD/shared/librobotweax-srt.so.0.3"
hv_lib=/lab/hv-install/lib/libsrt.so.1.5
gst_lib=/usr/lib/aarch64-linux-gnu/libsrt-gnutls.so.1.5
smoke() {
  local name=$1 peer=$2 program=$3 library=$4 build_id=$5
  python3 source/skills/robotweax-srt/scripts/smoke_live.py \
    --bridge "$PWD/shared/robotweax_srt_udp_bridge" --robotweax-library "$rw_lib" \
    --robotweax-build 'v0.4.0-prep:6bebc3dc2bb676b347df97815dc96529f2e558e0:OpenSSL-3.5.5:shared' \
    --peer "$peer" --peer-bin "$program" --peer-library "$library" --peer-build "$build_id" \
    --decoder /usr/bin/ffmpeg --output "evidence/$name"
}
smoke haivision haivision /lab/hv-build/srt-live-transmit "$hv_lib" \
  'Haivision v1.5.7 899348d8318eb9a3c5a5b6ec43c4a1114288773a OpenSSL'
smoke gstreamer gstreamer /usr/bin/gst-launch-1.0 "$gst_lib" \
  'Ubuntu GStreamer 1.28.2; libsrt1.5-gnutls 1.5.4-3'
smoke ffmpeg ffmpeg /lab/ffmpeg-stock/ffmpeg "$hv_lib" \
  'FFmpeg 3acec0a1af2dda0a0838689b8b8649e7deb080a0 raw data; Haivision v1.5.7 OpenSSL'
negative_status=0
smoke wrong-provider gstreamer /usr/bin/gst-launch-1.0 "$rw_lib" \
  'Ubuntu GStreamer 1.28.2; deliberate wrong provider expectation' || negative_status=$?
test "$negative_status" = 1
```

Inspect each `evidence/<peer>/results.json` for the generated endpoint commands, loaded paths and hashes, capture hashes, and decoded counts. For the negative control, require eight provider-mismatch errors naming the actual GnuTLS SRT image and confirm no trial produced a nonempty `received.ts`. Exit 1 alone also occurs on setup errors.

### Installed C consumer

Inside the smoke toolchain container, create one external C consumer for both package checks. It verifies the compatibility API version and exercises startup and cleanup.

```bash
mkdir -p consumer
cat > consumer/main.c <<'EOF'
#include <srt/srt.h>

int main(void)
{
    if (srt_startup() != 0)
        return 1;

    const int version = srt_getversion();
    if (srt_cleanup() != 0)
        return 2;

    return version == 0x010507 ? 0 : 3;
}
EOF

cat > consumer/CMakeLists.txt <<'EOF'
cmake_minimum_required(VERSION 3.20)
project(candidate_consumer LANGUAGES C)
find_package(RobotweaxSRT 0.3.7 EXACT CONFIG REQUIRED)
add_executable(candidate_consumer main.c)
target_link_libraries(candidate_consumer PRIVATE RobotweaxSRT::srt)
EOF

cmake --install shared
cmake -S consumer -B consumer/shared -G Ninja -DCMAKE_PREFIX_PATH=/candidate/install
cmake --build consumer/shared
./consumer/shared/candidate_consumer
ldd consumer/shared/candidate_consumer | grep -F '/candidate/install/lib/librobotweax-srt.so.0.3'
```

Install the static build into a separate prefix. The same consumer must link with the C compiler using pkg-config flags and have no dynamic SRT dependency.

```bash
cmake --install static --prefix /candidate/static-install
export PKG_CONFIG_PATH=/candidate/static-install/lib/pkgconfig
pkg-config --static --libs robotweax-srt
cc consumer/main.c $(pkg-config --static --cflags --libs robotweax-srt) -o consumer-static
./consumer-static
ldd consumer-static | tee evidence/static-consumer.ldd
if grep -E 'lib(robotweax-)?srt[.]so' evidence/static-consumer.ldd; then
    printf '%s\n' 'Unexpected shared SRT dependency in the static consumer' >&2
    exit 1
fi
```
