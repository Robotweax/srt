# FreeBSD port prototype

`net/robotweax-srt` is a FreeBSD port of Robotweax Transport 0.4.0. It fetches
GitHub's archive of the `v0.4.0` tag (`Robotweax-transport-v0.4.0_GH0.tar.gz`),
pinned by `distinfo`. That archive's tree is identical to the pinned source
revision `31c0293bb99a0a25e6ff5ee3a71ed259913b56ab` recorded in
`../source-0.4.0.json`; CI checks this on every run.

The port installs the namespaced layout below `/usr/local`: headers in
`include/robotweax-srt`, `librobotweax-srt.so.0.4`, the `RobotweaxSRT` CMake
package and `libdata/pkgconfig/robotweax-srt.pc`. A `post-patch` step moves the
pkg-config file from `lib/pkgconfig` to `libdata/pkgconfig` as hier(7) requires;
the relative path keeps the `${pcfiledir}`-based prefix correct. It uses base
OpenSSL (`USES=ssl`) and installs alongside `net/srt` without touching its files.

## CI qualification

The `freebsd_package` job in `.github/workflows/packaging.yml` boots FreeBSD
14.5 and 15.1 amd64 guests with `vmactions/freebsd-vm` under KVM on a Linux
runner and runs `qualify-freebsd.sh`. The script:

1. verifies the pinned commit archive's SHA-256 and installs `cmake-core`,
   `ninja`, `pkgconf`, `portlint` and `git-lite` from binary packages;
2. takes a sparse checkout of the ports framework (`Mk`, `Keywords`,
   `Templates`) from the quarterly branch named by `PORTS_BRANCH`
   (default `2026Q4`) and copies this port into it;
3. runs `portlint -AC` (FATAL findings fail the job), lets the port fetch and
   checksum its tag archive, compares file contents and Git executable modes
   with the pinned commit archive, then runs `stage`, `stage-qa`, `check-plist`
   and `package`;
4. installs the package, checks pkg-config metadata, builds and runs the
   consumers in `../tests`, installs Haivision's `srt` package, reruns the
   consumers, removes Robotweax and reruns the Haivision consumer.

The package is retained as `robotweax-srt-0.4.0-freebsd<major>-amd64.pkg` and
installs with `pkg add`.

## Before publication

This is a prototype, not a port in the FreeBSD ports tree, and no FreeBSD
package repository is published. Before submitting it to FreeBSD Bugzilla:

- keep `MAINTAINER` (`freebsd-ports@robotweax.ai`) pointed at a monitored
  address: FreeBSD sends it port bug reports and update requests;
- run `portlint -AC` and a clean `poudriere testport` on every supported release
  and architecture; CI covers amd64 only;
- after each release, update `DISTVERSION`, `distinfo` (`make makesum`) and
  `pkg-plist` (the ABI file name changes with the version).

## Submitting to the ports tree

1. Check that `MAINTAINER` is the address that will answer port bug reports.
2. Let the FreeBSD jobs pass (`portlint -AC`, `stage-qa`, `check-plist`, install
   and coexistence tests on 14.5 and 15.1).
3. Run `./make-ports-patch.sh OUTPUT_DIRECTORY`. It refuses the placeholder
   maintainer, adds the port and its `net/Makefile` entry to a sparse clone of
   `freebsd-ports`, and writes `0001-net-robotweax-srt-New-port.patch`
   authored with the Git identity resolved from your calling directory.
4. On https://bugs.freebsd.org/bugzilla/ file a bug in **Ports & Packages /
   Individual Port(s)** titled `[NEW PORT] net/robotweax-srt: Robotweax
   Transport, an independent SRT implementation`, attach the patch, and say
   which FreeBSD releases and architectures it was tested on (CI: 14.5 and
   15.1 amd64). Set the `maintainer-approval` flag to `+` if you are the
   maintainer.
