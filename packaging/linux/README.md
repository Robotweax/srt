# Debian, Ubuntu, Fedora and Enterprise Linux package prototypes

These distribution recipes build the immutable Robotweax Transport 0.4.0 source
revision `31c0293bb99a0a25e6ff5ee3a71ed259913b56ab`, not the repository
checkout. The source archive SHA-256 is
`14484437eaf33be8abe077ad0aeff12bdb80c6f0bd0376472b4731ee35ee7b46`.
The CI workflow verifies this hash before starting a container.

`qualify-deb.sh` builds `librobotweax-srt0.4` and `librobotweax-srt-dev` on
Ubuntu 26.04 (amd64, arm64, riscv64), Ubuntu 24.04 (amd64, arm64), Debian 13
(amd64, arm64) and Raspbian 13 for Raspberry Pi OS 32-bit (armhf).
`qualify-rpm.sh` builds `robotweax-srt` and `robotweax-srt-devel` on Fedora 44,
AlmaLinux 9 and AlmaLinux 10 (with EPEL for Haivision's `srt-devel`), each on
amd64 and arm64. riscv64 and armhf have no hosted runners; CI runs them in
containers under QEMU user emulation, consumer tests included.

Raspberry Pi OS 32-bit uses the Raspbian archive, so the packages link against
the libraries those systems actually have. Raspbian defaults to ARMv6, but the
library requires a lock-free `std::atomic_bool`, which ARMv6 does not
guarantee, so `qualify-deb.sh` builds the Raspbian target for ARMv7
(`-march=armv7-a+fp`). The armhf packages therefore support Raspberry Pi 2 and
newer (including Zero 2 W) on the 32-bit OS, not the Pi 1 or original Pi Zero.
No official Raspbian container image exists, so `make-raspbian-rootfs.sh`
bootstraps a minimal trixie root filesystem with `mmdebstrap` from
`raspbian.raspberrypi.com`. The bootstrap requires a single primary key in
`raspbian-archive-key.asc` with fingerprint
`A0DA38D0D76E8B5D638872819165938D90FDDD2E` and scopes it to the archive with
APT's `Signed-By` option. That 2012 key has only SHA-1
self-signatures, which Debian 13's `sqv` verifier rejects, so the bootstrap
verifies with `gpgv`; Raspberry Pi OS itself trusts the same key. Binary Debian packages carry a per-release version,
for example `0.4.0-1~ubuntu26.04` or `0.4.0-1~debian13`; the source upload keeps
`0.4.0-1`. RPMs are told apart by their `%{?dist}` tag (`.fc44`, `.el9`, `.el10`). Both install Robotweax-specific library, headers,
CMake target and pkg-config metadata; they leave the existing Haivision SRT
package in place. The qualification scripts build packages, install and run
Robotweax consumers before and after installing Haivision, then remove
Robotweax and rerun the Haivision consumer.

The source package targets the Ubuntu `resolute` series. With `SOURCE_PACKAGE=1`
(set in CI for Ubuntu 26.04 amd64 only) the test also creates an
unsigned `robotweax-srt_0.4.0-1_source.changes`, `.dsc`, packaging diff
and the original tarball. Lintian checks the source package, and extraction
checks that the original tarball is byte-for-byte the pinned upstream archive.
The Fedora test creates an SRPM, checks its MIT license metadata and extracts
the embedded source archive for the same comparison. CI retains these source
artifacts for review; its unsigned Ubuntu upload cannot be sent to Launchpad.

The recipes and CI checks are packaging prototypes. They are not an Ubuntu
PPA, Fedora COPR, official distribution packages or a supported upgrade path.
Before publication, review distribution policy, supported architectures,
upgrade behavior, signing and repository ownership. In particular, a clean
build/install test is not upgrade evidence. Launchpad needs a source `.changes`
and `.dsc` signed with an upload key associated with the PPA owner; `dput`
sends the signed upload to `ppa:<owner>/<archive>`. COPR accepts an SRPM through
its web UI or `copr-cli build <owner>/<project> <source-rpm>` after its
owner has configured a project and the desired chroots. Neither upload is
performed by CI, and no package repository credentials belong in this tree.

A manual run of the Packaging workflow with `release_tag` set (for example
`v0.4.0`) requalifies every target against that tag's pinned source and then
attaches the binary `.deb`, `.rpm` and FreeBSD `.pkg` files plus
`SHA256SUMS-packages` to the existing draft release. It refuses a published
release and never creates one. Release asset names replace `~` with `.`; the
version inside each package is unchanged. These files are unsigned; an apt or
dnf repository with a signing key is a separate decision.

If an upload stops partway through, rerun the failed **Attach packages to draft
release** job in the original workflow run while its artifact is retained. The
job downloads the exact qualified package bundle from that run, verifies its
checksums, and uploads any missing assets after checking the digests of assets
already on the draft.

To repeat the CI test on a Docker host, download the pinned archive, verify
the SHA-256 above, and mount it as `/source.tar.gz`, this repository as
`/work:ro`, and an empty output directory as `/out`:

```sh
docker run --rm -e SOURCE_PACKAGE=1 -v "$PWD:/work:ro" -v "$PWD/source.tar.gz:/source.tar.gz:ro" \
  -v "$PWD/deb-out:/out" ubuntu:26.04 bash /work/packaging/linux/qualify-deb.sh
docker run --rm -v "$PWD:/work:ro" -v "$PWD/source.tar.gz:/source.tar.gz:ro" \
  -v "$PWD/rpm-out:/out" fedora:44 bash /work/packaging/linux/qualify-rpm.sh
```
