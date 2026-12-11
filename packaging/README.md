# Package manager recipes

## Version 0.4.0 source recipes

The recipes build Robotweax Transport 0.4.0 from frozen product commit
`31c0293bb99a0a25e6ff5ee3a71ed259913b56ab`. The [source manifest](source-0.4.0.json)
records the archive checksums and the intended release tag.

Tagged packaging runs use the active recipes on the default branch. The active
source manifest must name the release tag and pin its product commit before
package builds start. Merge the recipe and manifest update before pushing the
product tag so the tag can trigger qualification of that archived commit.

## Historical 0.3.0 publication

The 0.3.0 recipes selected immutable product commit `607d0034b7977f1e5003c98c42cc934bbdf9d431`, not the
moving checkout. The downloaded GitHub archive contains 643 regular files;
all contents and executable bits match Git. Archive SHA-256:
`6c6d19458838248a6c95153e8907334e6c16826c041d4e204f57b73a1750cb5c`.

The [0.3.0 qualification record](qualification-0.3.0.md) and
[publication record](../docs/release-process-0.3.0.md#publication-record) record
the October 14 release and final tag checks. Signed OpenSSL/BCrypt Windows SDK
installers, checksums and tag provenance are available from
[v0.3.0](https://github.com/Robotweax/transport/releases/tag/v0.3.0).
The separate [0.3.0 Homebrew bottle publication](https://github.com/Robotweax/homebrew-tap/blob/8490b0b7d6eda295207b180fb2704de1878d8908/README.md)
was completed on 22 October 2026 for `arm64_sequoia`. The [published 0.2.9 record](qualification-0.2.9.md) and
older release records remain unchanged. No vcpkg registry, PPA or COPR is published.

## Package contract

- Use the distinct package name `robotweax-srt` and namespaced install layout.
  Do not overwrite Haivision headers, libraries, `srt.pc` or package entries.
- Export `RobotweaxSRT::srt` and `robotweax-srt.pc`. Public headers are below
  `include/robotweax-srt`; consumers obtain include paths from package metadata.
- Use OpenSSL from the package manager. BCrypt and AES-GCM preview are outside
  the initial recipes. Do not bundle third-party application binaries.
- Preserve project version 0.4.0, ABI line 0.4 and compatible API 1.5.7 as separate
  version axes. Download only the exact source revision with verified hashes.
- Installing this package does not redirect installed FFmpeg, GStreamer, VLC or
  OBS applications. Rebuild consumers explicitly with the selected provider;
  filesystem coexistence does not guarantee two SRT providers in one process.
- Keep source recipes in this repository. Distribution repositories may carry
  reviewed copies of these recipes, version indexes and build artifacts; they
  must not carry an independently modified protocol implementation.

## Linux package prototypes

The [Debian and RPM recipes](linux/README.md) build DEB and RPM packages
from the pinned 0.4.0 source archive. Separate runtime and development
packages retain Robotweax-specific filenames and metadata. The Packaging
workflow builds and installs them on Ubuntu 26.04 and 24.04, Debian 13,
Fedora 44, AlmaLinux 9 and AlmaLinux 10, each on amd64 and arm64, plus Ubuntu
26.04 riscv64 and Raspberry Pi OS 32-bit (Raspbian 13, armhf, Pi 2 and newer)
under QEMU. It executes
installed consumers, checks coexistence with Haivision, and tests removal.
No PPA, COPR or signed package repository has been published.

## FreeBSD port prototype

The [FreeBSD port](freebsd/README.md) `net/robotweax-srt` builds a pkg(8)
package from the same pinned archive. CI builds it in FreeBSD 14.5 and 15.1
amd64 virtual machines on a Linux runner and runs the same install,
coexistence (`net/srt`) and removal checks. It is not in the FreeBSD ports tree.

## Homebrew recipe

`homebrew/robotweax-srt.rb` is the canonical shared-library recipe using Homebrew
OpenSSL. Install the reviewed copy from the public tap:

```sh
brew install robotweax/tap/robotweax-srt
```

Homebrew may ask you to trust this external formula. The published 0.3.0 bottle is
qualified for Apple Silicon macOS 15 (`arm64_sequoia`). Its downloaded bytes
match the native CI artifact and the published formula's SHA-256.
To evaluate a proposed recipe change in
a development tap, copy the formula to its `Formula/` directory, then run:

```sh
brew install --build-from-source YOUR_USER/YOUR_TAP/robotweax-srt
brew install --only-dependencies --include-test YOUR_USER/YOUR_TAP/robotweax-srt
brew test YOUR_USER/YOUR_TAP/robotweax-srt
brew audit --strict YOUR_USER/YOUR_TAP/robotweax-srt
```

The formula includes a C consumer using Robotweax-specific symbols and checks
that generic Haivision paths were not installed. Native Homebrew test-bot
qualified the 0.3.0 bottle, including installation from the created bottle.
Other bottle platforms require their own native checks. Historical source
installation on macOS 26 does not qualify a new bottle for that platform.

## vcpkg overlay

The initial overlay targets Windows MSVC, Linux and macOS with OpenSSL. The
supports expression is a build scope, not a completed platform qualification.
From this repository, using an installed vcpkg:

```sh
vcpkg install robotweax-srt --overlay-ports=packaging/vcpkg/ports --triplet=arm64-osx
```

Select the triplet for your platform. For manifest consumers, configure the
same overlay directory and add `robotweax-srt` to dependencies. Link through
`find_package(RobotweaxSRT CONFIG REQUIRED)` and `RobotweaxSRT::srt`. Static C
consumers need the C++ linker. Windows consumers must also match the triplet's
MSVC runtime: `x64-windows-static` uses `/MT` (`/MTd` for Debug), whereas
`x64-windows` uses `/MD` (`/MDd` for Debug). For the static triplet, set
`CMAKE_MSVC_RUNTIME_LIBRARY` to `MultiThreaded$<$<CONFIG:Debug>:Debug>` before
creating consumer targets; selecting a triplet alone does not configure the
consumer's runtime. This overlay intentionally does not shadow the
existing `libsrt` port or rewrite other ports' dependencies.

## Acceptance before publishing a package

Test the actual manager installation in a clean environment, both alone and
alongside its Haivision package. Compile and run installed C/C++ consumers;
check provider identity, pkg-config/CMake paths, license and runtime dependency
metadata. Test relocation where required, update and removal without damaging
the other provider. Static and dynamic vcpkg profiles need separate checks.
Native execution evidence must be distinguished from cross-compilation.

Package recipe changes need package-focused CI. Full architecture, coexistence
and upgrade matrices belong to release qualification; routine packaging edits
do not require all OBS desktop builds.

## Automated qualification

`Packaging` (`.github/workflows/packaging.yml`) runs on pull requests when Linux,
Homebrew, or vcpkg recipes, consumer fixtures, or `packaging.yml` change, on
`v*` version tags, and on manual dispatch. It builds the pinned release archive
recorded in `packaging/source-*.json`, **not the current protocol source
checkout**. The normal source CI remains responsible for changes to the protocol
itself.

Homebrew runs a source installation, formula test and strict audit on macOS,
then C/C++ consumers first without and then with Haivision installed. The vcpkg matrix uses a pinned
vcpkg revision on Windows x64, Linux x64 and macOS arm64, with static and dynamic
triplets. Each triplet executes Release and Debug consumers first standalone,
then alongside Haivision, then from a moved installation prefix with the original
path absent. Both providers execute in separate processes; removing Robotweax is
followed by running the Haivision consumer again. Consumer sources are shared
with the existing installed-package tests and must remain compatible with the
pinned recipe version, or the recipe and fixtures must move together.

Passing this workflow does not qualify an upgrade from an older package, binary
bottles, all OS versions, or official distribution admission. See
[0.2.5 qualification evidence](qualification-0.2.5.md) for historical results;
these results do not qualify the [0.3.0 release](qualification-0.3.0.md).

The vcpkg qualification can also run locally using a bootstrapped checkout of
the pinned vcpkg revision (a new work directory is required):

```sh
TRIPLET=arm64-osx python3 packaging/tests/qualify_vcpkg.py \
  --vcpkg-root /path/to/vcpkg --work-root /tmp/srt-qualification
```

Set `MSVC_RUNTIME` as described above when using `x64-windows-static`. The
script isolates installed packages below its work directory. Relocation covers
the complete vcpkg installation including dependencies; it does not claim that
an individual library can be copied without its dependencies, or that Homebrew
bottles are relocatable.
