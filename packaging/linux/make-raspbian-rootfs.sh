#!/usr/bin/env bash
# Create a minimal Raspbian (Raspberry Pi OS 32-bit, ARMv6 hard-float) root
# filesystem tarball for `docker import`. Debian's own armhf port targets ARMv7
# and does not run on ARMv6 boards (Pi 1, Pi Zero), so packages for Raspberry Pi
# OS 32-bit are built against the Raspbian archive.
#
# Runs as root in a privileged debian:13 container on a host that executes
# armhf binaries (native, or QEMU binfmt with the F flag).
#
# Usage: make-raspbian-rootfs.sh KEY_FILE OUTPUT_TAR [SUITE]
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
key=$1
output=$2
suite=${3:-trixie}
expected_fingerprint=A0DA38D0D76E8B5D638872819165938D90FDDD2E

apt-get update
apt-get install -y --no-install-recommends mmdebstrap arch-test gnupg ca-certificates
# The Raspbian archive key (2012) carries only SHA-1 self-signatures. Debian
# 13's sqv verifier rejects those since 2026-02-01, so verify the bootstrap with
# gpgv. Trust is still limited to the single pinned key checked below.
apt-get install -y --no-install-recommends gpgv
dpkg --remove --force-depends sqv 2>/dev/null || true
fingerprint=$(gpg --show-keys --with-colons "$key" | awk -F: '$1 == "fpr" { print $10; exit }')
test "$fingerprint" = "$expected_fingerprint"
gpg --dearmor < "$key" > /tmp/raspbian-archive.gpg

# The archive serves plain HTTP only; apt verifies every index against the
# pinned key above.
mmdebstrap --mode=root --variant=apt --architectures=armhf \
  --keyring=/tmp/raspbian-archive.gpg \
  --setup-hook='mkdir -p "$1/etc/apt/trusted.gpg.d" && cp /tmp/raspbian-archive.gpg "$1/etc/apt/trusted.gpg.d/raspbian-archive.gpg"' \
  "$suite" "$output" "deb http://raspbian.raspberrypi.com/raspbian $suite main"
