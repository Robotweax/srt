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
# 13's sqv verifier rejects those since 2026-02-01. Install gpgv for the
# bootstrap and select it for APT in both the bootstrap and the new root.
apt-get install -y --no-install-recommends gpgv
key_dir=$(mktemp -d /tmp/raspbian-key.XXXXXXXX)
trap 'rm -rf "$key_dir"' EXIT
keyring="$key_dir/raspbian-archive.gpg"
gpg --dearmor < "$key" > "$keyring"
primary_fingerprints=$(gpg --show-keys --with-colons --with-fingerprint "$keyring" |
  awk -F: '$1 == "pub" { primary = 1 }
           $1 == "sub" { primary = 0 }
           $1 == "fpr" && primary { print $10; primary = 0 }')
if [[ "$primary_fingerprints" != "$expected_fingerprint" ]]; then
  echo "Expected exactly one Raspbian archive primary key ($expected_fingerprint)" >&2
  exit 1
fi

# The first apt update runs outside the new root, so the Signed-By path must
# resolve in the bootstrap container as well as in the finished image.
archive_key=/usr/share/keyrings/robotweax-raspbian-archive.gpg
(umask 022; set -o noclobber; cat "$keyring" > "$archive_key")
trap 'rm -f "$archive_key"; rm -rf "$key_dir"' EXIT
mmdebstrap --mode=root --variant=apt --architectures=armhf \
  --include=gpgv --aptopt='APT::Key::GPGVCommand "/usr/bin/gpgv";' \
  --setup-hook='mkdir -p "$1/usr/share/keyrings"' \
  --setup-hook="copy-in $archive_key /usr/share/keyrings" \
  "$suite" "$output" "deb [signed-by=$archive_key] http://raspbian.raspberrypi.com/raspbian $suite main"
