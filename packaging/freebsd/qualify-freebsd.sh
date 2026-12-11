#!/bin/sh
# Build the net/robotweax-srt port into a pkg(8) package on a FreeBSD host, then
# install it, run the Robotweax consumers, check coexistence with net/srt and
# test removal. Runs as root in a disposable VM.
#
# Usage: qualify-freebsd.sh WORK_TREE SOURCE_ARCHIVE OUTPUT_DIRECTORY
set -eu

work=$1
source_archive=$2
out=$3
ports_branch=${PORTS_BRANCH:-2026Q4}

test "$(sha256 -q "$source_archive")" = 14484437eaf33be8abe077ad0aeff12bdb80c6f0bd0376472b4731ee35ee7b46

export ASSUME_ALWAYS_YES=yes
pkg install -y git-lite cmake-core ninja pkgconf portlint

# The port only needs the ports framework; dependencies come from binary
# packages above. A sparse clone keeps the checkout small.
rm -rf /usr/ports
git clone --quiet --depth 1 --filter=blob:none --sparse --branch "$ports_branch" \
  https://github.com/freebsd/freebsd-ports.git /usr/ports
git -C /usr/ports sparse-checkout set Mk Keywords Templates
mkdir -p /usr/ports/net /usr/ports/distfiles
cp -R "$work/packaging/freebsd/net/robotweax-srt" /usr/ports/net/robotweax-srt
# portlint -C requires the port files to be tracked, as in a ports commit.
git -C /usr/ports add --sparse net/robotweax-srt

cd /usr/ports/net/robotweax-srt
# What ports reviewers run first; FATAL findings fail the job.
portlint -AC

# The port fetches the v-tag archive from GitHub itself (distinfo pins it).
# Compare file contents and Git executable modes with the pinned commit archive.
make BATCH=yes checksum extract
mkdir -p /tmp/pinned-source
tar -xf "$source_archive" -C /tmp/pinned-source
git -c core.fileMode=true diff --no-index --no-ext-diff -- "$(make -V WRKSRC)" /tmp/pinned-source/*
make BATCH=yes stage stage-qa check-plist package

mkdir -p "$out"
# Without /usr/ports/packages, "make package" leaves the file in work/pkg.
package=$(make -V WRKDIR_PKGFILE)
abi=$(pkg config ABI | tr ':' '\n' | sed -n '2p;3p' | paste -sd- -)
cp "$package" "$out/robotweax-srt-0.4.0-freebsd$abi.pkg"

pkg add "$package"
test "$(pkg-config --modversion robotweax-srt)" = 0.4.0
test "$(pkg-config --variable=libdir robotweax-srt)" -ef /usr/local/lib
cmake -S "$work/packaging/tests" -B /tmp/standalone -DTEST_HAIVISION=OFF -DCMAKE_BUILD_TYPE=Release
cmake --build /tmp/standalone
ctest --test-dir /tmp/standalone --output-on-failure

pkg install -y srt
test -n "$(pkg-config --modversion srt)"
ctest --test-dir /tmp/standalone --output-on-failure
c++ "$work/packaging/tests/haivision.cpp" -o /tmp/haivision $(pkg-config --cflags --libs srt) -lssl -lcrypto -pthread
/tmp/haivision

pkg delete -y robotweax-srt
/tmp/haivision
test -n "$(pkg-config --modversion srt)"
test ! -e /usr/local/libdata/pkgconfig/robotweax-srt.pc
