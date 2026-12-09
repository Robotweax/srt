#!/usr/bin/env bash
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
echo "14484437eaf33be8abe077ad0aeff12bdb80c6f0bd0376472b4731ee35ee7b46  /source.tar.gz" | sha256sum --check -

apt-get update
apt-get install -y --no-install-recommends build-essential cmake debhelper dpkg-dev lintian libssl-dev pkgconf
mkdir -p /build /out
cd /build
cp /source.tar.gz robotweax-srt_0.4.0.orig.tar.gz
tar -xf /source.tar.gz
mv transport-31c0293bb99a0a25e6ff5ee3a71ed259913b56ab robotweax-srt-0.4.0
cp -R /work/packaging/debian robotweax-srt-0.4.0/debian
cd robotweax-srt-0.4.0
dpkg-buildpackage -S -us -uc
cd /build
dpkg-source -x robotweax-srt_0.4.0-1.dsc /build/source-reextract
cmp robotweax-srt_0.4.0.orig.tar.gz /source.tar.gz
lintian --tag-display-limit 0 robotweax-srt_0.4.0-1.dsc
cp /build/*.dsc /build/*_source.changes /build/*_source.buildinfo /build/*.debian.tar.xz /build/*.orig.tar.gz /out/
cd robotweax-srt-0.4.0
dpkg-buildpackage -b -us -uc
cp /build/*.deb /out/

dpkg-deb --ctrl-tarfile /build/librobotweax-srt0.4_0.4.0-1_*.deb | tar -xOf - ./shlibs > /build/robotweax-shlibs
grep -Eq '^librobotweax-srt 0[.]4 librobotweax-srt0[.]4([[:space:]]|$)' /build/robotweax-shlibs

apt-get install -y /build/librobotweax-srt0.4_0.4.0-1_*.deb /build/librobotweax-srt-dev_0.4.0-1_*.deb
test "$(pkg-config --modversion robotweax-srt)" = 0.4.0
cmake -S /work/packaging/tests -B /build/standalone -DTEST_HAIVISION=OFF -DCMAKE_BUILD_TYPE=Release
cmake --build /build/standalone
ctest --test-dir /build/standalone --output-on-failure

apt-get install -y --no-install-recommends libsrt-openssl-dev
test -n "$(pkg-config --modversion srt)"
ctest --test-dir /build/standalone --output-on-failure
c++ /work/packaging/tests/haivision.cpp -o /build/haivision $(pkg-config --cflags --libs srt) -lssl -lcrypto
/build/haivision

dpkg -r librobotweax-srt-dev librobotweax-srt0.4
/build/haivision
test -n "$(pkg-config --modversion srt)"
