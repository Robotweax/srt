#!/usr/bin/env python3
"""Build the immutable crypto dependency used by mbedTLS qualification."""
from __future__ import annotations
import argparse
import hashlib
from pathlib import Path
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.request

VERSION = "3.6.7"
SHA256 = "a7e8bcbec0e6f761b4af24f25677626b35f762f68eef79c08677a363212d11f6"
URL = f"https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-{VERSION}/mbedtls-{VERSION}.tar.bz2"
DOWNLOAD_ATTEMPTS = 4
DOWNLOAD_TIMEOUT_SECONDS = 60

def download(archive):
    # Release downloads fail now and then on hosted runners. Fetch into a
    # temporary file so a broken transfer never looks like the archive, and
    # retry a few times before giving up. The checksum is verified by the
    # caller in every case.
    partial = archive.with_name(archive.name + '.part')
    for attempt in range(1, DOWNLOAD_ATTEMPTS + 1):
        try:
            with urllib.request.urlopen(URL, timeout=DOWNLOAD_TIMEOUT_SECONDS) as response, \
                    open(partial, 'wb') as output:
                while chunk := response.read(1 << 16):
                    output.write(chunk)
            if hashlib.sha256(partial.read_bytes()).hexdigest() != SHA256:
                raise OSError('downloaded archive does not match the pinned checksum')
            partial.replace(archive)
            return
        except (OSError, urllib.error.URLError) as error:
            partial.unlink(missing_ok=True)
            if attempt == DOWNLOAD_ATTEMPTS:
                raise RuntimeError(
                    f'mbedTLS download failed after {DOWNLOAD_ATTEMPTS} attempts: {error}') from error
            delay = 5 * attempt
            print(f'mbedTLS download attempt {attempt} failed ({error}); retrying in {delay} s',
                  file=sys.stderr, flush=True)
            time.sleep(delay)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--allocation-hooks',action='store_true')
    args = parser.parse_args()
    if not hasattr(tarfile, "data_filter"):
        parser.error("safe archive extraction requires tarfile.data_filter "
                     "(Python 3.10.12+, 3.11.4+, or a vendor backport)")
    root = args.output.resolve()
    root.mkdir(parents=True,exist_ok=True)
    archive = root / f'mbedtls-{VERSION}.tar.bz2'
    if not archive.exists():
        download(archive)
    if hashlib.sha256(archive.read_bytes()).hexdigest() != SHA256:
        raise RuntimeError('mbedTLS archive checksum mismatch')
    with tarfile.open(archive) as bundle:
        # The pinned archive is trusted only after verifying its exact hash.
        # The data filter still refuses members that leave the output directory.
        bundle.extractall(root, filter="data")
    source = root / f'mbedtls-{VERSION}'
    if args.allocation_hooks:
        subprocess.run([sys.executable,str(source/'scripts/config.py'),'set','MBEDTLS_PLATFORM_MEMORY'],check=True)
    commands = [
        ['cmake','-S',str(source),'-B',str(root/'build'),'-DCMAKE_BUILD_TYPE=Release',
         '-DENABLE_TESTING=OFF','-DENABLE_PROGRAMS=OFF','-DUSE_SHARED_MBEDTLS_LIBRARY=OFF',
         '-DUSE_STATIC_MBEDTLS_LIBRARY=ON','-DCMAKE_POSITION_INDEPENDENT_CODE=ON',
         f'-DCMAKE_INSTALL_PREFIX={root/"install"}'],
        ['cmake','--build',str(root/'build'),'--parallel','4'],
        ['cmake','--install',str(root/'build')],
    ]
    for command in commands:
        subprocess.run(command,check=True)
    print(f'MbedTLS_ROOT={root/"install"}')

if __name__ == '__main__':
    main()
