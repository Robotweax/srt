#!/usr/bin/env python3
"""Build the checksum-pinned ProVerif binary used by formal protocol checks."""
from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.request

VERSION = "2.05"
SHA256 = "4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4"
URL = f"https://proverif.inria.fr/proverif{VERSION}.tar.gz"
DOWNLOAD_ATTEMPTS = 4
DOWNLOAD_TIMEOUT_SECONDS = 60


def download(archive: Path) -> None:
    partial = archive.with_name(archive.name + ".part")
    for attempt in range(1, DOWNLOAD_ATTEMPTS + 1):
        try:
            with urllib.request.urlopen(URL, timeout=DOWNLOAD_TIMEOUT_SECONDS) as response, \
                    open(partial, "wb") as output:
                while chunk := response.read(1 << 16):
                    output.write(chunk)
            if hashlib.sha256(partial.read_bytes()).hexdigest() != SHA256:
                raise OSError("downloaded archive does not match the pinned checksum")
            partial.replace(archive)
            return
        except (OSError, urllib.error.URLError) as error:
            partial.unlink(missing_ok=True)
            if attempt == DOWNLOAD_ATTEMPTS:
                raise RuntimeError(
                    f"ProVerif download failed after {DOWNLOAD_ATTEMPTS} attempts: {error}"
                ) from error
            delay = 5 * attempt
            print(
                f"ProVerif download attempt {attempt} failed ({error}); retrying in {delay} s",
                file=sys.stderr,
                flush=True,
            )
            time.sleep(delay)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--archive", type=Path)
    args = parser.parse_args()

    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=True)
    archive = args.archive.resolve() if args.archive else root / f"proverif{VERSION}.tar.gz"
    if not archive.exists():
        if args.archive:
            raise RuntimeError(f"ProVerif archive does not exist: {archive}")
        download(archive)
    if hashlib.sha256(archive.read_bytes()).hexdigest() != SHA256:
        raise RuntimeError("ProVerif archive checksum mismatch")

    source = root / f"proverif{VERSION}"
    if source.exists():
        shutil.rmtree(source)
    with tarfile.open(archive) as bundle:
        # The pinned archive is trusted only after verifying its exact hash.
        bundle.extractall(root)

    subprocess.run(["./build", "-nointeract"], cwd=source, check=True)
    built_binary = source / "proverif"
    if not built_binary.is_file():
        raise RuntimeError("ProVerif build did not produce expected binary")

    install_bin = root / "bin"
    install_bin.mkdir(parents=True, exist_ok=True)
    installed = install_bin / "proverif"
    shutil.copy2(built_binary, installed)
    installed.chmod(0o755)
    print(f"PROVERIF={installed}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
