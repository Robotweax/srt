#!/usr/bin/env python3
"""Build the checksum-pinned ProVerif binary used by formal protocol checks."""
from __future__ import annotations

import argparse
import hashlib
import http.server
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from typing import Callable, Sequence
import urllib.error
import urllib.request

VERSION = "2.05"
SHA256 = "4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4"
URLS: tuple[str, ...] = (
    f"https://proverif.inria.fr/proverif{VERSION}.tar.gz",
    f"https://opam.ocaml.org/cache/sha256/{SHA256[:2]}/{SHA256}",
)
USER_AGENT = "robotweax-srt-ci/1.0"
DOWNLOAD_ROUNDS = 3
DOWNLOAD_TIMEOUT_SECONDS = 60
SOURCE_SHA256_MARKER = "SOURCE_SHA256"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while chunk := handle.read(1 << 16):
            digest.update(chunk)
    return digest.hexdigest()


def download(
    archive: Path,
    *,
    urls: Sequence[str] = URLS,
    expected_sha256: str = SHA256,
    rounds: int = DOWNLOAD_ROUNDS,
    timeout: int = DOWNLOAD_TIMEOUT_SECONDS,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> str:
    partial = archive.with_name(archive.name + ".part")
    errors: list[str] = []
    for round_index in range(1, rounds + 1):
        for url in urls:
            try:
                request = urllib.request.Request(
                    url, headers={"User-Agent": USER_AGENT}
                )
                with urllib.request.urlopen(request, timeout=timeout) as response, open(
                    partial, "wb"
                ) as output:
                    while chunk := response.read(1 << 16):
                        output.write(chunk)
                actual = sha256_file(partial)
                if actual != expected_sha256:
                    raise OSError(
                        f"checksum mismatch (got {actual}, expected {expected_sha256})"
                    )
                partial.replace(archive)
                return url
            except (OSError, urllib.error.URLError) as error:
                partial.unlink(missing_ok=True)
                errors.append(f"round {round_index} {url}: {error}")
                print(
                    f"ProVerif download round {round_index} failed for {url} ({error})",
                    file=sys.stderr,
                    flush=True,
                )
        if round_index < rounds:
            delay = 3 * round_index
            print(
                f"ProVerif download round {round_index} exhausted all mirrors; retrying in {delay} s",
                file=sys.stderr,
                flush=True,
            )
            sleep_fn(delay)
    raise RuntimeError(
        f"ProVerif download failed after {rounds} rounds across {len(urls)} mirrors: "
        + "; ".join(errors[-len(urls) :])
    )


def has_valid_cached_binary(root: Path, expected_sha256: str = SHA256) -> bool:
    installed = root / "bin" / "proverif"
    marker = root / SOURCE_SHA256_MARKER
    if not (installed.is_file() and os.access(installed, os.X_OK) and marker.is_file()):
        return False
    return marker.read_text(encoding="utf-8").strip() == expected_sha256


def run_self_test() -> int:
    payload = b"proverif-self-test-verified-archive-payload"
    expected_sha256 = hashlib.sha256(payload).hexdigest()

    class StubHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/fail-503":
                self.send_response(503)
                self.end_headers()
                return
            if self.path == "/tampered":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"tampered-bytes")
                return
            if self.path == "/valid":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(payload)
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), StubHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{port}"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)

            # 1. Mirror 1 returns 503, mirror 2 returns tampered bytes, mirror 3 succeeds.
            archive = tmp_path / "ok.tar.gz"
            chosen = download(
                archive,
                urls=(f"{base}/fail-503", f"{base}/tampered", f"{base}/valid"),
                expected_sha256=expected_sha256,
                rounds=1,
                timeout=5,
                sleep_fn=lambda _: None,
            )
            assert chosen == f"{base}/valid", chosen
            assert archive.read_bytes() == payload
            assert not archive.with_name(archive.name + ".part").exists()

            # 2. Tampered-only mirror list fails closed without leaving partial files.
            bad_archive = tmp_path / "bad.tar.gz"
            failed = False
            try:
                download(
                    bad_archive,
                    urls=(f"{base}/fail-503", f"{base}/tampered"),
                    expected_sha256=expected_sha256,
                    rounds=1,
                    timeout=5,
                    sleep_fn=lambda _: None,
                )
            except RuntimeError:
                failed = True
            assert failed, "expected tampered mirror list to fail"
            assert not bad_archive.exists()
            assert not bad_archive.with_name(bad_archive.name + ".part").exists()

            # 3. Cached binary with matching SOURCE_SHA256 marker short-circuits cleanly.
            cached_root = tmp_path / "cached"
            cached_bin = cached_root / "bin" / "proverif"
            cached_bin.parent.mkdir(parents=True, exist_ok=True)
            cached_bin.write_bytes(b"#!/bin/sh\nexit 0\n")
            cached_bin.chmod(0o755)
            assert not has_valid_cached_binary(cached_root, expected_sha256)
            (cached_root / SOURCE_SHA256_MARKER).write_text(
                expected_sha256 + "\n", encoding="utf-8"
            )
            assert has_valid_cached_binary(cached_root, expected_sha256)
            (cached_root / SOURCE_SHA256_MARKER).write_text(
                "0" * 64 + "\n", encoding="utf-8"
            )
            assert not has_valid_cached_binary(cached_root, expected_sha256)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
    print("build_proverif self-test OK")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path)
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()
    if args.output is None:
        parser.error("--output is required unless --self-test is set")

    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=True)
    installed = root / "bin" / "proverif"
    if has_valid_cached_binary(root, SHA256):
        print(f"PROVERIF={installed} (cached)")
        return 0

    if not hasattr(tarfile, "data_filter"):
        parser.error("safe archive extraction requires tarfile.data_filter "
                     "(Python 3.10.12+, 3.11.4+, or a vendor backport)")
    archive = args.archive.resolve() if args.archive else root / f"proverif{VERSION}.tar.gz"
    if archive.exists() and sha256_file(archive) != SHA256:
        if args.archive:
            raise RuntimeError("ProVerif archive checksum mismatch")
        archive.unlink()
    if not archive.exists():
        if args.archive:
            raise RuntimeError(f"ProVerif archive does not exist: {archive}")
        download(archive)
    if sha256_file(archive) != SHA256:
        raise RuntimeError("ProVerif archive checksum mismatch")

    source = root / f"proverif{VERSION}"
    if source.exists():
        shutil.rmtree(source)
    with tarfile.open(archive) as bundle:
        # The pinned archive is trusted only after verifying its exact hash.
        # The data filter still refuses members that leave the output directory.
        bundle.extractall(root, filter="data")

    subprocess.run(["./build", "-nointeract"], cwd=source, check=True)
    built_binary = source / "proverif"
    if not built_binary.is_file():
        raise RuntimeError("ProVerif build did not produce expected binary")

    install_bin = root / "bin"
    install_bin.mkdir(parents=True, exist_ok=True)
    shutil.copy2(built_binary, installed)
    installed.chmod(0o755)
    (root / SOURCE_SHA256_MARKER).write_text(SHA256 + "\n", encoding="utf-8")
    print(f"PROVERIF={installed}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
