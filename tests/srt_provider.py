#!/usr/bin/env python3
"""Verify the SRT implementation linked by each cross-interop executable."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import subprocess
import sys


SRT_LIBRARY = re.compile(
    r"^lib(?:robotweax-srt|srt(?:-gnutls|-openssl)?)(?:[.\d]*\.dylib|\.so(?:\.\d+)*)$"
)
DEFINED_FUNCTION = re.compile(r"^\s*[0-9a-fA-F]+\s+[TtWw]\s+(.+)$")


def inspect(command: list[str], *, env: dict[str, str] | None = None):
    return subprocess.run(
        command, env=env, capture_output=True, text=True, timeout=30, check=False
    )


def loaded_srt_images(binary: Path) -> set[Path]:
    if sys.platform == "darwin":
        result = inspect(
            [str(binary), "-version"], env={**os.environ, "DYLD_PRINT_LIBRARIES": "1"}
        )
        if result.returncode:
            raise RuntimeError(f"{binary}: could not run the dyld provider probe")
        paths = re.findall(
            r"^dyld(?:\[\d+\])?: (?:<[^>]+> |loaded: )(/.+)$",
            result.stderr,
            re.MULTILINE,
        )
    elif sys.platform.startswith("linux"):
        result = inspect(["ldd", str(binary)])
        if result.returncode and not any(
            marker in result.stdout + result.stderr
            for marker in ("not a dynamic executable", "statically linked")
        ):
            raise RuntimeError(f"{binary}: could not run ldd")
        paths = []
        for line in result.stdout.splitlines():
            name, arrow, target = line.strip().partition(" => ")
            if arrow and SRT_LIBRARY.fullmatch(name) and target == "not found":
                raise RuntimeError(f"{binary}: unresolved SRT dependency {name}")
            path = (target if arrow else name).partition(" (0x")[0]
            if path.startswith("/"):
                paths.append(path)
    else:
        raise RuntimeError("cross-implementation provider verification requires Linux or macOS")
    return {
        Path(path).resolve()
        for path in paths
        if SRT_LIBRARY.fullmatch(Path(path).name)
    }


def defined_functions(image: Path, *, shared: bool) -> set[str]:
    command = ["nm", "-g", "-C"]
    if shared and sys.platform.startswith("linux"):
        command.append("-D")
    result = inspect([*command, str(image)])
    if result.returncode:
        raise RuntimeError(f"{image}: could not inspect the SRT symbols with nm")
    return {
        match[1].removeprefix("_")
        for line in result.stdout.splitlines()
        if (match := DEFINED_FUNCTION.match(line))
    }


def verify_provider(binary: Path, expected: str) -> dict[str, str]:
    binary = binary.resolve(strict=True)
    images = loaded_srt_images(binary)
    if len(images) > 1:
        raise RuntimeError(f"{binary}: more than one SRT library is loaded")
    executable_symbols = defined_functions(binary, shared=False)
    if images and "srt_startup" in executable_symbols:
        raise RuntimeError(f"{binary}: defines SRT and also loads an SRT library")
    image = next(iter(images), binary)
    symbols = (
        defined_functions(image, shared=True) if images else executable_symbols
    )
    providers = []
    if "srt_startup" in symbols:
        if "robotweax_srt_epoll_wake" in symbols:
            providers.append("Robotweax")
        if any(symbol.startswith("srt::setlogstream(") for symbol in symbols):
            providers.append("Haivision")
    if providers != [expected]:
        actual = ", ".join(providers) or "unverified"
        raise RuntimeError(f"{binary}: expected {expected} SRT, found {actual} in {image}")
    return {"binary": str(binary), "provider": expected, "image": str(image)}


def verify_pair(robotweax: Path, reference: Path) -> list[dict[str, str]]:
    if robotweax.samefile(reference):
        raise RuntimeError("cross-implementation testing requires two distinct executables")
    return [verify_provider(robotweax, "Robotweax"), verify_provider(reference, "Haivision")]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("robotweax", type=Path)
    parser.add_argument("reference", type=Path)
    args = parser.parse_args()
    try:
        for entry in verify_pair(args.robotweax, args.reference):
            print(f"{entry['provider']}: {entry['image']} ({entry['binary']})")
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"SRT provider check failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
