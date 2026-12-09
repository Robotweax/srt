"""Select the pinned source archive for packaging qualification."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re


VERSION = r"[0-9]+\.[0-9]+\.[0-9]+"


def select_source(
    directory: Path, tag: str | None, tagged_commit: str | None,
) -> tuple[str, str]:
    manifests = [
        path for path in directory.glob("source-*.json")
        if re.fullmatch(VERSION, path.stem.removeprefix("source-"))
    ]
    if not manifests:
        raise ValueError(f"no source manifests in {directory}")
    manifest = max(
        manifests,
        key=lambda path: tuple(int(part) for part in path.stem.removeprefix("source-").split(".")),
    )
    version = manifest.stem.removeprefix("source-")
    data = json.loads(manifest.read_text(encoding="utf-8"))
    revision = data["commit"]
    if tag is not None and (
        tag != f"v{version}" or data.get("tag") != tag
        or data["version"] != version or revision != tagged_commit
    ):
        raise ValueError(f"active manifest {manifest} does not match release tag {tag} at {tagged_commit}")
    if not re.fullmatch(r"[a-f0-9]{40}", revision):
        raise ValueError(f"{manifest} has an invalid source commit")
    url = f"https://github.com/Robotweax/transport/archive/{revision}.tar.gz"
    if data["url"] != url:
        raise ValueError(f"{manifest} URL does not pin the declared source commit")
    if not re.fullmatch(r"[a-f0-9]{64}", data["sha256"]):
        raise ValueError(f"{manifest} has an invalid SHA-256 digest")
    return url, data["sha256"]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, default=Path(__file__).parent)
    parser.add_argument("--tag")
    parser.add_argument("--tagged-commit")
    args = parser.parse_args()
    if (args.tag is None) != (args.tagged_commit is None):
        parser.error("--tag and --tagged-commit must be supplied together")
    try:
        url, digest = select_source(args.directory, args.tag, args.tagged_commit)
    except (OSError, KeyError, TypeError, ValueError) as error:
        parser.error(str(error))
    print(url, digest)


if __name__ == "__main__":
    main()
