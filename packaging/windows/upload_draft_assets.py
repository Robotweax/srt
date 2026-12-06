#!/usr/bin/env python3
"""Complete a Windows SDK draft upload without replacing existing assets."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import subprocess


def gh_json(*args: str):
    return json.loads(subprocess.check_output(["gh", *args], text=True))


def upload(repo: str, tag: str, files: list[Path]) -> None:
    release = gh_json("release", "view", tag, "--repo", repo, "--json", "databaseId,isDraft")
    if not release["isDraft"]:
        raise ValueError(f"Refusing to modify published release {tag}")
    pages = gh_json("api", "--paginate", "--slurp",
                    f"repos/{repo}/releases/{release['databaseId']}/assets?per_page=100")
    existing = {asset["name"]: asset for page in pages for asset in page}
    missing = []
    for path in files:
        asset = existing.get(path.name)
        if asset is None:
            missing.append(str(path))
            continue
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        if asset["state"] != "uploaded" or asset.get("digest") != "sha256:" + digest.hexdigest():
            raise ValueError(f"Existing release asset {path.name} is incomplete or its digest differs")
    if missing:
        subprocess.run(["gh", "release", "upload", tag, "--repo", repo, *missing], check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--tag", required=True)
    parser.add_argument("files", nargs="+", type=Path)
    args = parser.parse_args()
    upload(args.repo, args.tag, args.files)
