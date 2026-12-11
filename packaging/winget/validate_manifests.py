#!/usr/bin/env python3
"""Validate generated WinGet manifests against the official JSON schemas.

Usage: validate_manifests.py SCHEMA_DIRECTORY MANIFEST_ROOT

SCHEMA_DIRECTORY holds manifest.{version,installer,defaultLocale}.<v>.json from
microsoft/winget-cli schemas/JSON/manifests/v<v>. Each package directory must
contain exactly one manifest of each type, with matching identifier and version.
"""

from __future__ import annotations

import sys
from pathlib import Path

import jsonschema
import yaml

from generate_manifests import MANIFEST_VERSION

TYPES = ("version", "installer", "defaultLocale")


def main() -> int:
    schemas_dir, root = Path(sys.argv[1]), Path(sys.argv[2])
    validators = {}
    for manifest_type in TYPES:
        schema = yaml.safe_load((schemas_dir / f"manifest.{manifest_type}.{MANIFEST_VERSION}.json").read_text(encoding="utf-8"))
        jsonschema.Draft7Validator.check_schema(schema)
        validators[manifest_type] = jsonschema.Draft7Validator(schema)
    packages = sorted({path.parent for path in root.rglob("*.yaml")})
    if not packages:
        print("no manifests found", file=sys.stderr)
        return 1
    failed = False
    for package in packages:
        seen = {}
        package_failed = False
        for path in sorted(package.glob("*.yaml")):
            # BaseLoader keeps every scalar a string, as WinGet reads them.
            document = yaml.load(path.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
            manifest_type = document.get("ManifestType")
            if manifest_type not in validators or manifest_type in seen:
                print(f"{path}: unexpected or duplicate ManifestType {manifest_type!r}", file=sys.stderr)
                package_failed = True
                continue
            seen[manifest_type] = document
            for error in validators[manifest_type].iter_errors(document):
                print(f"{path}: {'/'.join(map(str, error.absolute_path))}: {error.message}", file=sys.stderr)
                package_failed = True
        if set(seen) != set(TYPES):
            print(f"{package}: needs one manifest of each type {TYPES}", file=sys.stderr)
            package_failed = True
        elif (len({(doc["PackageIdentifier"], doc["PackageVersion"]) for doc in seen.values()}) != 1
              or package.name != seen["version"]["PackageVersion"]):
            print(f"{package}: identifier or version differ between manifests", file=sys.stderr)
            package_failed = True
        print(f"{package}: {'INVALID' if package_failed else 'valid'}")
        failed = failed or package_failed
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
