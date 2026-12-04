"""Unit tests for tools/build_proverif.py failover, checksum enforcement, and caching."""
from __future__ import annotations

import importlib.util
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "build_proverif", ROOT / "tools" / "build_proverif.py"
)
assert SPEC is not None and SPEC.loader is not None
build_proverif = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(build_proverif)


class BuildProverifTests(unittest.TestCase):
    def test_pinned_mirrors_and_checksum(self) -> None:
        self.assertEqual(build_proverif.VERSION, "2.05")
        self.assertEqual(
            build_proverif.SHA256,
            "4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4",
        )
        self.assertGreaterEqual(len(build_proverif.URLS), 2)
        self.assertIn("proverif.inria.fr", build_proverif.URLS[0])
        self.assertIn("opam.ocaml.org/cache/sha256/", build_proverif.URLS[1])

    def test_self_test_failover_checksum_and_cache(self) -> None:
        self.assertEqual(build_proverif.run_self_test(), 0)


if __name__ == "__main__":
    unittest.main()
