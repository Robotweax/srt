"""Unit tests for tools/build_proverif.py failover, checksum enforcement, and caching."""
from __future__ import annotations

from contextlib import redirect_stderr
import importlib.util
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "build_proverif", ROOT / "tools" / "build_proverif.py"
)
assert SPEC is not None and SPEC.loader is not None
build_proverif = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(build_proverif)


class BuildProverifTests(unittest.TestCase):
    def test_requires_extraction_filter_before_download(self):
        with tempfile.TemporaryDirectory() as output, \
                patch.object(build_proverif, "tarfile", object()), \
                patch.object(sys, "argv", ["builder", "--output", output]), \
                patch.object(build_proverif, "download") as download, \
                redirect_stderr(io.StringIO()) as stderr:
            with self.assertRaises(SystemExit) as stopped:
                build_proverif.main()
            self.assertEqual(stopped.exception.code, 2)
            self.assertIn("tarfile.data_filter", stderr.getvalue())
            download.assert_not_called()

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
