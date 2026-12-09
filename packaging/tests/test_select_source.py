import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SELECT_SOURCE = Path(__file__).resolve().parents[1] / "select_source.py"


class PackagingSourceSelectionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)

    def manifest(self, version, commit, *, data_overrides=None):
        url = f"https://github.com/Robotweax/transport/archive/{commit}.tar.gz"
        digest = "f" * 64
        data = {"version": version, "tag": f"v{version}", "commit": commit,
                "url": url, "sha256": digest}
        data.update(data_overrides or {})
        (self.directory / f"source-{version}.json").write_text(
            json.dumps(data), encoding="utf-8",
        )
        return f"{url} {digest}\n"

    def run_selector(self, *args):
        return subprocess.run(
            [sys.executable, SELECT_SOURCE, "--directory", self.directory, *args],
            text=True, capture_output=True, check=False,
        )

    def test_matching_tag_selects_active_manifest(self):
        self.manifest("1.2.9", "a" * 40)
        expected = self.manifest("1.2.10", "b" * 40)
        result = self.run_selector("--tag", "v1.2.10", "--tagged-commit", "b" * 40)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, expected)

    def test_new_tag_with_only_previous_manifest_fails(self):
        self.manifest("1.2.9", "a" * 40)
        result = self.run_selector("--tag", "v1.2.10", "--tagged-commit", "b" * 40)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assertIn("does not match release tag v1.2.10", result.stderr)

    def test_historical_tag_cannot_qualify_newer_recipes(self):
        self.manifest("1.2.9", "a" * 40)
        self.manifest("1.2.10", "b" * 40)
        result = self.run_selector("--tag", "v1.2.9", "--tagged-commit", "a" * 40)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assertIn("does not match release tag v1.2.9", result.stderr)

    def test_wrong_tag_version_or_commit_fails(self):
        for overrides in ({"tag": "v1.2.9"}, {"version": "1.2.9"}, {"commit": "b" * 40}):
            with self.subTest(overrides=overrides):
                self.manifest("1.2.10", "a" * 40, data_overrides=overrides)
                result = self.run_selector("--tag", "v1.2.10", "--tagged-commit", "a" * 40)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")
                self.assertIn("does not match release tag", result.stderr)

    def test_tag_manifest_cannot_point_to_previous_archive(self):
        self.manifest("1.2.10", "a" * 40, data_overrides={
            "url": "https://github.com/Robotweax/transport/archive/" + "b" * 40 + ".tar.gz",
        })
        result = self.run_selector("--tag", "v1.2.10", "--tagged-commit", "a" * 40)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("URL does not pin", result.stderr)

    def test_untagged_run_uses_latest_numeric_version(self):
        self.manifest("1.2.9", "a" * 40)
        expected = self.manifest("1.2.10", "b" * 40)
        result = self.run_selector()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, expected)
