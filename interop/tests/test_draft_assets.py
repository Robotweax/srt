"""Regression coverage for retries of the Windows SDK release upload."""
import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    "upload_draft_assets", Path(__file__).resolve().parents[2] / "packaging/windows/upload_draft_assets.py"
)
assert SPEC and SPEC.loader
assets = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(assets)


class DraftAssetTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.paths = [Path(directory.name) / name for name in ("installer.exe", "SHA256SUMS")]
        for path in self.paths:
            path.write_bytes(path.name.encode())
        self.draft = {"databaseId": 123, "isDraft": True}

    def uploaded(self, path):
        return {"name": path.name, "state": "uploaded",
                "digest": "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()}

    def test_partial_retry_uploads_only_missing_files(self):
        with patch.object(assets, "gh_json", side_effect=[self.draft, [[], [self.uploaded(self.paths[1])]]]), \
                patch.object(assets.subprocess, "run") as run:
            assets.upload("org/repo", "v1", self.paths)
            run.assert_called_once_with(["gh", "release", "upload", "v1", "--repo", "org/repo",
                                         str(self.paths[0])], check=True)

    def test_completed_retry_skips_upload(self):
        with patch.object(assets, "gh_json", side_effect=[self.draft, [[self.uploaded(p) for p in self.paths]]]), \
                patch.object(assets.subprocess, "run") as run:
            assets.upload("org/repo", "v1", self.paths)
            run.assert_not_called()

    def test_conflict_checked_before_any_upload(self):
        matching = self.uploaded(self.paths[1])
        for change in ({"digest": "sha256:wrong"}, {"digest": None}, {"state": "starter"}):
            with self.subTest(change=change), \
                    patch.object(assets, "gh_json", side_effect=[self.draft, [[matching | change]]]), \
                    patch.object(assets.subprocess, "run") as run:
                with self.assertRaisesRegex(ValueError, "SHA256SUMS"):
                    assets.upload("org/repo", "v1", self.paths)
                run.assert_not_called()

    def test_published_release_is_refused(self):
        with patch.object(assets, "gh_json", return_value={"isDraft": False}), \
                patch.object(assets.subprocess, "run") as run:
            with self.assertRaisesRegex(ValueError, "published"):
                assets.upload("org/repo", "v1", self.paths)
            run.assert_not_called()
