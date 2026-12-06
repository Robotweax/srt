"""The pinned Mbed TLS download retries and never accepts a wrong archive."""
import hashlib
import io
from pathlib import Path
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
import urllib.error
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tools'))
import build_mbedtls as dependency


class Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *_args):
        self.close()


class MbedTlsDownloadRetryTests(unittest.TestCase):
    def test_requires_extraction_filter_before_download(self):
        with tempfile.TemporaryDirectory() as output, \
                patch.object(dependency, "tarfile", object()), \
                patch.object(sys, "argv", ["builder", "--output", output]), \
                patch.object(dependency, "download") as download, \
                redirect_stderr(io.StringIO()) as stderr:
            with self.assertRaises(SystemExit) as stopped:
                dependency.main()
            self.assertEqual(stopped.exception.code, 2)
            self.assertIn("tarfile.data_filter", stderr.getvalue())
            download.assert_not_called()

    def download(self, outcomes, content=b'pinned archive bytes'):
        calls = []
        sleeps = []

        def urlopen(url, timeout):
            self.assertEqual(url, dependency.URL)
            self.assertEqual(timeout, dependency.DOWNLOAD_TIMEOUT_SECONDS)
            calls.append(url)
            outcome = outcomes[len(calls) - 1]
            if isinstance(outcome, Exception):
                raise outcome
            return Response(outcome)

        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / 'mbedtls.tar.bz2'
            error = None
            with patch.object(dependency.urllib.request, 'urlopen', urlopen), \
                    patch.object(dependency.time, 'sleep', sleeps.append), \
                    patch.object(dependency, 'SHA256',
                                 hashlib.sha256(content).hexdigest()), \
                    patch.object(dependency.sys, 'stderr', io.StringIO()):
                try:
                    dependency.download(archive)
                except RuntimeError as raised:
                    error = raised
            stored = archive.read_bytes() if archive.exists() else None
            leftovers = [p.name for p in Path(directory).iterdir() if p != archive]
        return stored, len(calls), sleeps, error, leftovers

    def test_first_success_needs_no_retry(self):
        content = b'pinned archive bytes'
        stored, calls, sleeps, error, leftovers = self.download([content])
        self.assertEqual((stored, calls, sleeps, error, leftovers),
                         (content, 1, [], None, []))

    def test_transient_failures_are_retried(self):
        content = b'pinned archive bytes'
        stored, calls, sleeps, error, leftovers = self.download([
            urllib.error.URLError('connection reset'),
            TimeoutError('timed out'),
            content,
        ])
        self.assertEqual(stored, content)
        self.assertEqual(calls, 3)
        self.assertEqual(len(sleeps), 2)
        self.assertIsNone(error)
        self.assertEqual(leftovers, [])

    def test_wrong_bytes_are_never_kept(self):
        stored, calls, sleeps, error, leftovers = self.download(
            [b'something else'] * dependency.DOWNLOAD_ATTEMPTS)
        self.assertIsNone(stored)
        self.assertEqual(calls, dependency.DOWNLOAD_ATTEMPTS)
        self.assertEqual(len(sleeps), dependency.DOWNLOAD_ATTEMPTS - 1)
        self.assertIn('checksum', str(error))
        self.assertEqual(leftovers, [])


if __name__ == '__main__':
    unittest.main()
