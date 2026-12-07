import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


INTEROP_DIRECTORY = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(INTEROP_DIRECTORY))

import reference_version  # noqa: E402


VALID_VERSIONS = {
    "1.5.7": 0x010507,
    "01.005.007": 0x010507,
    "66823": 0x010507,
    "0x010507": 0x010507,
    "0O202407": 0x010507,
    "0b10000010100000111": 0x010507,
    "010": 10,
    "0": 0,
    "255.255.255": 0xFFFFFF,
    "0XFFFFFF": 0xFFFFFF,
}
INVALID_VERSIONS = (
    "", "1.2", "1.2.999", "1.2.3.4", "-1", "+1", " 1", "1 ", "1_0",
    "١.٢.٣", "0x", "0x+1", "0o8", "0b2", "16777216", "0x1000000",
)
GROUP_PEER = os.environ.get("ROBOTWEAX_SRT_TEST_GROUP_PEER")


class ReferenceVersionTests(unittest.TestCase):
    def test_dotted_and_integer_forms_match(self):
        for value, expected in VALID_VERSIONS.items():
            with self.subTest(value=value):
                self.assertEqual(reference_version.parse_srt_version(value), expected)
        self.assertEqual(
            reference_version.format_srt_version(0x010507), "1.5.7"
        )

    def test_primary_version_comes_from_public_header(self):
        with tempfile.TemporaryDirectory() as raw_directory:
            header = Path(raw_directory) / "version.h"
            header.write_text(
                "#define SRT_VERSION_MAJOR 2\n"
                "#define SRT_VERSION_MINOR 3\n"
                "#define SRT_VERSION_PATCH 4\n",
                encoding="utf-8",
            )
            self.assertEqual(
                reference_version.compatible_srt_version(header), 0x020304
            )

    def test_invalid_versions_fail_closed(self):
        for value in INVALID_VERSIONS:
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    reference_version.parse_srt_version(value)

    @unittest.skipUnless(GROUP_PEER, "requires the built group peer")
    def test_group_peer_uses_same_version_syntax(self):
        # Profile validation follows version parsing and exits before opening a socket.
        command = [
            GROUP_PEER, "caller", "127.0.0.1", "9000", "broadcast", "9001",
            "invalid-test-profile",
        ]
        for value in (*VALID_VERSIONS, *INVALID_VERSIONS):
            with self.subTest(value=value):
                result = subprocess.run(
                    command,
                    env={**os.environ, "ROBOTWEAX_SRT_GROUP_EXPECTED_PEER_VERSION": value},
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                self.assertEqual(result.returncode, 2, result.stderr)
                expected = (
                    "unsupported group profile: invalid-test-profile"
                    if value in VALID_VERSIONS
                    else "invalid expected peer version environment"
                )
                self.assertEqual(result.stderr.strip(), expected)


if __name__ == "__main__":
    unittest.main()
