#!/usr/bin/env python3

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
PYTHON_LAUNCHER = REPOSITORY_ROOT / "tools" / "python"


@unittest.skipUnless(os.name == "posix", "the launcher is POSIX-only")
class PythonLauncherTests(unittest.TestCase):
    def test_launcher_selects_a_supported_interpreter(self) -> None:
        environment = os.environ.copy()
        environment.pop("ROBOTWEAX_SRT_PYTHON", None)
        result = subprocess.run(
            [
                str(PYTHON_LAUNCHER),
                "-c",
                "import sys; print(f'{sys.version_info.major}."
                "{sys.version_info.minor}')",
            ],
            cwd=REPOSITORY_ROOT,
            env=environment,
            check=True,
            capture_output=True,
            text=True,
        )
        version = tuple(int(part) for part in result.stdout.strip().split("."))
        self.assertGreaterEqual(version, (3, 10))

    def test_supported_explicit_interpreter_is_used(self) -> None:
        environment = os.environ.copy()
        environment["ROBOTWEAX_SRT_PYTHON"] = sys.executable
        result = subprocess.run(
            [str(PYTHON_LAUNCHER), "-c", "import sys; print(sys.executable)"],
            cwd=REPOSITORY_ROOT,
            env=environment,
            check=True,
            capture_output=True,
            text=True,
        )
        self.assertEqual(
            Path(result.stdout.strip()).resolve(),
            Path(sys.executable).resolve(),
        )

    def test_unsupported_explicit_interpreter_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            unsupported = Path(directory) / "unsupported-python"
            unsupported.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
            unsupported.chmod(0o755)
            environment = os.environ.copy()
            environment["ROBOTWEAX_SRT_PYTHON"] = str(unsupported)
            result = subprocess.run(
                [str(PYTHON_LAUNCHER), "--version"],
                cwd=REPOSITORY_ROOT,
                env=environment,
                check=False,
                capture_output=True,
                text=True,
            )

        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertIn("Python 3.10 or newer", result.stderr)
        self.assertIn(str(unsupported), result.stderr)

    def test_launcher_falls_back_to_recent_versioned_python(self) -> None:
        dirname = shutil.which("dirname")
        self.assertIsNotNone(dirname)
        for candidate in ("python3.14", "python3.15"):
            with (
                self.subTest(candidate=candidate),
                tempfile.TemporaryDirectory() as directory,
            ):
                root = Path(directory)
                launcher = root / "tools" / "python"
                launcher.parent.mkdir()
                shutil.copy2(PYTHON_LAUNCHER, launcher)
                bin_dir = root / "bin"
                bin_dir.mkdir()
                (bin_dir / "dirname").symlink_to(dirname)
                old_python = bin_dir / "python3"
                old_python.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
                old_python.chmod(0o755)
                fallback = bin_dir / candidate
                fallback.write_text(
                    f"#!/bin/sh\nprintf '%s\\n' '{candidate}'\n",
                    encoding="utf-8",
                )
                fallback.chmod(0o755)
                result = subprocess.run(
                    [str(launcher), "--version"],
                    cwd=root,
                    env={"PATH": str(bin_dir)},
                    check=True,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(result.stdout.strip(), candidate)


if __name__ == "__main__":
    unittest.main()
