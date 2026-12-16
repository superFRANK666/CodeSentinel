"""Offline checks for the release gates, including non-client OS rejection."""

import os
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

from create_release import ASSETS, EXE, signature
from verify_windows import check_desktop, verify_provenance


class WindowsContract(unittest.TestCase):
    def test_desktop_build_ranges(self):
        for version, build in (("10", 19045), ("11", 22000), ("11", 26100)):
            check_desktop(version, 1, build)
        for version, kind, build in (
            ("10", 1, 18363), ("10", 1, 22631), ("11", 1, 19045),
            ("11", 3, 26100), ("10", 3, 20348), ("11", 2, 26100),
        ):
            with self.assertRaises(SystemExit):
                check_desktop(version, kind, build)

    def test_reject_invalid_provenance(self):
        with patch.dict(os.environ, GITHUB_SHA="a" * 40), patch(
            "verify_windows.subprocess.run", side_effect=subprocess.CalledProcessError(1, "gh")
        ) as run:
            with self.assertRaises(subprocess.CalledProcessError):
                verify_provenance(Path(EXE))
            argv = run.call_args.args[0]
            self.assertTrue(run.call_args.kwargs["check"])
            self.assertEqual(argv[argv.index("--source-digest") + 1], "a" * 40)
            self.assertEqual(argv[argv.index("--signer-workflow") + 1],
                             "superFRANK666/CodeSentinel/.github/workflows/ci.yml")

    def test_missing_publisher_blocks_signing(self):
        with patch.dict(os.environ, WINDOWS_PUBLISHER=""):
            with self.assertRaises(SystemExit):
                signature(Path(EXE))

    @unittest.skipUnless(os.name == "nt", "Windows Authenticode")
    def test_unsigned_candidate_is_rejected(self):
        for file in (ASSETS / EXE, next(ASSETS.glob("*Setup*.exe"))):
            result = subprocess.run([
                "pwsh", "-NoProfile", "-File", Path(__file__).with_name("verify_signature.ps1"),
                "-Path", file, "-Publisher", "CN=Test",
            ], capture_output=True, encoding="utf-8")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("NotSigned", result.stderr)


if __name__ == "__main__":
    unittest.main()
