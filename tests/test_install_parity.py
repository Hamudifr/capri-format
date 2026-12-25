"""Windows installer parity: install.ps1 must mirror install.sh semantics.

Static check only (no PowerShell on POSIX CI): same pinned ref, mandatory
64-hex CAPRI_SHA256, HTTPS-only download incl. redirects, checksum compare
before install, selftest before and after rename, backup/rollback, refusal
to replace a directory. A real Windows run is separate evidence (CI).
"""
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).parent.parent


class InstallParity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sh = (ROOT / "install.sh").read_text(encoding="utf-8")
        ps1 = ROOT / "install.ps1"
        cls.ps1 = ps1.read_text(encoding="utf-8") if ps1.exists() else ""

    def test_ps1_exists(self):
        self.assertTrue((ROOT / "install.ps1").is_file(), "install.ps1 missing")

    def test_same_pinned_ref(self):
        ref = re.search(r"CAPRI_REF:-([A-Za-z0-9._/-]+)", self.sh).group(1)
        self.assertIn(ref, self.ps1, "install.ps1 default ref drift vs install.sh")
        self.assertNotIn("main", ref)

    def test_checksum_required_64_hex(self):
        self.assertIn("CAPRI_SHA256", self.ps1)
        self.assertRegex(self.ps1, r"\[0-9a-fA-F\]\{64\}")
        self.assertIn("compare_digest", self.ps1)

    def test_https_only_download(self):
        self.assertIn(
            "https://raw.githubusercontent.com/Hamudifr/capri-format/", self.ps1)
        self.assertIn("--proto", self.ps1)
        self.assertIn("--proto-redir", self.ps1)
        self.assertNotIn("http://", self.ps1)

    def test_selftest_before_and_after_rename(self):
        self.assertGreaterEqual(self.ps1.count("selftest"), 2)
        self.assertLess(self.ps1.index("compare_digest"),
                        self.ps1.index("Move-Item"),
                        "checksum must be checked before anything is renamed in")

    def test_backup_rollback_and_dir_refusal(self):
        for token in ("Backup", "rollback", "Container"):
            self.assertIn(token, self.ps1, f"install.ps1 missing {token}")

    def test_ref_validation(self):
        # Same bad-ref classes as install.sh: traversal, leading dash/slash,
        # trailing slash, double slash, characters outside the allowlist.
        for token in ("..", "//"):
            self.assertIn(token, self.ps1, f"install.ps1 ref guard missing {token!r}")
        self.assertRegex(self.ps1, r"A-Za-z0-9\._/-")

    def test_readme_mentions_ps1(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("install.ps1", readme)
        ref = re.search(r"CAPRI_REF:-([A-Za-z0-9._/-]+)", self.sh).group(1)
        self.assertIn(f"capri-format/{ref}/install.ps1", readme,
                      "README install.ps1 ref drift")


    @unittest.skipUnless(os.name == "nt" and shutil.which("powershell"),
                         "install.ps1 execution proof needs Windows PowerShell")
    def test_ps1_refuses_without_checksum_and_keeps_previous(self):
        # No network: the checksum gate fires before any download.
        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "bin"
            dest.mkdir()
            (dest / "capri_sdk.py").write_text("previous install\n")
            env = {k: v for k, v in os.environ.items()
                   if k not in ("CAPRI_SHA256", "CAPRI_REF")}
            env["CAPRI_HOME"] = str(dest)
            r = subprocess.run(
                ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
                 "-File", str(ROOT / "install.ps1")],
                env=env, capture_output=True, text=True, timeout=60)
            self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertEqual((dest / "capri_sdk.py").read_text(),
                             "previous install\n",
                             "failed install must not clobber")


if __name__ == "__main__":
    unittest.main()
