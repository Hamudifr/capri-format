"""Lane D regressions: installer, PR-comment example, two CLIs.

Run: python3 -m unittest tests.test_lane_d -v   (no network: curl is
stubbed on PATH and serves a local file)
"""
import hashlib
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).parent.parent


def run_installer(td, dest, serve=None, sha="good", cwd=None, extra_env=None):
    """Stub curl serving `serve` (default local capri_sdk.py).

    sha: "good" | "bad" | None (unset). Returns (result, curl_args).
    """
    serve = serve or (ROOT / "capri_sdk.py")
    bindir = Path(td) / "stubbin"
    bindir.mkdir(exist_ok=True)
    args_file = Path(td) / "curl-args.txt"
    stub = bindir / "curl"
    stub.write_text(
        "#!/bin/sh\n"
        f"printf '%s\\n' \"$@\" > '{args_file}'\n"
        "out=''\n"
        "while [ $# -gt 0 ]; do case \"$1\" in -o) out=\"$2\"; shift 2;;"
        " *) shift;; esac; done\n"
        f"cp '{serve}' \"$out\"\n")
    stub.chmod(0o755)
    env = dict(os.environ, PATH=f"{bindir}:{os.environ['PATH']}",
               CAPRI_HOME=str(dest))
    env.pop("CAPRI_SHA256", None)
    env.pop("CAPRI_REF", None)
    if sha == "good":
        env["CAPRI_SHA256"] = hashlib.sha256(
            Path(serve).read_bytes()).hexdigest()
    elif sha == "bad":
        env["CAPRI_SHA256"] = "0" * 64
    if extra_env:
        env.update(extra_env)
    r = subprocess.run(["sh", str(ROOT / "install.sh")], env=env,
                       cwd=cwd, capture_output=True, text=True)
    args = args_file.read_text(encoding="utf-8") if args_file.exists() else ""
    return r, args


@unittest.skipUnless(os.name == "posix", "install.sh is a POSIX shell installer")
class InstallerLaneD(unittest.TestCase):
    def test_relative_capri_home_absolutized(self):
        with tempfile.TemporaryDirectory() as td:
            work = Path(td) / "work"
            work.mkdir()
            r, _ = run_installer(td, "rel/bin", cwd=work)
            self.assertEqual(r.returncode, 0, r.stderr)
            dest = work / "rel" / "bin"
            wrapper = (dest / "capri").read_text(encoding="utf-8")
            self.assertIn(str(dest), wrapper,
                          "wrapper must embed the absolute install dir")
            elsewhere = Path(td) / "elsewhere"
            elsewhere.mkdir()
            out = subprocess.run([str(dest / "capri"), "selftest"],
                                 cwd=elsewhere, capture_output=True,
                                 text=True)
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertIn("PASS", out.stdout)

    def test_newline_and_cr_capri_home_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            for bad in ("bad\nname", "bad\rname", "/tmp/x\n"):
                r, _ = run_installer(td, bad)
                self.assertNotEqual(r.returncode, 0, repr(bad))
                self.assertIn("bad CAPRI_HOME", r.stderr)

    def test_curl_https_only_including_redirects(self):
        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "home"
            r, args = run_installer(td, dest)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("--proto\n=https\n", args)
            self.assertIn("--proto-redir\n=https\n", args)
            self.assertIn("https://raw.githubusercontent.com/", args)

    def test_checksum_mandatory_even_with_manifest_present(self):
        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "home"
            dest.mkdir()
            (dest / "SHA256SUMS").write_text(
                hashlib.sha256(
                    (ROOT / "capri_sdk.py").read_bytes()).hexdigest()
                + "  capri_sdk.py\n")
            (dest / "capri_sdk.py").write_text("previous install\n")
            r, _ = run_installer(td, dest, sha=None, cwd=dest)
            self.assertNotEqual(r.returncode, 0,
                                "manifest presence must not waive "
                                "CAPRI_SHA256")
            self.assertEqual((dest / "capri_sdk.py").read_text(encoding="utf-8"),
                             "previous install\n")

    def _post_rename_failure_sdk(self, td):
        # Passes the pre-rename selftest (argv[0] is the temp file),
        # fails once installed under its real name.
        fake = Path(td) / "fake_sdk.py"
        fake.write_text(
            "import sys\n"
            "print('selftest PASS')\n"
            "raise SystemExit(0 if '.tmp.' in sys.argv[0] else 1)\n")
        return fake

    def test_post_rename_selftest_failure_rolls_back(self):
        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "home"
            dest.mkdir()
            (dest / "capri_sdk.py").write_text("previous sdk\n")
            (dest / "capri").write_text("#!/bin/sh\necho previous\n")
            (dest / "capri").chmod(0o755)
            r, _ = run_installer(td, dest,
                                 serve=self._post_rename_failure_sdk(td))
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("rolling back", r.stderr)
            self.assertEqual((dest / "capri_sdk.py").read_text(encoding="utf-8"),
                             "previous sdk\n")
            self.assertEqual((dest / "capri").read_text(encoding="utf-8"),
                             "#!/bin/sh\necho previous\n")
            self.assertEqual(
                [p.name for p in dest.glob(".*tmp*")], [])
            self.assertEqual(
                [p.name for p in dest.glob(".*bak*")], [])

    def test_post_rename_failure_without_previous_removes_new(self):
        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "home"
            r, _ = run_installer(td, dest,
                                 serve=self._post_rename_failure_sdk(td))
            self.assertNotEqual(r.returncode, 0)
            self.assertFalse((dest / "capri_sdk.py").exists())
            self.assertFalse((dest / "capri").exists())
            self.assertEqual(list(dest.glob(".*")), [])


class PrCommentExample(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = (ROOT / "examples/lane-g/pr-comment.yml").read_text(encoding="utf-8")

    def test_split_jobs_permissions(self):
        lint, _, comment = self.text.partition("\n  comment:")
        self.assertIn("permissions: {}", self.text)
        self.assertIn("contents: read", lint)
        self.assertNotIn("pull-requests: write", lint,
                         "job running PR code must not hold write token")
        self.assertIn("pull-requests: write", comment)
        self.assertNotIn("actions/checkout", comment,
                         "write-token job must not check out PR code")
        self.assertIn("needs: lint", comment)

    def test_no_splitting_or_fence_injection(self):
        self.assertIn("git diff --name-only -z", self.text)
        self.assertNotIn("$files", self.text,
                         "unquoted filename expansion is splitting/glob")
        self.assertNotIn("shellcheck disable=SC2086", self.text)
        # base_ref reaches the shell via env, never ${{ }} in run:
        self.assertIn("BASE_REF: ${{ github.base_ref }}", self.text)
        self.assertNotIn('origin/${{', self.text)
        # Report crosses jobs base64-capped and is fence-sanitised.
        self.assertIn("base64.b64encode", self.text)
        self.assertIn("validate=True", self.text)
        self.assertIn(r"`{3,}", self.text)
        self.assertIn('"on": [pull_request]', self.text)


class TwoClis(unittest.TestCase):
    def tooling(self, *args, env=None):
        e = dict(os.environ)
        e.pop("CAPRI_TOOLING_NO_WARN", None)
        if env:
            e.update(env)
        return subprocess.run(
            [sys.executable, str(ROOT / "tooling/capri.py"), *args],
            capture_output=True, text=True, env=e, timeout=60)

    def test_overlapping_command_warns_canonical(self):
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "good.capri"
            f.write_text("@1 f ev=verified alpha beta\n")
            r = self.tooling("validate", str(f))
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("not canonical capri", r.stderr)
            self.assertIn("capri_sdk.py", r.stderr)
            quiet = self.tooling("validate", str(f),
                                 env={"CAPRI_TOOLING_NO_WARN": "1"})
            self.assertNotIn("not canonical", quiet.stderr)

    def test_legacy_only_command_does_not_warn(self):
        r = self.tooling("fmt", "--check",
                         str(ROOT / "tooling/fixtures/sample.capri"))
        self.assertNotIn("not canonical", r.stderr)

    def test_selftest_delegates_to_canonical(self):
        r = self.tooling("selftest")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("selftest PASS", r.stdout)

    def test_prog_name_distinguishes_tooling_cli(self):
        r = self.tooling("--help")
        self.assertIn("capri-tooling", r.stdout)
        self.assertIn("canonical", r.stdout)


if __name__ == "__main__":
    unittest.main()
