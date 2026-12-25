"""Lane B regressions: version consistency, MCP strictness, installer.

Run: python3 -m unittest tests.test_lane_b -v   (no network: installer
tests stub curl on PATH and serve the local capri_sdk.py)
"""
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))
import mcp_server as M  # noqa: E402


def _version():
    m = re.search(r'^version = "([^"]+)"',
                  (ROOT / "pyproject.toml").read_text(encoding="utf-8"), re.M)
    return m.group(1)


class VersionConsistency(unittest.TestCase):
    def test_all_surfaces_agree(self):
        v = _version()
        cargo = re.search(r'^version = "([^"]+)"',
                          (ROOT / "sdk/rust/Cargo.toml").read_text(encoding="utf-8"), re.M)
        self.assertEqual(cargo.group(1), v, "Rust Cargo.toml drift")
        ts = json.loads((ROOT / "sdk/ts/package.json").read_text(encoding="utf-8"))
        self.assertEqual(ts["version"], v, "npm package.json drift")
        self.assertEqual(M.SERVER_VERSION, v, "MCP serverInfo drift")
        init = M.handle(json.dumps({"jsonrpc": "2.0", "id": 1,
                                    "method": "initialize", "params": {}}))
        self.assertEqual(init["result"]["serverInfo"]["version"], v)
        install = (ROOT / "install.sh").read_text(encoding="utf-8")
        self.assertIn(f"CAPRI_REF:-v{v}", install, "installer ref drift")
        pub = (ROOT / "PUBLISHING.capri").read_text(encoding="utf-8")
        self.assertIn(f"version {v}", pub)
        self.assertNotRegex(pub, r"version 0\.1\.[01]\b",
                            "PUBLISHING.capri stale version claim")
        for rel in ("README.md", "README.capri"):
            self.assertIn(f"capri-format/v{v}/install.sh",
                          (ROOT / rel).read_text(encoding="utf-8"), f"{rel} install ref")

    def test_pyproject_ships_capri_extras(self):
        mods = re.search(r"py-modules = \[(.*?)\]",
                         (ROOT / "pyproject.toml").read_text(encoding="utf-8")).group(1)
        for mod in ("capri_sdk", "mcp_server", "capri_extras"):
            self.assertIn(f'"{mod}"', mods)


class McpStrictness(unittest.TestCase):
    def test_jsonrpc_2_0_exact(self):
        for raw in ('{"id":1,"method":"ping"}',
                    '{"jsonrpc":"1.0","id":1,"method":"ping"}',
                    '{"jsonrpc":2.0,"id":1,"method":"ping"}',
                    '{"method":"notifications/initialized"}'):
            r = M.handle(raw)
            self.assertEqual(r["error"]["code"], M.INVALID_REQUEST, raw)
        ok = M.handle('{"jsonrpc":"2.0","id":1,"method":"ping"}')
        self.assertEqual(ok["result"], {})
        self.assertIsNone(M.handle(
            '{"jsonrpc":"2.0","method":"notifications/initialized"}'))

    def test_read_only_hints_and_schema_case(self):
        self.assertEqual([t["name"] for t in M.TOOLS],
                         ["capri_query", "capri_validate",
                          "capri_get", "capri_propose"])
        for tool in M.TOOLS:
            ann = tool["annotations"]
            self.assertTrue(ann["readOnlyHint"], tool["name"])
            self.assertFalse(ann["destructiveHint"], tool["name"])
            self.assertFalse(ann["openWorldHint"], tool["name"])
        pat = M.TOOLS[0]["inputSchema"]["properties"]["path"]["pattern"]
        for name in ("a.capri", "a.CAPRI", "a.Capri"):
            self.assertRegex(name, pat)
        self.assertNotRegex("a.capri.txt", pat)

    def test_get_by_id_and_warnings(self):
        text = ("@1 g ev=verified !email Never send email unapproved\n"
                "@2 f ev=unverified exp=2020-01-01 stale fact here\n"
                "@3 r ev=verified supersedes=1 Newer email rule\n")
        r = M.call("capri_get", {"text": text, "id": "1"})
        self.assertTrue(r["found"])
        self.assertIn("superseded", r["warnings"])
        r = M.call("capri_get", {"text": text, "id": 2})
        self.assertIn("evidence:unverified", r["warnings"])
        self.assertTrue(any(w.startswith("expired:")
                            for w in r["warnings"]))
        r = M.call("capri_get", {"text": text, "id": "nope"})
        self.assertEqual((r["found"], r["status"], r["record"]),
                         (False, "NOT_FOUND", None))
        with self.assertRaises(ValueError):
            M.call("capri_get", {"text": text, "id": "  "})

    def test_validate_warnings_separate_from_errors(self):
        r = M.call("capri_validate",
                   {"text": "@1 f ev=verified rev=2020-01-01 body ok\n"})
        self.assertEqual(r["errors"], [])
        self.assertTrue(any("review due" in w for w in r["warnings"]))

    def test_path_walk_cache_and_symlinks(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sub").mkdir()
            f = root / "sub" / "A.CAPRI"  # uppercase ext accepted
            f.write_text("@1 f ev=verified Alpha beta gamma\n")
            outside = root.parent / "outside.capri"
            bad = ["../outside.capri", "sub/../../x.capri"]
            try:
                (root / "link.capri").symlink_to(f)
                (root / "dirlink").symlink_to(root / "sub",
                                              target_is_directory=True)
                bad += ["link.capri", "dirlink/A.CAPRI"]
            except OSError:
                pass  # symlink creation needs privilege on Windows
            with mock.patch.dict(os.environ, {"CAPRI_MCP_ROOT": td}):
                M._cache.clear()
                r = M.call("capri_query",
                           {"path": "sub/A.CAPRI", "q": "alpha"})
                self.assertFalse(r["abstain"])
                self.assertEqual(len(M._cache), 1)
                # unchanged file => cache hit, still one entry
                r = M.call("capri_query",
                           {"path": "sub/A.CAPRI", "q": "alpha"})
                self.assertFalse(r["abstain"], "expected cache hit")
                self.assertEqual(len(M._cache), 1)
                # same size + restored mtime still misses: ctime is in
                # the key and utime cannot restore it, so fresh text
                # (Omega) is served and alpha no longer matches
                st = f.stat()
                f.write_text("@1 f ev=verified Omega beta gamma\n")
                os.utime(f, ns=(st.st_atime_ns, st.st_mtime_ns))
                r = M.call("capri_query",
                           {"path": "sub/A.CAPRI", "q": "alpha"})
                self.assertTrue(r["abstain"],
                                "ctime change must invalidate cache")
                # new mtime => fresh read, no stale hit
                os.utime(f, ns=(st.st_atime_ns, st.st_mtime_ns + 10**9))
                r = M.call("capri_query",
                           {"path": "sub/A.CAPRI", "q": "alpha"})
                self.assertTrue(r["abstain"])
                for bad in bad:
                    with self.assertRaises(ValueError, msg=bad):
                        M.call("capri_query", {"path": bad, "q": "x"})
                r = M.call("capri_get",
                           {"path": str(f), "id": "1"})  # absolute in root
                self.assertTrue(r["found"])
            M._cache.clear()


@unittest.skipUnless(os.name == "posix", "install.sh is a POSIX shell installer")
class Installer(unittest.TestCase):
    def _run(self, td, dest, sha_marker):
        """Stub curl serving local capri_sdk.py; sha_marker: hex|None|bad."""
        bindir = Path(td) / "bin"
        bindir.mkdir(exist_ok=True)
        stub = bindir / "curl"
        stub.write_text(
            "#!/bin/sh\n"
            "out=''\n"
            "while [ $# -gt 0 ]; do case \"$1\" in -o) out=\"$2\"; shift 2;;"
            " *) shift;; esac; done\n"
            f"cp '{ROOT}/capri_sdk.py' \"$out\"\n")
        stub.chmod(0o755)
        env = dict(os.environ, PATH=f"{bindir}:{os.environ['PATH']}",
                   CAPRI_HOME=str(dest))
        env.pop("CAPRI_SHA256", None)
        if sha_marker == "good":
            env["CAPRI_SHA256"] = hashlib.sha256(
                (ROOT / "capri_sdk.py").read_bytes()).hexdigest()
        elif sha_marker == "bad":
            env["CAPRI_SHA256"] = "0" * 64
        return subprocess.run(["sh", str(ROOT / "install.sh")],
                              env=env, capture_output=True, text=True)

    def test_mandatory_checksum_preserves_existing(self):
        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "home"
            dest.mkdir()
            (dest / "capri_sdk.py").write_text("previous install\n")
            for marker in (None, "bad"):
                r = self._run(td, dest, marker)
                self.assertNotEqual(r.returncode, 0, marker)
                self.assertEqual((dest / "capri_sdk.py").read_text(encoding="utf-8"),
                                 "previous install\n",
                                 "failed install must not clobber")
                self.assertEqual(list(dest.glob(".*tmp*")), [])

    def test_atomic_install_capri_home_escaping(self):
        with tempfile.TemporaryDirectory() as td:
            # space, $, backtick, quote: wrapper must not expand/execute
            dest = Path(td) / "my $HOME `id` 'capri'"
            r = self._run(td, dest, "good")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertTrue((dest / "capri_sdk.py").exists())
            self.assertEqual(list(dest.glob(".*tmp*")), [])
            out = subprocess.run([str(dest / "capri"), "selftest"],
                                 capture_output=True, text=True)
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertIn("PASS", out.stdout + out.stderr)


if __name__ == "__main__":
    unittest.main()
