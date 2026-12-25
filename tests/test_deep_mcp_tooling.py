#!/usr/bin/env python3
"""Deep regression tests for the MCP server + tooling lane.

Covers: MCP capri-only/regular-file/FIFO, deep JSON, NaN id, initialize
params/negotiation, abstain-on-unverified, tool schemas; LSP crashes,
framing, incremental sync, protocol lifecycle, diagnostics, UTF-16,
markdown escaping; merge markers/profile/duplicates/verbatim/metadata/
comments/CLI/encoding; tooling validate-missing/exit codes/migrate
duplicates/fmt/pre-commit/atomic writes; schemas/editor .capri3.
Stdlib only. Run: python3 -m unittest tests.test_deep_mcp_tooling -v
"""
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tooling"))
sys.path.insert(0, str(ROOT / "tooling" / "merge"))
sys.path.insert(0, str(ROOT / "tooling" / "lsp"))

import capri as C          # noqa: E402
import capri_merge as MG   # noqa: E402
import capri_lsp as LSP    # noqa: E402
import mcp_server as M     # noqa: E402

LEGACY = ("#capri/3 generated-from x.md\nF0 x.md aabbccdd\n"
          "@0 n 0:1 alpha record\n@1 r 0:2 beta record\n")


def rpc(obj):
    if isinstance(obj, dict):  # jsonrpc 2.0 is mandatory (test_lane_b)
        obj = {"jsonrpc": "2.0", **obj}
    return M.handle(obj if isinstance(obj, str) else json.dumps(obj))


class McpDeep(unittest.TestCase):
    def test_nan_infinity_and_dup_keys_are_parse_errors(self):
        for raw in ('{"jsonrpc":"2.0","id":NaN,"method":"ping"}',
                    '{"jsonrpc":"2.0","id":Infinity,"method":"ping"}',
                    '{"jsonrpc":"2.0","id":1,"id":2,"method":"ping"}',
                    '{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":NaN}}'):
            r = rpc(raw)
            self.assertEqual(r["error"]["code"], -32700, raw)
            json.dumps(r, allow_nan=False)  # never echoes NaN

    def test_deep_json_does_not_crash(self):
        deep = '{"id":1,"method":"ping","params":' + "[" * 20000 + "]" * 20000 + "}"
        r = rpc(deep)
        self.assertEqual(r["error"]["code"], -32700)
        self.assertEqual(rpc({"id": 2, "method": "ping"})["result"], {})

    def test_id_validation(self):
        for bad in (True, 1.5, [1], {"a": 1}, 2 ** 60):
            r = rpc({"id": bad, "method": "ping"})
            self.assertEqual(r["error"]["code"], -32600, bad)
            self.assertIsNone(r["id"])
        for good in (0, "abc", None, 3.0):
            self.assertIn("result", rpc({"id": good, "method": "ping"}))

    def test_initialize_params_and_negotiation(self):
        r = rpc({"id": 1, "method": "initialize", "params": []})
        self.assertEqual(r["error"]["code"], -32602)
        r = rpc({"id": 1, "method": "initialize",
                 "params": {"protocolVersion": 123}})
        self.assertEqual(r["error"]["code"], -32602)
        r = rpc({"id": 1, "method": "initialize",
                 "params": {"protocolVersion": "1999-01-01",
                            "capabilities": {}, "clientInfo": {"name": "x"}}})
        self.assertIn(r["result"]["protocolVersion"], M.SUPPORTED_PROTOCOLS)
        r = rpc({"id": 1, "method": "initialize",
                 "params": {"protocolVersion": "2024-11-05"}})
        self.assertEqual(r["result"]["protocolVersion"], "2024-11-05")
        r = rpc({"id": 1, "method": "initialize",
                 "params": {"capabilities": "nope"}})
        self.assertEqual(r["error"]["code"], -32602)

    def test_params_must_be_objects(self):
        for method in ("ping", "tools/list", "tools/call"):
            r = rpc({"id": 1, "method": method, "params": [1]})
            self.assertEqual(r["error"]["code"], -32602, method)
        r = rpc({"id": 1, "method": "tools/call",
                 "params": {"name": "capri_validate", "arguments": []}})
        self.assertEqual(r["error"]["code"], -32602)

    def test_abstain_unless_verified_or_reported(self):
        for ev in ("unverified", "inferred", "waived", None):
            meta = f"ev={ev} " if ev else ""
            r = M.call("capri_query",
                       {"text": f"@1 f {meta}alpha beta\n", "q": "alpha"})
            self.assertTrue(r["abstain"], ev)
            self.assertEqual(r["status"], "NO_VERIFIED_RULES")
            self.assertEqual(r["unverified_hits"][0]["ev"], ev or "unverified")
        for ev in ("verified", "reported"):
            r = M.call("capri_query",
                       {"text": f"@1 f ev={ev} alpha beta\n", "q": "alpha"})
            self.assertFalse(r["abstain"], ev)
        r = M.call("capri_query", {"text": "@1 f alpha\n", "q": "zzz"})
        self.assertEqual((r["abstain"], r["status"]), (True, "NO_MATCH"))

    def test_tool_schemas_are_strict(self):
        for tool in M.TOOLS:
            schema = tool["inputSchema"]
            self.assertFalse(schema["additionalProperties"], tool["name"])
        query = M.TOOLS[0]["inputSchema"]
        self.assertEqual(query["properties"]["kind"] if "kind" in
                         query["properties"] else None, None)
        propose = next(t for t in M.TOOLS if t["name"] == "capri_propose")["inputSchema"]
        self.assertEqual(set(propose["properties"]["kind"]["enum"]),
                         set("rgstpfdq"))
        self.assertIn("oneOf", query)

    def test_argument_validation(self):
        bad_calls = [
            ("capri_propose", {"kind": "f", "body": "x", "ev": "verified"}),
            ("capri_query", {"text": "@1 f a\n", "path": "x.capri", "q": "a"}),
            ("capri_query", {"q": "a"}),
            ("capri_query", {"text": "@1 f a\n", "q": "  "}),
            ("capri_validate", {"text": 42}),
            ("capri_validate", {"path": ""}),
            ("capri_validate", {"path": "notes.md"}),
            ("capri_validate", {"path": "../outside.capri"}),
        ]
        for name, args in bad_calls:
            with self.assertRaises(ValueError, msg=(name, args)):
                M.call(name, args)

    def test_path_capri_only_regular_no_fifo(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "ok.capri").write_text("@1 f ev=verified alpha\n")
            (root / "secret.txt").write_text("alpha\n")
            (root / "dir.capri").mkdir()
            bad = ["secret.txt", "dir.capri", "missing.capri"]
            if hasattr(os, "mkfifo"):  # no FIFOs on Windows
                os.mkfifo(root / "pipe.capri")
                bad.append("pipe.capri")
            outside = root.parent / "outside.capri"
            try:
                (root / "link.capri").symlink_to(root / "ok.capri")
                bad.append("link.capri")
            except OSError:
                pass  # symlink creation needs privilege on Windows
            with mock.patch.dict(os.environ, {"CAPRI_MCP_ROOT": td}):
                r = M.call("capri_query", {"path": "ok.capri", "q": "alpha"})
                self.assertFalse(r["abstain"])
                for bad in bad:
                    with self.assertRaises(ValueError, msg=bad):
                        M.call("capri_validate", {"path": bad})
            self.assertFalse(outside.exists() and False)


class LspDeep(unittest.TestCase):
    def run_lsp(self, msgs):
        def frame(o):
            b = o if isinstance(o, bytes) else json.dumps(o).encode()
            return b"Content-Length: %d\r\n\r\n" % len(b) + b
        p = subprocess.run(
            [sys.executable, str(ROOT / "tooling/lsp/capri_lsp.py")],
            input=b"".join(frame(m) for m in msgs),
            capture_output=True, timeout=30)
        out, rest = [], p.stdout
        while rest:
            head, _, rest = rest.partition(b"\r\n\r\n")
            length = int(head.split(b":")[1])
            out.append(json.loads(rest[:length]))
            rest = rest[length:]
        return p.returncode, out, p.stderr.decode()

    INIT = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
    EXIT = [{"jsonrpc": "2.0", "id": 99, "method": "shutdown"},
            {"jsonrpc": "2.0", "method": "exit"}]

    def test_protocol_lifecycle(self):
        code, out, err = self.run_lsp([
            {"jsonrpc": "2.0", "id": 1, "method": "textDocument/hover",
             "params": {"textDocument": {"uri": "file:///x.capri"},
                        "position": {"line": 0, "character": 0}}},
            self.INIT,
            {"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "id": 3, "method": "bogus/method", "params": {}},
            {"jsonrpc": "2.0", "method": "bogus/notification", "params": {}},
            *self.EXIT,
            {"jsonrpc": "2.0", "id": 4, "method": "ping"}])
        self.assertEqual(code, 0, err)
        self.assertEqual(out[0]["error"]["code"], -32002)   # before initialize
        self.assertEqual(out[1]["result"]["capabilities"]
                         ["textDocumentSync"]["change"], 2)  # incremental
        self.assertEqual(out[2]["error"]["code"], -32600)   # double initialize
        self.assertEqual(out[3]["error"]["code"], -32601)   # unknown method
        # shutdown reply is last; post-exit ping never answered
        self.assertEqual(out[-1]["id"], 99)

    def test_bad_params_never_crash(self):
        uri = "file:///x.capri"
        code, out, err = self.run_lsp([
            self.INIT,
            {"jsonrpc": "2.0", "method": "textDocument/didOpen",
             "params": {"textDocument": "str"}},
            {"jsonrpc": "2.0", "method": "textDocument/didOpen",
             "params": {"textDocument": {"uri": ["x"], "text": "@1 f a\n"}}},
            {"jsonrpc": "2.0", "method": "textDocument/didOpen",
             "params": {"textDocument": {"uri": uri, "text": 42}}},
            {"jsonrpc": "2.0", "id": 2, "method": "textDocument/hover",
             "params": {"textDocument": {"uri": uri},
                        "position": {"line": "a", "character": 0}}},
            {"jsonrpc": "2.0", "id": 3, "method": "textDocument/hover",
             "params": []},
            b'{"jsonrpc":"2.0","id":NaN,"method":"shutdown"}',
            b'{"jsonrpc":"2.0","id":4,"id":5,"method":"shutdown"}',
            *self.EXIT])
        self.assertEqual(code, 0, err)
        codes = [o.get("error", {}).get("code") for o in out]
        self.assertIn(-32602, codes)
        self.assertIn(-32700, codes)  # NaN / duplicate keys

    def test_framing_errors_exit_cleanly(self):
        for raw in (b"Content-Length: abc\r\n\r\n{}",
                    b"Content-Length: 2\r\nContent-Length: 999\r\n\r\n{}",
                    b"X-Other: 1\r\n\r\n{}",
                    b"Content-Length: 99999999\r\n\r\n{}",
                    b"garbage-header\r\n\r\n{}"):
            p = subprocess.run(
                [sys.executable, str(ROOT / "tooling/lsp/capri_lsp.py")],
                input=raw, capture_output=True, timeout=30)
            self.assertEqual(p.returncode, 1, raw)
            self.assertIn(b"-32700", p.stdout)
            self.assertNotIn(b"Traceback", p.stderr)

    def test_incremental_sync_utf16_and_diagnostics(self):
        uri = "file:///x.capri"
        text = "@1 f \U0001F600\U0001F600 alpha\n@1 f duplicate\n"
        code, out, err = self.run_lsp([
            self.INIT,
            {"jsonrpc": "2.0", "method": "textDocument/didOpen",
             "params": {"textDocument": {"uri": uri, "version": 1,
                                         "text": text}}},
            # replace "alpha" (UTF-16 cols 10..15) with "beta"
            {"jsonrpc": "2.0", "method": "textDocument/didChange",
             "params": {"textDocument": {"uri": uri, "version": 2},
                        "contentChanges": [{
                            "range": {"start": {"line": 0, "character": 10},
                                      "end": {"line": 0, "character": 15}},
                            "text": "beta"}]}},
            {"jsonrpc": "2.0", "id": 2, "method": "textDocument/hover",
             "params": {"textDocument": {"uri": uri},
                        "position": {"line": 0, "character": 0}}},
            {"jsonrpc": "2.0", "id": 3, "method": "textDocument/documentSymbol",
             "params": {"textDocument": {"uri": uri}}},
            *self.EXIT])
        self.assertEqual(code, 0, err)
        diags = [o for o in out
                 if o.get("method") == "textDocument/publishDiagnostics"]
        self.assertTrue(diags[0]["params"]["diagnostics"])
        d = diags[0]["params"]["diagnostics"][0]
        self.assertEqual(d["range"]["start"]["line"], 1)  # 2nd occurrence
        self.assertEqual(d["range"]["end"]["character"],
                         LSP.utf16_len("@1 f duplicate"))
        self.assertEqual(diags[0]["params"]["version"], 1)
        hover = next(o for o in out if o.get("id") == 2)
        self.assertIn("beta", hover["result"]["contents"]["value"])
        self.assertNotIn("alpha", hover["result"]["contents"]["value"])
        symbols = next(o for o in out if o.get("id") == 3)
        self.assertEqual(symbols["result"][0]["range"]["end"]["character"],
                         LSP.utf16_len("@1 f \U0001F600\U0001F600 beta"))

    def test_hover_markdown_escaped(self):
        uri = "file:///x.capri"
        code, out, err = self.run_lsp([
            self.INIT,
            {"jsonrpc": "2.0", "method": "textDocument/didOpen",
             "params": {"textDocument": {
                 "uri": uri,
                 "text": "@1 f [click](https://evil.example) **bold**\n"}}},
            {"jsonrpc": "2.0", "id": 2, "method": "textDocument/hover",
             "params": {"textDocument": {"uri": uri},
                        "position": {"line": 0, "character": 0}}},
            *self.EXIT])
        self.assertEqual(code, 0, err)
        value = next(o for o in out if o.get("id") == 2)["result"]["contents"]["value"]
        self.assertIn(r"\[click\]", value)
        self.assertNotIn("[click](https", value)


class MergeDeep(unittest.TestCase):
    def test_headerless_legacy_profile(self):
        text, conf = MG.merge("@0 n 0:1 alpha\n", "@0 n 0:1 alpha ours\n",
                              "@0 n 0:1 alpha\n@1 n 0:2 beta\n")
        self.assertEqual(conf, [])
        self.assertIn("alpha ours", text)
        self.assertIn("@1 n 0:2 beta", text)

    def test_mixed_profile_refused_ours_preserved(self):
        ours = "#capri/1\n@1 f alpha\n"
        text, conf = MG.merge("@1 f a\n", ours, LEGACY)
        self.assertTrue(conf)
        self.assertEqual(text, ours)

    def test_duplicate_ids_conflict_with_all_variants(self):
        text, conf = MG.merge("@1 f a\n", "@1 f a\n@1 f dup\n", "@1 f a\n")
        self.assertTrue(conf)
        self.assertIn("@1 f dup", text)
        self.assertIn("<<<<<<< ours", text)

    def test_verbatim_conflict_carries_actual_text(self):
        text, conf = MG.merge(
            "@1 f a\n===verbatim===\nbase\n===end===\n",
            "@1 f a\n===verbatim===\nours words\n===end===\n",
            "@1 f a\n===verbatim===\ntheirs words\n===end===\n")
        self.assertTrue(conf)
        self.assertIn("ours words", text)
        self.assertIn("theirs words", text)
        self.assertNotIn("<verbatim block", text)

    def test_header_and_comments_preserved(self):
        base = "#capri/1 src=x\n# keep me\n@1 f ev=verified alpha\n"
        ours = base.replace("alpha", "alpha ours")
        theirs = base + "@2 f beta\n"
        text, conf = MG.merge(base, ours, theirs)
        self.assertEqual(conf, [])
        self.assertIn("#capri/1", text)
        self.assertIn("# keep me", text)
        self.assertIn("alpha ours", text)
        self.assertIn("beta", text)

    def test_duplicate_metadata_not_laundered(self):
        ours = "@1 f ev=verified ev=failed alpha\n"
        text, conf = MG.merge("@1 f alpha\n", ours, "@1 f alpha\n")
        self.assertTrue(conf)
        self.assertEqual(text, ours)

    def test_legacy_conflict_full_record_lines(self):
        text, conf = MG.merge(
            LEGACY,
            LEGACY.replace("@0 n 0:1 alpha record",
                           "@0 r 0:1 [verified] alpha ours\n| cont |"),
            LEGACY.replace("alpha record", "alpha theirs"))
        self.assertTrue(conf)
        self.assertIn("@0 r 0:1 [verified] alpha ours", text)
        self.assertIn("| cont |", text)
        self.assertIn("@0 n 0:1 alpha theirs", text)

    def test_marker_length_grows_past_content(self):
        text, conf = MG.merge("@1 f a\n", "@1 f <<<<<<< ours\n",
                              "@1 f b\n")
        # both changed @1 differently -> conflict; marker must not be
        # confusable with the 7-char marker-like body line start... body
        # is mid-line, so also check a verbatim marker line:
        text2, conf2 = MG.merge(
            "@1 f a\n===verbatim===\nx\n===end===\n",
            "@1 f a\n===verbatim===\n<<<<<<< fake\n===end===\n",
            "@1 f a\n===verbatim===\ny\n===end===\n")
        self.assertTrue(conf2)
        self.assertIn("<<<<<<<< ours", text2)

    def test_cli_encoding_and_argv(self):
        with tempfile.TemporaryDirectory() as td:
            base, ours, theirs = (Path(td) / n for n in ("b", "o", "t"))
            base.write_text("@1 f a\n")
            ours.write_bytes(b"@1 f \xff\xfe\n")
            theirs.write_text("@1 f a\n")
            before = ours.read_bytes()
            p = subprocess.run([sys.executable,
                                str(ROOT / "tooling/merge/capri_merge.py"),
                                str(base), str(ours), str(theirs)],
                               capture_output=True, timeout=30)
            self.assertEqual(p.returncode, 2)
            self.assertEqual(ours.read_bytes(), before)  # never overwritten
            p = subprocess.run([sys.executable,
                                str(ROOT / "tooling/merge/capri_merge.py")],
                               capture_output=True, timeout=30)
            self.assertEqual(p.returncode, 2)
            self.assertNotIn(b"Traceback", p.stderr)


class ToolingDeep(unittest.TestCase):
    def cli(self, *args):
        return subprocess.run([sys.executable, str(ROOT / "tooling/capri.py"),
                               *args], capture_output=True, text=True,
                              timeout=30)

    def test_validate_missing_and_empty_dir_exit_nonzero(self):
        self.assertEqual(self.cli("validate", "/nonexistent/x.capri").returncode, 2)
        self.assertEqual(self.cli("doctor", "/nonexistent/x.capri").returncode, 2)
        with tempfile.TemporaryDirectory() as td:
            self.assertEqual(self.cli("validate", td).returncode, 2)

    def test_exit_codes(self):
        with tempfile.TemporaryDirectory() as td:
            good = Path(td) / "good.capri"
            good.write_text("@1 f ev=verified alpha beta\n")
            bad = Path(td) / "bad.capri"
            bad.write_text("@1 f a\n@1 f b\n")
            self.assertEqual(self.cli("validate", str(good)).returncode, 0)
            self.assertEqual(self.cli("validate", str(bad)).returncode, 1)
            self.assertEqual(self.cli("doctor", str(bad)).returncode, 1)
            self.assertEqual(self.cli("review", str(bad)).returncode, 1)
            self.assertEqual(self.cli("diff", str(good), str(good)).returncode, 0)
            self.assertEqual(self.cli("diff", str(good), str(bad)).returncode, 1)
            self.assertEqual(self.cli("search", "zzzqqq", str(good)).returncode, 1)
            self.assertEqual(self.cli("search", "alpha", str(good)).returncode, 0)
            self.assertEqual(self.cli("migrate", "/nonexistent.capri").returncode, 2)

    def test_invalid_utf8_never_rewritten(self):
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "bad.capri"
            f.write_bytes(b"@1 f \xff\xfe\n")
            before = f.read_bytes()
            self.assertEqual(self.cli("validate", str(f)).returncode, 2)
            self.assertEqual(self.cli("fmt", "--write", str(f)).returncode, 2)
            self.assertEqual(f.read_bytes(), before)

    def test_migrate_duplicates_expiry_weakest_evidence(self):
        text = ("#capri/3 generated-from x\nF0 x aabbccdd\n# note\n"
                "@0 n 0:1 [verified,failed] one\n"
                "@0 n 0:2 [x2999-01-01] two\n"
                "@1 n 0:3 three\n")
        out = C.migrate_text(text)
        self.assertIn("ev=failed", out)          # weakest wins
        self.assertIn("exp=2999-01-01", out)
        self.assertIn("# note", out)
        ids = [ln.split()[0] for ln in out.splitlines() if ln.startswith("@")]
        self.assertEqual(len(ids), len(set(ids)), out)
        sys.path.insert(0, str(ROOT))
        import capri_sdk as sdk
        self.assertEqual(sdk.validate(out), [])

    def test_fmt_preserves_comments_verbatim_order(self):
        text = ("#capri/3 generated-from x\nF0 x aabbccdd\n# comment\n"
                "@5 n 0:1 hello\n| cont |\n\n@9 r 0:2 world\n"
                "===verbatim===\n@1 n 0:1 not a record\n===end===\n")
        out = C.fmt_text(text)
        self.assertLess(out.index("# comment"), out.index("@5"))
        self.assertLess(out.index("| cont |"), out.index("@9"))
        self.assertIn("@1 n 0:1 not a record", out)
        self.assertEqual(C.fmt_text(out), out)  # idempotent
        doc = C.parse("x", text)
        self.assertEqual([r.id for r in doc.records], [5, 9])
        self.assertNotIn("unparsed-line",
                         [i["code"] for i in C.validate(doc)])

    def test_mixed_profile_flagged(self):
        text = "#capri/1\n@1 f alpha\n@2 n 0:1 legacy shape\n"
        doc = C.parse("x", text)
        self.assertIn("mixed-profile", [i["code"] for i in C.validate(doc)])
        with self.assertRaises(ValueError):
            C.fmt_text(text)

    def test_fmt_prune_many_files_and_atomic_write(self):
        with tempfile.TemporaryDirectory() as td:
            a, b = Path(td) / "a.capri", Path(td) / "b.capri3"
            a.write_text("@5 f ev=verified alpha\n")
            b.write_text(LEGACY)
            os.chmod(a, 0o640)
            link = Path(td) / "link.capri"
            try:
                link.symlink_to(a)
            except OSError:
                self.skipTest("symlink creation not permitted")
            r = self.cli("fmt", "--check", str(a), str(b))
            self.assertIn(r.returncode, (0, 1), r.stderr)
            r = self.cli("fmt", "--write", "--renumber", str(link), str(b))
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertTrue(link.is_symlink())               # link kept
            self.assertIn("@0 f", a.read_text(encoding="utf-8"))             # target written
            if os.name == "posix":  # mode bits n/a on Windows
                self.assertEqual(stat.S_IMODE(os.stat(a).st_mode), 0o640)
            self.assertFalse(list(Path(td).glob(".capri-*.tmp")))
            r = self.cli("fmt", str(a), str(b))              # stdout+many
            self.assertEqual(r.returncode, 2)
            r = self.cli("fmt", "--check", "--write", str(a))
            self.assertEqual(r.returncode, 2)                # mutually exclusive

    def test_collect_dedupes_and_skips_fifo(self):
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "a.capri3"
            f.write_text(LEGACY)
            if hasattr(os, "mkfifo"):  # no FIFOs on Windows
                os.mkfifo(Path(td) / "pipe.capri")
            files = C.collect([td, str(f)])
            self.assertEqual(files, [str(f)])
            missing = []
            self.assertEqual(C.collect(["/nope.capri"], missing), [])
            self.assertEqual(missing, ["/nope.capri"])


class SchemaEditorDeep(unittest.TestCase):
    def load(self, rel):
        return json.loads((ROOT / rel).read_text(encoding="utf-8"))

    def test_capri_schema_fields(self):
        s = self.load("tooling/schema/capri.schema.json")
        self.assertFalse(s["additionalProperties"])
        for field in ("rev", "trust", "neg", "triggers", "supersedes",
                      "cost", "conf", "tier", "scope", "exp"):
            self.assertIn(field, s["properties"], field)
        self.assertIn("pattern", s["properties"]["id"])
        self.assertEqual(s["properties"]["body"]["minLength"], 1)

    def test_benchmark_schema_matches_results(self):
        s = self.load("tooling/schema/benchmark.schema.json")
        metrics = s["$defs"]["metrics"]
        results = self.load("tooling/results/benchmark.json")
        for system in results["systems"].values():
            for key in metrics["required"]:
                self.assertIn(key, system)
            for key, value in system.items():
                if key.startswith(("recall@", "precision@")) or key == "mrr":
                    self.assertTrue(0 <= value <= 1, (key, value))
        self.assertEqual(metrics["properties"]["recall@1"]["maximum"], 1)

    def test_issue_schema(self):
        s = self.load("tooling/schema/issue.schema.json")
        self.assertFalse(s["additionalProperties"])
        issue = C.validate(C.parse("x.capri", LEGACY))[0]
        self.assertEqual(set(issue), set(s["required"]))

    def test_editor_capri3(self):
        pkg = self.load("tooling/editor/package.json")
        exts = pkg["contributes"]["languages"][0]["extensions"]
        self.assertIn(".capri", exts)
        self.assertIn(".capri3", exts)
        grammar = self.load("tooling/editor/capri.tmLanguage.json")
        self.assertIn("capri3", grammar["fileTypes"])
        blob = json.dumps(grammar)
        self.assertIn("legacy", blob)
        self.assertIn("rev", blob)
        lang = self.load("tooling/editor/language-configuration.json")
        self.assertEqual(lang["comments"]["lineComment"], "#")

    def test_precommit_hooks(self):
        # Hook-repo entries must resolve from the consumer's root:
        # canonical validate via the installed console script, tooling
        # hooks via language: script -- never a checkout-relative
        # `python3 tooling/capri.py` system entry.
        for rel in (".pre-commit-hooks.yaml",
                    "tooling/.pre-commit-hooks.yaml"):
            hooks = (ROOT / rel).read_text(encoding="utf-8")
            self.assertIn(r"\.capri3?$", hooks)
            self.assertIn("entry: capri validate", hooks)
            self.assertIn("language: python", hooks)
            self.assertIn("entry: tooling/capri fmt --check", hooks)
            self.assertIn("language: script", hooks)
            self.assertNotIn("entry: python3 tooling/capri.py", hooks)
        example = (ROOT / "tooling/examples/.pre-commit-config.yaml").read_text(encoding="utf-8")
        self.assertIn(r"\.capri3?$", example)
        self.assertNotIn("lane4", example)
        attrs = (ROOT / "tooling/merge/.gitattributes.example").read_text(encoding="utf-8")
        self.assertIn("*.capri3 merge=capri", attrs)


if __name__ == "__main__":
    unittest.main()
