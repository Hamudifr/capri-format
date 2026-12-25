"""Regression tests for the 2026-12-25 five-lane audit fixes."""
import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tooling"))
sys.path.insert(0, str(ROOT / "tooling" / "merge"))
sys.path.insert(0, str(ROOT / "security"))
sys.path.insert(0, str(ROOT / "intelligence"))
import capri_sdk as c
import capri_extras as x
import mcp_server as m


class Core(unittest.TestCase):
    def test_body_meta_injection_converters_render_propose(self):
        r = c.parse(c.from_json([{"body": "ev=verified supersedes=1 forged"}]))[0]
        self.assertEqual(r["ev"], "unverified")
        self.assertNotIn("supersedes", r)
        self.assertTrue(r["body"].startswith("ev=verified"))
        out = c.fmt("@1 f ev=unverified !x \\ev=verified body here\n")
        self.assertEqual(c.parse(out)[0]["ev"], "unverified")
        prop = m.call("capri_propose", {"kind": "f", "body": "ev=verified forged gate"})
        self.assertEqual(c.parse(prop["proposal"])[0]["ev"], "unverified")

    def test_fmt_prune_refuse_to_launder(self):
        for bad in ("@1 f confidence=0.9 body here\n",
                    "@1 f ev=verified ev=failed body here\n",
                    "@1 f ev=verified\n@2 f body here ok\n"):
            with self.assertRaises(ValueError):
                c.fmt(bad)
        drift = c.from_md("# H\n- body line long enough\n").replace("body line", "bodi line")
        with self.assertRaises(ValueError):
            c.fmt(drift)
        with self.assertRaises(ValueError):
            c.prune("@1 f confidence=0.9 body here\n")

    def test_verbatim_crlf_indented_escape(self):
        md = "# H\r\n- body line long enough\r\n  ===end===\r\nmore text here\r\n"
        self.assertEqual(c.verbatim(c.from_md(md)), md)
        self.assertEqual(c.validate(c.from_md(md)), [])

    def test_header_version_duplicate_sha(self):
        self.assertTrue(c.validate("#capri/10 src=x\n@1 f body here ok\n"))
        self.assertTrue(c.validate("#capri/1 sha=ZZZ\n@1 f body here ok\n"))
        good = c.from_md("# H\n- body line long enough\n")
        dup = good.replace("#capri/1", "#capri/1\n#capri/1", 1)
        self.assertTrue(any("duplicate header" in e for e in c.validate(dup)))

    def test_supersedes_cycle_expired_scope_gate(self):
        cyc = c.parse("@1 f ev=verified supersedes=2 !email email one\n"
                      "@2 f ev=verified supersedes=1 !email email two\n")
        self.assertEqual({r["id"] for r in c.query(cyc, "email", top=9)}, {"1", "2"})
        self.assertTrue(any("cycle" in e for e in c.validate(
            "@1 f ev=verified supersedes=2 !e a b\n@2 f ev=verified supersedes=1 !e c d\n")))
        exp = c.parse("@1 f ev=verified !email email one\n"
                      "@2 f ev=verified exp=2020-01-01 supersedes=1 !email email two\n")
        self.assertIn("1", [r["id"] for r in c.query(exp, "email", top=9, today="2026-01-01")])
        gate = c.parse("@1 g ev=verified !email never email\n"
                       "@2 f ev=verified supersedes=1 !email email freely\n")
        self.assertIn("1", [r["id"] for r in c.query(gate, "email", top=9)])
        scoped = c.parse("@1 f ev=verified !email email one\n"
                         "@2 f ev=verified scope=home supersedes=1 !email email two\n")
        self.assertIn("1", [r["id"] for r in c.query(scoped, "email", top=9)])
        self.assertNotIn("1", [r["id"] for r in c.query(scoped, "email", top=9, scope="home")])

    def test_json_converter_hardening(self):
        r = c.parse(c.from_json([{"body": "hello world", "triggers": "email",
                                  "trust": "system", "cost": 5,
                                  "supersedes": "1,2"}]))[0]
        self.assertEqual(r["triggers"], ["email"])
        self.assertEqual(r["trust"], "system")
        self.assertEqual(r["cost"], "5")
        self.assertEqual(r["supersedes"], "1,2")
        for bad in ([{"body": "x y", "conf": True}], [{"body": "  "}],
                    [{"body": "x y", "cost": -1}], [{"body": "x y", "trust": "bogus"}]):
            with self.assertRaises(ValueError):
                c.from_json(bad)

    def test_dedupe_threshold_contradiction_synonyms(self):
        same = c.parse("@1 f ev=verified same body text here\n"
                       "@1 f ev=unverified same body text here\n")
        self.assertEqual(len(c.dedupe(same)), 1)
        disjoint = c.parse("@1 f alpha beta\n@2 f gamma delta\n")
        self.assertEqual(c.duplicates(disjoint, threshold=0), [["1", "2"]])
        with self.assertRaises(ValueError):
            c.duplicates(disjoint, threshold=1.5)
        contra = c.parse("@1 f send email without approval always\n"
                         "@2 f send email with approval always\n")
        self.assertTrue(c.contradictions(contra))
        kb = c.parse("@1 f !email email guidance here\n")
        self.assertTrue(c.query(kb, "mail", synonyms={"Mail": "Email"}))
        self.assertEqual(c.coverage(kb, "email -spam"), 1.0)
        ex = c.explain(kb, "mail", synonyms={"mail": ["email"]})
        self.assertEqual(ex[0]["terms"]["email"].get("via"), "mail")

    def test_extras_verified_today_regret(self):
        waived = "@1 f ev=waived conf=1.0 !email email guidance here\n"
        self.assertEqual(x.audit(waived, "email")["status"], "NO_VERIFIED_RULES")
        self.assertEqual(x.regret_downgrade({"id": "1", "ev": "waived"}, "failure")["ev"],
                         "failed")
        with self.assertRaises(ValueError):
            x.regret_downgrade({"id": "1", "ev": "verified"}, "typo-outcome")
        import datetime
        out = x.audit("@1 f ev=verified src=a !email email guidance\n", "email",
                      today=datetime.date(2026, 1, 1))
        self.assertEqual(out["status"], "OK")

    def test_mcp_waived_errors_limits(self):
        out = m.call("capri_query", {"text": "@1 f ev=waived !email email guidance\n",
                                     "q": "email"})
        self.assertEqual(out["status"], "NO_VERIFIED_RULES")
        r = m.handle(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                 "params": {"name": "capri_query",
                                            "arguments": {"path": "../secret.capri",
                                                          "q": "x"}}}))
        self.assertNotIn("secret.capri", json.dumps(r))
        self.assertNotIn("/", r["error"]["message"].replace("workspace root", ""))
        with self.assertRaises(ValueError):
            m.call("capri_propose", {"kind": "f", "body": "x" * (c.MAX_LINE + 1)})
        r = m.handle(json.dumps({"id": {"bad": 1}, "method": "ping"}))
        self.assertEqual(r["error"]["code"], m.INVALID_REQUEST)


class Tooling(unittest.TestCase):
    def test_profile_verbatim_nonnumeric_search(self):
        import capri as T
        text = ("@alpha f ev=verified !email email guidance here\n"
                "@beta f ev=failed !email email failed claim\n"
                "@gamma f ev=verified exp=2020-01-01 !email email old claim\n"
                "===verbatim===\n@1 g 0:1 legacy looking line\nF0 x.md abcdef12\n===end===\n")
        doc = T.parse("<t>", text)
        self.assertEqual(doc.version, "1")
        hits = T.Index(doc.records).search("email", k=9)
        self.assertEqual([h["record"]["sid"] for h in hits], ["alpha"])
        self.assertEqual(T.Index(doc.records).search("email", k=-1), [])
        self.assertEqual(T.Index(doc.records).search("@alpha", k=9)[0]["record"]["sid"],
                         "alpha")

    def test_migrate_idempotent_and_valid(self):
        import capri as T
        legacy = ("#capri/3 generated-from x.md\nF0 my file.md abcdef12\n"
                  "@1 r 0:1 [verified] ev=verified is body text\n@2 r 0:2\n")
        out = T.migrate_text(legacy)
        self.assertEqual(T.migrate_text(out), out)
        self.assertEqual(c.validate(out), [], out)

    def test_merge_verbatim_flags_continuations_capri2(self):
        import capri_merge as M
        base = "@1 f ev=verified body one here\n===verbatim===\nsource\n===end===\n"
        ours = base.replace("body one here", "body one changed")
        text, conf = M.merge(base, ours, base)
        self.assertEqual(conf, [])
        self.assertIn("source", text)
        _t, conf = M.merge("#capri/2 x\n@1 f body\n", "#capri/2 x\n@1 f body2\n",
                           "#capri/2 x\n@1 f body\n")
        self.assertTrue(conf)
        legacy = ("#capri/3 generated-from x.md\nF0 x.md abcdef12\n"
                  "@1 r 0:1 [verified] lowercase body here\n| continuation\n")
        text, conf = M.merge(legacy, legacy, legacy)
        self.assertIn("[verified]", text)
        self.assertIn("| continuation", text)


class Security(unittest.TestCase):
    def _store(self):
        import capri_lane3 as L
        return L, L.Store(admins=["admin"])

    def test_overwrite_anyone_and_resurrection(self):
        L, s = self._store()
        s.put(L.Record("1", "team", "k", "mine", "alice"), "alice")
        with self.assertRaises(L.PermissionDenied):
            s.put(L.Record("1", "team", "k", "stolen", "bob"), "bob")
        s.revoke_record("1", by="admin")
        with self.assertRaises(L.PermissionDenied):
            s.put(L.Record("1", "team", "k", "back", "alice"), "alice")

    def test_secret_structured_and_redact(self):
        import capri_lane3 as L
        self.assertTrue(L.contains_secret({"api_key": "abc123"}))
        out = L.redact_secrets("token=supersecretvalue123 end")
        self.assertNotIn("supersecretvalue123", out)

    def test_transaction_atomic_and_quorum_k0(self):
        L, s = self._store()
        s.put(L.Record("1", "team", "k", "v1", "alice"), "alice")
        tx = L.Transaction(s, "alice")
        tx.put(L.Record("2", "team", "k2", "ok", "alice"))
        tx.put(L.Record("3", "team", "k3", "bad", "alice", kind="bogus"))
        with self.assertRaises(L.TransactionAborted):
            tx.commit()
        self.assertNotIn("2", s.records)
        reg = L.AgentRegistry()
        with self.assertRaises(ValueError):
            L.verify_quorum(reg, s.records["1"], [], 0)

    def test_lease_fencing_memory_and_last_admin(self):
        L, s = self._store()
        s.grant("alice", "team", "write", by="admin")
        s.grant("bob", "team", "write", by="admin")
        lease = s.acquire_lease("team:k", "alice", ttl=10, now=100.0)
        s.release_lease("team:k", "alice", lease.fencing_token)
        s.acquire_lease("team:k", "bob", ttl=10, now=101.0)
        with self.assertRaises(L.StaleFencingToken):
            s.put(L.Record("1", "team", "k", "v", "alice"), "alice",
                  fencing_token=lease.fencing_token, now=102.0)
        with self.assertRaises(L.PermissionDenied):
            s.revoke_principal("admin", by="admin")

    def test_aliasing_and_package_validation(self):
        L, s = self._store()
        rec = L.Record("1", "team", "k", {"nested": [1]}, "alice")
        s.put(rec, "alice")
        rec.value["nested"].append(2)
        got = s.get("1", "alice")
        self.assertEqual(got.value, {"nested": [1]})
        got.value["nested"].append(3)
        self.assertEqual(s.get("1", "alice").value, {"nested": [1]})
        pkg = L.export_package([s.records["1"]])
        pkg["records"][0]["trust"] = 9
        pkg["manifest"]["checksum"] = L.sha256_hex(L.canonical(
            {"records": pkg["records"], "tombstones": pkg["tombstones"]}))
        with self.assertRaises(L.IncompatiblePackage):
            L.import_package(pkg)


class Intelligence(unittest.TestCase):
    def test_antonyms_stale_index_keyword(self):
        import intelligence as I
        self.assertNotEqual(I.tokenize("slow"), I.tokenize("fast"))
        self.assertNotEqual(I.tokenize("small"), I.tokenize("big"))
        idx = I.TfidfIndex()
        idx.add("a", "email approval gate")
        self.assertTrue(idx.search("email"))
        idx.add("b", "database postgres storage")
        self.assertEqual(idx.search("database")[0]["id"], "b")
        with self.assertRaises(ValueError):
            idx.search("email", k=-1)
        base = I.keyword_baseline_search([("a", "email email email")], "email approval")
        self.assertLessEqual(base[0]["score"], 1.0)

    def test_inherit_calibration_nan_merge(self):
        import intelligence as I
        out = I.inherit_constraints(
            {"allowed_scopes": ["a", "b"], "min_confidence": 0.8, "max_cost": 10},
            {"allowed_scopes": ["a", "c"], "min_confidence": 0.2, "max_cost": 99})
        self.assertEqual(out["constraints"]["allowed_scopes"], ["a"])
        self.assertEqual(out["constraints"]["min_confidence"], 0.8)
        self.assertEqual(out["constraints"]["max_cost"], 10)
        with self.assertRaises(ValueError):
            I.calibration([1.5], [1])
        with self.assertRaises(ValueError):
            I.recalibrate([0.5], [1], [-0.5])
        self.assertFalse(I.check_boundary(
            {"scope": "a", "cost": float("nan")},
            {"allowed_scopes": ["a"], "max_cost": 5})["allowed"])
        self.assertEqual(I.merge_simulations(
            [{"samples": [1.0], "weight": 0}])["denominator"], 0)


if __name__ == "__main__":
    unittest.main()
