"""Lane B (2026-12-25): Python parity (raise-vs-empty, #include,
header ev/trust) + delivered chars/token-estimate accounting."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "sdk" / "python"))
import capri_sdk as c
import capri_extras as x
import capri_runtime as rt
import mcp_server as mcp

TEXT = ("@1 g ev=verified src=s:1 !email,approval "
        "Never send email without approval\n"
        "@2 f ev=reported src=b:1 !email Email guidance lives here\n")


class RaiseVsEmptyParity(unittest.TestCase):
    def test_negative_top_budget_raise_in_both_pythons(self):
        recs = c.parse(TEXT)
        for kw in ({"top": -1}, {"budget": -5}):
            with self.assertRaises(ValueError, msg=str(kw)):
                c.query(recs, "email", **kw)
        cap = rt.Capri.from_text(TEXT)
        for kw in ({"k": -1}, {"budget": -5}):
            with self.assertRaises(ValueError, msg=str(kw)):
                cap.retrieve("email", **kw)

    def test_zero_top_budget_empty_in_both_pythons(self):
        recs = c.parse(TEXT)
        self.assertEqual(c.query(recs, "email", top=0), [])
        self.assertEqual(c.query(recs, "email", budget=0), [])
        cap = rt.Capri.from_text(TEXT)
        self.assertEqual(cap.retrieve("email", k=0), [])
        self.assertEqual(cap.retrieve("email", budget=0), [])


class IncludeParity(unittest.TestCase):
    def test_core_never_silently_swallows_directives(self):
        for directive in ("#include base.capri", "#include",
                          "#defaults ev=verified"):
            errs = c.validate(directive + "\n" + TEXT)
            self.assertTrue(any("unsupported directive" in e for e in errs),
                            (directive, errs))
        # records still parse; only completeness is refused
        self.assertEqual(len(c.parse("#include base.capri\n" + TEXT)), 2)
        # lookalike comments stay comments
        self.assertEqual(c.validate("#includex is a word\n" + TEXT), [])
        self.assertEqual(c.validate("# include the thing\n" + TEXT), [])

    def test_runtime_from_text_include_is_unresolved_error(self):
        cap = rt.Capri.from_text("#include base.capri\n" + TEXT)
        v = cap.validate()
        self.assertFalse(v["ok"])
        self.assertTrue(any(e["code"] == "include-unresolved"
                            for e in v["errors"]), v)

    def test_runtime_open_resolves_include(self):
        with tempfile.TemporaryDirectory() as td:
            Path(td, "base.capri").write_text(
                "@0 f ev=verified src=a:1 !email Base email rule\n",
                encoding="utf-8")
            main = Path(td, "main.capri")
            main.write_text("#include base.capri\n" + TEXT, encoding="utf-8")
            cap = rt.Capri.open(main)
            self.assertEqual({r.id for r in cap.records}, {"0", "1", "2"})
            self.assertTrue(cap.validate()["ok"], cap.validate())


class HeaderEvidenceParity(unittest.TestCase):
    def test_runtime_header_cannot_stamp_ev_or_trust(self):
        for hdr in ("#capri/1 ev=verified", "#capri/1 trust=system",
                    "#capri/1 trust=0.9", "#defaults ev=verified",
                    "#defaults trust=system"):
            cap = rt.Capri.from_text(hdr + "\n@1 g !email Email gate here\n")
            self.assertFalse(cap.validate()["ok"], hdr)
            self.assertEqual(cap.records[0].ev, "unverified", hdr)
            self.assertIsNone(cap.records[0].trust_tier, hdr)

    def test_runtime_header_conf_still_applies(self):
        cap = rt.Capri.from_text("#capri/1 conf=0.9\n@1 f !email Email rule\n")
        self.assertTrue(cap.validate()["ok"], cap.validate())
        self.assertEqual(cap.records[0].trust, 0.9)


class DeliveredAccounting(unittest.TestCase):
    def test_est_tokens_ceil_chars_over_4_empty_zero(self):
        self.assertEqual([c.est_tokens(n) for n in (0, 1, 4, 5, 8, 9)],
                         [0, 1, 1, 2, 2, 3])
        self.assertEqual(c.est_tokens("abcd"), 1)
        for bad in (-1, 1.5, True, None):
            with self.assertRaises(ValueError, msg=repr(bad)):
                c.est_tokens(bad)

    def test_delivered_records_charges_lines_not_just_body(self):
        hits = c.query(c.parse(TEXT), "email", top=2)
        d = c.delivered(hits, whole_text=TEXT)
        self.assertEqual(d["records"], len(hits))
        self.assertEqual(d["body_chars"],
                         sum(len(h["body"]) for h in hits))
        # metadata lines are delivered too: body-only understates
        self.assertGreater(d["line_chars"], d["body_chars"])
        self.assertGreater(d["jsonl_chars"], d["line_chars"])
        self.assertEqual(d["est_tokens"], c.est_tokens(d["line_chars"]))
        self.assertEqual(d["whole_chars"], len(TEXT))
        self.assertAlmostEqual(d["line_ratio"],
                               d["line_chars"] / len(TEXT), places=3)
        self.assertIn("not a tokenizer", d["estimate"])

    def test_delivered_empty_and_string_forms(self):
        d = c.delivered([])
        self.assertEqual((d["records"], d["body_chars"], d["line_chars"],
                          d["est_tokens"]), (0, 0, 0, 0))
        d = c.delivered("x" * 41)
        self.assertEqual((d["records"], d["line_chars"], d["est_tokens"]),
                         (None, 41, 11))
        with self.assertRaises(ValueError):
            c.delivered([], whole_text=-1)

    def test_audit_and_mcp_carry_delivered(self):
        a = x.audit(TEXT, "email")
        self.assertEqual(a["delivered"]["records"], len(a["hits"]))
        self.assertGreater(a["delivered"]["line_chars"], 0)
        q = mcp._query_result(TEXT, "email")
        payload = {k: q[k] for k in
                   ("hits", "reported_hits", "unverified_hits")}
        self.assertEqual(q["delivered"]["payload_chars"],
                         len(mcp._dumps(payload)))
        self.assertEqual(q["delivered"]["est_tokens"],
                         c.est_tokens(q["delivered"]["payload_chars"]))
        g = mcp._get_result(TEXT, "1")
        self.assertEqual(g["delivered"]["payload_chars"],
                         len(mcp._dumps(g["record"])))

    def test_cli_accounting_goes_to_stderr(self):
        with tempfile.TemporaryDirectory() as td:
            f = Path(td, "rules.capri")
            f.write_text(TEXT, encoding="utf-8")
            r = subprocess.run(
                [sys.executable, str(ROOT / "capri_sdk.py"), "query",
                 str(f), "email", "--accounting"],
                capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("@1", r.stdout)
            self.assertIn("delivered: records=", r.stderr)
            self.assertIn("est_tokens=", r.stderr)
            self.assertNotIn("delivered:", r.stdout)

    def test_runtime_telemetry_delivered_fields(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td, "m.capri")
            p.write_text(TEXT, encoding="utf-8")
            cap = rt.Capri.open(p, telemetry=True)
            hits = cap.retrieve("email")
            cap.export("jsonl")
            rows = [json.loads(ln) for ln in
                    Path(str(p) + ".telemetry.jsonl")
                    .read_text(encoding="utf-8").splitlines()]
            retr = [r for r in rows if r["event"] == "retrieve"][0]
            self.assertEqual(retr["body_chars"],
                             sum(len(h["body"]) for h in hits))
            self.assertGreater(retr["line_chars"], retr["body_chars"])
            self.assertEqual(retr["est_tokens"],
                             c.est_tokens(retr["line_chars"]))
            expo = [r for r in rows if r["event"] == "export"][0]
            self.assertEqual(expo["est_tokens"], c.est_tokens(expo["chars"]))


if __name__ == "__main__":
    unittest.main()
