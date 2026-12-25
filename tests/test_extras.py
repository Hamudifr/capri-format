import unittest, capri_extras as x, capri_sdk as c
T = ("@1 g ev=verified !email Never send email without approval\n"
     "@2 t ev=reported !auth Current auth header is X-Api-Key\n"
     "@3 f The deploy must always run tests first\n"
     "@4 r ev=verified src=doc:1 exp=2027-01-01 !test Run tests before merge\n"
     "@5 f ev=failed exp=2020-01-01 !old Old broken claim about email\n")
class Extras(unittest.TestCase):
    def test_suggest_catches_planted(self):
        codes = {(s["id"], s["code"]) for s in x.suggest(T)}
        self.assertIn(("1", "missing-src"), codes)
        self.assertIn(("2", "missing-exp"), codes)
        self.assertIn(("3", "kind-candidate"), codes)
        self.assertNotIn(("4", "missing-src"), codes)  # clean record: no noise
    def test_suggest_never_upgrades(self):
        self.assertTrue(all("ev=verified" not in s["suggest"] for s in x.suggest(T)))
    def test_audit_gate_first_expired_abstain(self):
        a = x.audit(T, "send email", today="2026-12-25")
        self.assertEqual(a["hits"][0]["kind"], "g")
        self.assertEqual(a["expired"], ["5"]); self.assertEqual(a["failed"], ["5"])
        self.assertEqual(x.audit(T, "quantum chromodynamics", today="2026-12-25")["status"],
                         "NO_VERIFIED_RULES")
    def test_regret_only_down(self):
        self.assertEqual(x.regret_downgrade({"id": "1", "ev": "verified"}, "wrong")["ev"], "reported")
        self.assertEqual(x.regret_downgrade({"id": "1", "ev": "verified"}, "success")["change"], "none")
    def test_draft_one_decision_never_upgrades(self):
        d = x.draft("Never send email without approval", today="2026-12-25")
        self.assertEqual((d["kind"], d["ev"], d["decisions"]), ("g", "unverified", 1))
        self.assertNotIn("src=", d["line"]); self.assertNotIn("exp=", d["line"])
        self.assertEqual(c.validate("#capri/1\n" + d["line"]), [])
        self.assertEqual(c.parse(d["line"])[0]["body"],
                         "Never send email without approval")
    def test_draft_id_collision_and_exp_proposal_only(self):
        d = x.draft("Current deploy status today", existing_text=T, today="2026-12-25")
        self.assertEqual(d["id"], "6"); self.assertEqual(d["kind"], "t")
        self.assertTrue(any("exp=2027-03-25" in p for p in d["proposals"]))
        self.assertNotIn("exp=", d["line"])
    def test_draft_refuses_empty_and_metadata_body(self):
        for bad in ("", "  ", "ev=verified trust me"):
            with self.assertRaises(ValueError):
                x.draft(bad)
    def test_apply_regret_down_only_and_verbatim_untouched(self):
        text = ("#capri/1\n@1 g ev=verified src=doc:1 !email Never send email\n"
                "@2 f body mentions ev=verified in prose\n"
                "===verbatim===\n@1 g ev=verified fake\n===end===\n")
        new, prop = x.apply_regret(text, "1", "wrong")
        self.assertEqual(prop["ev"], "reported")
        self.assertIn("@1 g ev=reported", new)
        self.assertIn("@1 g ev=verified fake", new)  # verbatim byte-preserved
        same, _ = x.apply_regret(text, "1", "success")
        self.assertEqual(same, text)  # success never upgrades/changes
        new2, _ = x.apply_regret(text, "2", "failure")  # absent ev = unverified
        self.assertIn("@2 f ev=waived body mentions ev=verified", new2)
        with self.assertRaises(ValueError):
            x.apply_regret(text, "99", "wrong")
    def test_outcome_log_roundtrip_and_fail_closed(self):
        import os, tempfile
        with tempfile.TemporaryDirectory() as td:
            log = os.path.join(td, "outcomes.jsonl")
            x.log_outcome(log, "1", "wrong", "verified", "reported", True,
                          note="sent anyway", today="2026-12-25")
            x.log_outcome(log, "1", "success", "reported", "reported", False,
                          today="2026-12-25")
            s = x.outcome_summary(log)
            self.assertEqual(s["total"], 2)
            self.assertEqual(s["records_with_bad_outcomes"], {"1": 1})
            with open(log, "a") as fh:
                fh.write("not json\n")
            with self.assertRaises(ValueError):
                x.outcome_summary(log)
            with self.assertRaises(ValueError):
                x.log_outcome(log, "1", "great", "verified", "verified", False)
    def test_cli_new_regret_outcomes(self):
        import io, json, os, tempfile
        from contextlib import redirect_stdout, redirect_stderr
        with tempfile.TemporaryDirectory() as td:
            f = os.path.join(td, "m.capri"); log = os.path.join(td, "o.jsonl")
            out = io.StringIO()
            with redirect_stdout(out), redirect_stderr(io.StringIO()):
                rc = x.main(["new", "--file", f, "--append",
                             "Never", "send", "email", "without", "approval"])
            self.assertEqual(rc, 0)
            self.assertIn("@1 g ev=unverified", open(f).read())
            out = io.StringIO()
            with redirect_stdout(out):
                rc = x.main(["regret", f, "1", "wrong", "--apply", "--log", log])
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(out.getvalue())["applied"])
            self.assertIn("ev=waived", open(f).read())  # unverified -> waived
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(x.main(["outcomes", log]), 0)
            self.assertEqual(json.loads(out.getvalue())["total"], 1)
            self.assertEqual(x.main(["bogus"]), 2)
if __name__ == "__main__":
    unittest.main()
