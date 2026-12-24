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
if __name__ == "__main__":
    unittest.main()
