"""P0 core regressions: fail-closed query/header, dedupe, scope,
tokenisation, typo metadata, capped pair scans, secret scan, converter."""
import unittest
import capri_sdk as c


def ids(recs, q, **kw):
    return [r["id"] for r in c.query(recs, q, top=9, **kw)]


class FailClosedQuery(unittest.TestCase):
    RECS = ("@1 f ev=FAILED !email email fact one\n"
            "@2 f ev=bogus !email email fact two\n"
            "@3 g trust=external ev=verified !email email external gate\n"
            "@4 f ev=verified !email email fact ok\n"
            "@5 f ev=failed !email email failed fact\n")

    def test_unknown_ev_never_served_case_sensitive(self):
        recs = c.parse(self.RECS)
        self.assertEqual(ids(recs, "email"), ["4"])
        # include_failed rescues only the real failed stage, not typos
        self.assertEqual(ids(recs, "email", include_failed=True), ["4", "5"])
        self.assertEqual(ids(c.index(recs), "email"), ["4"])  # index parity
        self.assertEqual(c.confidence(recs[0]), 0.0)

    def test_external_gate_not_served(self):
        recs = c.parse(self.RECS)
        self.assertNotIn("3", ids(recs, "email", include_failed=True))
        self.assertNotIn("3", ids(c.index(recs), "email", include_failed=True))


class HeaderDefaults(unittest.TestCase):
    def test_header_cannot_set_ev_or_trust(self):
        text = "#capri/1 ev=verified trust=system src=x\n@1 f body here ok\n"
        errs = c.validate(text)
        self.assertTrue(any("header cannot set ev" in e for e in errs), errs)
        self.assertTrue(any("header cannot set trust" in e for e in errs), errs)
        rec = c.parse(text)[0]  # ignored, not applied
        self.assertEqual(rec["ev"], "unverified")
        self.assertNotIn("trust", rec)
        self.assertEqual(rec["src"], "x")  # other defaults still work

    def test_header_numeric_trust_also_blocked(self):
        text = "#capri/1 trust=0.9\n@1 f body here ok\n"
        self.assertTrue(any("header cannot set trust" in e
                            for e in c.validate(text)))
        self.assertNotIn("conf", c.parse(text)[0])


class Dedupe(unittest.TestCase):
    def test_superseder_never_dropped_and_meta_unioned(self):
        recs = c.parse(
            "@1 f ev=reported supersedes=9 !alpha src=a body same here\n"
            "@2 f ev=verified !beta,-gamma src=b body same here\n"
            "@9 f ev=verified old body here\n")
        out = c.dedupe(recs)
        self.assertEqual([r["id"] for r in out], ["1", "2", "9"])
        keep = out[1]
        self.assertEqual(set(keep["triggers"]), {"alpha", "beta"})
        self.assertEqual(keep["neg"], ["gamma"])
        self.assertEqual(set(keep["src"].split(";")), {"a", "b"})
        # input records not mutated by the union
        self.assertEqual(recs[1]["triggers"], ["beta"])
        self.assertEqual(recs[1]["src"], "b")

    def test_neg_wins_trigger_conflict(self):
        recs = c.parse("@1 f ev=verified !gamma src=a body same here\n"
                       "@2 f ev=reported !beta,-gamma src=b body same here\n")
        out = c.dedupe(recs)
        self.assertEqual(len(out), 1)
        self.assertNotIn("gamma", out[0]["triggers"])
        self.assertEqual(out[0]["neg"], ["gamma"])


class ScopeSemantics(unittest.TestCase):
    def test_parent_and_global_visible_in_child(self):
        recs = c.parse("@1 f scope=backend !db database parent\n"
                       "@2 f scope=frontend !db database other\n"
                       "@3 f !db database global\n"
                       "@4 f scope=backend/api/v2 !db database deep\n"
                       "@5 f scope=backend/* !db database glob\n")
        self.assertEqual(set(ids(recs, "database", scope="backend/api")),
                         {"1", "3", "5"})
        # glob parent does not stretch deeper; child not visible upward
        self.assertEqual(set(ids(recs, "database", scope="backend/api/v2")),
                         {"1", "3", "4"})
        self.assertEqual(set(ids(recs, "database", scope="backend")),
                         {"1", "3"})


class Tokenisation(unittest.TestCase):
    def test_digit_tokens_kept(self):
        self.assertEqual(c.toks("retry 3 version 2"),
                         ["retry", "3", "version", "2"])
        recs = c.parse("@1 f retry 3 times\n@2 f retry 5 times\n")
        self.assertEqual(ids(recs, "3"), ["1"])
        self.assertEqual(c.duplicates(recs, threshold=0.9), [])

    def test_nfc_casefold_toks_and_triggers(self):
        self.assertEqual(c.toks("cafe\u0301 CAFÉ straße"),
                         ["café", "café", "strasse"])
        recs = c.parse("@1 f !cafe\u0301 coffee notes here\n"
                       "@2 f !straße street notes here\n")
        self.assertEqual(recs[0]["triggers"], ["café"])  # stored composed
        self.assertEqual(set(ids(recs, "café strasse")), {"1", "2"})
        self.assertEqual(set(ids(recs, "cafe\u0301 STRASSE")), {"1", "2"})


class TypoMeta(unittest.TestCase):
    def test_typo_fields_are_validate_errors(self):
        for tok in ("Ev=verified", "EXP=2027-01-01", "expires_at=2027-01-01",
                    "valid_from=2026-01-01"):
            errs = c.validate(f"@1 f {tok} body here ok\n")
            self.assertTrue(any("unknown field" in e for e in errs), (tok, errs))

    def test_plain_fieldlike_body_still_body(self):
        self.assertEqual(c.validate("@1 f timeout=30 seconds limit\n"), [])
        # escaped typo token is body again (converter round-trip)
        recs = c.parse(c.from_json(
            [{"id": "1", "body": "Ev=verified is a typo example"}]))
        self.assertTrue(recs[0]["body"].startswith("Ev=verified"))
        self.assertEqual(recs[0]["ev"], "unverified")


class PairCaps(unittest.TestCase):
    def test_contradictions_truncated_signal(self):
        recs = c.parse("@1 f ev=verified alpha beta\n@2 f ev=verified alpha beta\n")
        self.assertEqual(c.contradictions(recs, return_truncated=True), ([], False))
        near = [{"id": str(i), "kind": "f", "triggers": [],
                 "body": f"alpha beta gamma delta epsilon zeta eta theta item{i}",
                 "ev": "failed" if i % 2 else "verified"} for i in range(3000)]
        out, truncated = c.contradictions(near, threshold=0.6,
                                          return_truncated=True)
        self.assertTrue(truncated)
        self.assertLessEqual(len(out), 1000)
        with self.assertRaises(TypeError):
            c.contradictions(recs, return_truncated="yes")

    def test_pair_check_cap_is_reported_not_silent(self):
        old = c.MAX_PAIR_CANDIDATES
        c.MAX_PAIR_CANDIDATES = 10
        try:
            recs = [{"id": str(i), "kind": "f", "triggers": [],
                     "body": "alpha beta gamma delta",
                     "ev": "failed" if i == 99 else "verified"}
                    for i in range(100)]
            out, truncated = c.contradictions(recs, return_truncated=True)
            self.assertTrue(truncated)
            groups, truncated = c.duplicates(
                [{"id": str(i), "kind": "f", "triggers": [],
                  "body": f"alpha beta gamma delta item{i}", "ev": "verified"}
                 for i in range(100)], threshold=0.6, return_truncated=True)
            self.assertTrue(truncated)
        finally:
            c.MAX_PAIR_CANDIDATES = old


class SecretScan(unittest.TestCase):
    def test_secrets_flagged_redacted(self):
        gh = "ghp_" + "A" * 36
        text = ("@1 f key AKIAZZZZZZZZZZZZZZZZ here\n"
                f"@2 f token {gh} here\n"
                "@3 f db postgres://user:hunter2@db.example.com/app here\n")
        errs = c.validate(text)
        joined = " ".join(errs)
        self.assertIn("aws-access-key", joined)
        self.assertIn("github-token", joined)
        self.assertIn("database-url-password", joined)
        for secret in ("AKIAZZZZZZZZZZZZZZZZ", gh, "hunter2"):
            self.assertNotIn(secret, joined)

    def test_secret_in_verbatim_fence_and_unparsed_line(self):
        md = "# Notes\n```\nAKIAZZZZZZZZZZZZZZZZ\n```\n- normal line here ok\n"
        errs = c.validate(c.from_md(md))
        self.assertTrue(any("secret detected in verbatim" in e for e in errs), errs)
        errs = c.validate("garbage AKIAZZZZZZZZZZZZZZZZ line\n@1 f body here\n")
        self.assertNotIn("AKIAZZZZZZZZZZZZZZZZ", " ".join(errs))


class Converter(unittest.TestCase):
    MD = ("# Never deploy on friday\n"
          "```\nnever must gate stop approval\n# fake heading\n```\n"
          "- Use TLS.\nShort\n- Plain line about deploys here\n"
          "~~~\nmust never in tilde fence\n~~~\n"
          "- Never send email without approval\n")

    def test_no_fabricated_gates_and_short_lines_kept(self):
        recs = c.parse(c.from_md(self.MD))
        bodies = [r["body"] for r in recs]
        self.assertEqual(bodies, ["Use TLS.", "Short",
                                  "Plain line about deploys here",
                                  "Never send email without approval"])
        self.assertEqual([r["kind"] for r in recs], ["f", "f", "f", "g"])
        # fence heading did not replace the real heading triggers
        self.assertEqual(recs[0]["triggers"], ["never", "deploy", "friday"])
        self.assertEqual(c.validate(c.from_md(self.MD)), [])

    def test_heading_rule_does_not_fabricate_kind(self):
        recs = c.parse(c.from_md("# Rules\n- plain line here ok\n"))
        self.assertEqual(recs[0]["kind"], "f")

    def test_src_relative(self):
        for src in ("/home/someone/private/guide.md", "~/private/guide.md",
                    r"C:\Users\someone\guide.md"):
            recs = c.parse(c.from_md("- body line long enough\n", src=src))
            self.assertEqual(recs[0]["src"], "guide.md", src)
        recs = c.parse(c.from_md("- body line long enough\n",
                                 src="docs/guide.md"))
        self.assertEqual(recs[0]["src"], "docs/guide.md")


class ConfidenceCaps(unittest.TestCase):
    # Hardcoded caps, NOT derived from c.EV_CONF: a test that reads the
    # table it checks cannot catch the table itself being weakened
    # (mutation smoke 2026-12-25: failed 0.0->0.9 survived exactly that
    # self-referential assert in test_claude_fixes).
    CAPS = {"verified": 1.0, "reported": 0.8, "inferred": 0.6,
            "unverified": 0.4, "waived": 0.2, "failed": 0.0}

    def test_conf_capped_by_evidence_hardcoded(self):
        for ev, cap in self.CAPS.items():
            rec = c.parse(f"@1 f ev={ev} conf=0.99 !hello hello world\n")[0]
            self.assertEqual(c.confidence(rec), min(0.99, cap), ev)
            bare = c.parse(f"@1 f ev={ev} !hello hello world\n")[0]
            self.assertEqual(c.confidence(bare), cap, ev)

    def test_low_conf_not_raised_to_cap(self):
        rec = c.parse("@1 f ev=verified conf=0.1 !hello hello world\n")[0]
        self.assertEqual(c.confidence(rec), 0.1)


if __name__ == "__main__":
    unittest.main()
