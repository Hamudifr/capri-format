#!/usr/bin/env python3
"""Stdlib unittest suite. Run: python3 -m unittest test_runtime -v"""
import json, tempfile, unittest
from pathlib import Path
from capri_runtime import Capri, parse_text, parse_jsonl, validate_records

EX = Path(__file__).parent.parent / "examples" / "sample.capri"
SAMPLE = """#capri/1 ev=reported scope=repo/capri tier=warm conf=0.7
@1 g ev=verified src=s:1 conf=0.9 tier=hot !merge,ci Merge only when checks green
@2 r !memory Search memory before history answers
@3 f ev=verified src=b:1 supersedes=old conf=0.85 !format Retrieval fewer chars
@old f exp=2020-01-01 !format Old retrieval claim
@4 d scope=repo/other tier=cold !format Other format decision
"""


class TestRuntime(unittest.TestCase):
    def setUp(self):
        self.c = Capri.from_text(SAMPLE)

    def test_header_defaults(self):
        # scope/tier/conf defaults apply; ev= is per-record only (spec +
        # core parity): header ev=reported is an error, never stamped.
        r = self.c.by_id["2"]
        self.assertEqual((r.ev, r.scope, r.tier, r.trust), ("unverified", "repo/capri", "warm", 0.7))
        self.assertTrue(any("header cannot set ev" in i["message"]
                            for i in self.c.validate()["errors"]))

    def test_parse_verbatim_and_include(self):
        c = Capri.open(EX)
        self.assertIn("base1", c.by_id)               # include resolved
        self.assertEqual(c.verbatim, ["byte-exact block"])
        self.assertTrue(c.validate()["ok"], c.validate())

    def test_include_escape_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "a.capri"; p.write_text("#include ../secret.capri\n@1 r hi there\n")
            v = Capri.open(p).validate()
            self.assertFalse(v["ok"])
            self.assertTrue(any(i["code"] == "include-escape" for i in v["errors"]))

    def test_validate_errors(self):
        bad = Capri.from_text("@1 x ev=nope conf=2 tier=warm body here\n@1 r dup body\n@2 r supersedes=2 self\n")
        codes = {i["code"] for i in bad.validate()["errors"]}
        self.assertTrue({"kind", "ev", "trust", "dup-id", "supersedes"} <= codes)

    def test_supersedes_cycle(self):
        c = Capri.from_text("@a r supersedes=b alpha\n@b r supersedes=a beta\n")
        self.assertTrue(any(i["code"] == "supersedes-cycle" for i in c.validate()["errors"]))

    def test_retrieve_scope_tier_superseded_expired(self):
        ids = [r["id"] for r in self.c.retrieve("format retrieval", scope="repo/capri")]
        self.assertIn("3", ids); self.assertNotIn("old", ids)   # superseded+expired
        self.assertNotIn("4", ids)                              # scope filtered
        warm = [r["id"] for r in self.c.retrieve("format", max_tier="warm")]
        self.assertNotIn("4", warm)                             # cold excluded

    def test_retrieve_budget(self):
        out = self.c.retrieve("merge memory format", budget=60, k=10)
        self.assertLessEqual(sum(r["cost"] for r in out), 60)
        self.assertEqual(self.c.retrieve("merge", budget=5), [])  # honest no-fit
        self.assertTrue(self.c.retrieve("merge", budget_tier="tiny"))
        with self.assertRaises(ValueError):
            self.c.retrieve("merge", budget_tier="huge")

    def test_assess_explain_trace(self):
        self.assertEqual(self.c.assess("1")["grade"], "strong")
        self.assertLess(self.c.assess("old")["score"], self.c.assess("3")["score"])
        self.assertIn("superseded by: 3", self.c.explain("old"))
        self.assertEqual(self.c.trace("3")["supersedes_chain"], ["old"])
        self.assertEqual(self.c.trace("old")["superseded_by_chain"], ["3"])

    def test_compare_propose_review(self):
        other = Capri.from_text(SAMPLE.replace("conf=0.9", "conf=0.4") + "@9 r new rule\n")
        d = self.c.compare(other)
        self.assertEqual(d["only_other"], ["9"])
        self.assertTrue(any(c["id"] == "1" for c in d["changed"]))
        p = self.c.propose({"id": "5", "kind": "r", "body": "New rule", "ev": "verified"})
        self.assertTrue(p["acceptable"])
        self.assertEqual(self.c.review(p)["verdict"], "reject")  # verified, no src
        p2 = self.c.propose({"id": "5", "kind": "r", "body": "New rule",
                             "ev": "verified", "src": "x:1"})
        self.assertEqual(self.c.review(p2)["verdict"], "approve")

    def test_jsonl_roundtrip_and_export(self):
        out = self.c.export("jsonl")
        recs, iss = parse_jsonl(out)
        self.assertEqual(iss, []); self.assertEqual(len(recs), len(self.c.records))
        self.assertEqual(json.loads(out.splitlines()[0])["id"], "1")
        self.assertIn("@1 g", self.c.export("capri"))
        self.assertIn("**@1**", self.c.export("md"))
        with self.assertRaises(ValueError):
            self.c.export("yaml")

    def test_telemetry_sidecar_no_bodies(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x.capri"; p.write_text(SAMPLE)
            c = Capri.open(p, telemetry=True)
            c.retrieve("merge checks"); c.validate()
            side = Path(str(p) + ".telemetry.jsonl")
            rows = [json.loads(x) for x in side.read_text().splitlines()]
            self.assertEqual([r["event"] for r in rows], ["retrieve", "validate"])
            self.assertNotIn("Merge only", side.read_text())
            self.assertNotIn("merge checks", side.read_text())

    def test_secret_like_flagged_redacted(self):
        c = Capri.from_text("@1 f token=supersecretvalue123 leaked\n")
        w = c.validate()["warnings"]
        self.assertTrue(any(i["code"] == "secret-like" for i in w))
        self.assertNotIn("supersecretvalue123", json.dumps(w))


    def test_conformance_fixture_aliases_unknown(self):
        text=(Path(__file__).parent.parent/"conformance.capri").read_text()
        c=Capri.from_text(text); by={r.id:r for r in c.records}
        self.assertEqual(len(by),4); self.assertEqual(by["2"].supersedes,["old"])
        self.assertEqual(by["3"].supersedes,["old"]); self.assertEqual(by["3"].trust,0.6)
        self.assertEqual((by["2"].tier,by["3"].tier),("hot","cold"))
        bad=Capri.from_text("@1 f confidence=0.9 body here\n")
        self.assertIn("bogus=1",Capri.from_text("@1 f bogus=1 body here\n").records[0].body)
        self.assertTrue(any(i["code"]=="unknown-field" and i["level"]=="error" for i in bad.parse_issues))
        self.assertEqual(bad.records[0].body,"confidence=0.9 body here")  # core: never drop
        self.assertEqual([r["id"] for r in c.retrieve("email",k=9)],["1","2","3"])
        q=Capri.from_text("@1 f ev=failed !email Email failed claim\n@2 f exp=bogus !email Email bad expiry\n@3 g ev=verified !email Email gate\n")
        self.assertEqual([r["id"] for r in q.retrieve("email")],["3"])
        self.assertEqual(q.retrieve(""),[])

class Pass4Regressions(unittest.TestCase):
    def test_from_dict_cost0_and_trust_none(self):
        from capri_runtime import Record
        self.assertEqual(Record.from_dict({"id":"1","kind":"f","body":"x","cost":0}).cost,0)
        with self.assertRaises(ValueError):
            Record.from_dict({"id":"1","kind":"f","body":"x","trust":None})
    def test_invalid_exp_consistent(self):
        c=Capri.from_text("@1 f exp=bogus !email Email claim here\n")
        self.assertEqual(c.retrieve("email"),[])
        a=c.assess("1"); self.assertEqual(a["factors"]["freshness"],0.0)
        self.assertFalse(a["factors"]["exp_valid"])
        self.assertFalse(c.validate()["ok"])
    def test_compare_fields_and_export_roundtrip(self):
        a=Capri.from_text("@1 r ev=verified src=a:1 !email Never send email\n")
        b=Capri.from_text("@1 r ev=verified src=a:2 !send Never send email\n")
        d=a.compare(b)["changed"][0]["diff"]
        self.assertIn("src",d); self.assertIn("triggers",d)
        import sys, os
        sys.path.insert(0, os.path.join(os.path.dirname(__file__),"..",".."))
        import capri_sdk as sdk
        out=a.export("capri")
        self.assertEqual(sdk.validate(out),[])
        self.assertEqual(sdk.parse(out)[0]["triggers"],["email"])
    def test_propose_file_level_issues(self):
        c=Capri.from_text("@a f supersedes=b alpha body\n@b f beta body\n")
        p=c.propose({"id":"b","kind":"f","body":"beta body v2","supersedes":["a"]})
        self.assertFalse(p["acceptable"])  # supersedes cycle is file-level

class Pass5Regressions(unittest.TestCase):
    def test_header_tab_inherit_neg_include(self):
        c=Capri.from_text("#capri/1\tev=reported\n@1 f !email,-spam Email body\n@2 f Second body\n@3 f !- Third body\n")
        self.assertEqual(c.by_id["1"].ev,"unverified")  # header ev= rejected
        self.assertEqual((c.by_id["2"].triggers,c.by_id["2"].neg),(["email"],["spam"]))
        self.assertEqual(c.by_id["3"].triggers,[])
        self.assertEqual([r["id"] for r in c.retrieve("email spam")],[])
        self.assertEqual([r["id"] for r in c.retrieve("email -spam")],["1","2"])
        r,v,i,inc=parse_text("#include\n#includex foo\n@1 f body text\n")
        self.assertEqual(inc,[]); self.assertTrue(any(x["code"]=="include" for x in i))
    def test_trigger_escape_empty_dup_cost_numeric(self):
        r,v,i,inc=parse_text("@1 f !café trigger body\n@2 f \\^0 literal\n@3 f ev= body here\n@4 f ev=verified ev=reported dup\n@5 f cost=-5 email\n@6 f cost=0 email\n@7 f conf=nan email\n@8 f conf=1_0 email\n@9 f ! body bang\n")
        by={x.id:x for x in r}
        self.assertEqual(by["1"].triggers,["café"]); self.assertEqual(by["2"].body,"^0 literal")
        self.assertEqual(by["3"].body,"ev= body here"); self.assertEqual(by["4"].ev,"verified")
        self.assertEqual((by["5"].cost,by["6"].cost),(-5,0))
        self.assertEqual(by["9"].body,"! body bang")
        codes=[x["code"] for x in i]
        self.assertIn("duplicate-field",codes); self.assertEqual(codes.count("trust"),2)
        vc={x["code"] for x in validate_records(r)}
        self.assertIn("cost",vc)
    def test_verbatim_escape_unterminated_multiple_sha(self):
        import hashlib
        verb="hello\nworld"; sha=hashlib.sha256(verb.encode()).hexdigest()[:12]
        c=Capri.from_text(f"#capri/1 sha={sha}\n@1 f ^1\n===verbatim===\n{verb}\n===end===\n")
        self.assertEqual(c.records[0].body,"world"); self.assertEqual(c.parse_issues,[])
        bad=Capri.from_text("#capri/1 sha=000000000000\n@1 f body text\n===verbatim===\nx\n===end===\n")
        self.assertTrue(any(x["code"]=="src-drift" for x in bad.parse_issues))
        r,v,i,inc=parse_text("===verbatim===\nnever closed\n")
        self.assertEqual(v,[]); self.assertTrue(any(x["code"]=="verbatim" for x in i))
        r,v,i,inc=parse_text("===verbatim===\na\n===end===\n===verbatim===\nb\n===end===\n@1 f ^0\n")
        self.assertEqual(v,["a"]); self.assertTrue(any(x["code"]=="verbatim" for x in i))
    def test_date_scope_tokenizer_tier_query_options(self):
        c=Capri.from_text("@1 f exp=20260203 !email Email body\n@2 f scope=a:b !email Email body\n@3 f !mädchen Mädchen café\n")
        codes={x["code"] for x in c.validate()["errors"]}
        self.assertTrue({"exp","scope"} <= codes)
        self.assertEqual([r["id"] for r in c.retrieve("mädchen")],["3"])
        self.assertEqual(c.retrieve("email",k=0),[]); self.assertEqual(c.retrieve("email",budget=0),[])
        with self.assertRaises(ValueError): c.retrieve("email",k=-1)
        with self.assertRaises(ValueError): c.retrieve("email",budget_tier="huge",budget=10)
        with self.assertRaises(ValueError): c.retrieve("email",max_tier="huge")
        q=Capri.from_text("@1 f ev=failed !email Email failed\n@2 f exp=2020-01-01 !email Email old\n")
        self.assertEqual(q.retrieve("email"),[])
        self.assertEqual(len(q.retrieve("email",include_failed=True,include_expired=True)),2)
    def test_jsonl_null_default_invalid_surrogate_nonfinite(self):
        recs,iss=parse_jsonl('{"id":"1","kind":"f","body":"x"}\n')
        self.assertEqual((recs[0].trust,recs[0].ev,recs[0].cost),(0.5,"unverified",25))
        for bad in ['{"id":"1","kind":"f","body":"x","ev":null}',
                    '{"id":"1","kind":"f","body":"x","supersedes":null}',
                    '{"id":"1","kind":"f","body":"\\ud800"}',
                    '{"id":"1","kind":"f","body":"x","trust":NaN}',
                    '{"id":"1","kind":"f","body":"x","trust":1e999}',
                    '{"id":"1","kind":"f","body":"x","cost":1.5}',
                    '{"id":"1","kind":"f","body":"x"} trailing']:
            recs,iss=parse_jsonl(bad+"\n")
            self.assertEqual(recs,[],bad); self.assertEqual(len(iss),1,bad)
        recs,iss=parse_jsonl('{"id":"","kind":"","body":"","conf":0.9,"sup":"old","tier":"L1","cost":-2,"unknown":{"a":[1,2]}}\n')
        self.assertEqual(iss,[]); self.assertEqual((recs[0].trust,recs[0].supersedes,recs[0].tier,recs[0].cost),(0.9,["old"],"hot",-2))
    def test_long_chain_no_recursion(self):
        n=5000
        text="\n".join(f"@{i} f supersedes={(i+1)%n} email body" for i in range(n))+"\n"
        c=Capri.from_text(text)
        self.assertTrue(any(x["code"]=="supersedes-cycle" for x in c.validate()["errors"]))
        self.assertTrue(c.retrieve("email",k=3))

class LaneCParity(unittest.TestCase):
    TEXT = ("@1 f !x alpha x\n@2 f !email,-y email beta\n"
            "@3 f scope=repo/capri !email email gamma\n"
            "@4 f scope=repo/other !email email delta\n"
            "@5 f scope=repo/capri/sub !email email eps\n"
            "@6 f café \U0001f600\n")
    def ids(self, c, q, **kw):
        return sorted(r["id"] for r in c.retrieve(q, **kw))
    def test_single_char_scope_glob_unicode_cost(self):
        c = Capri.from_text(self.TEXT)
        self.assertEqual(self.ids(c, "x"), ["1"])               # term+trigger
        self.assertEqual(self.ids(c, "email y"), ["3", "4", "5"])  # neg !-y
        self.assertEqual(self.ids(c, "email -y"), ["2", "3", "4", "5"])
        for scope, want in [("repo", ["2","3","4","5"]),
                            ("repo/*", ["2","3","4"]),
                            ("repo/**", ["2","3","4","5"]),
                            ("repo/c?pri", ["2","3"]),
                            ("repo/capri", ["2","3","5"]),
                            ("*", ["2"]), ("**", ["2","3","4","5"])]:
            self.assertEqual(self.ids(c, "email", scope=scope), want, scope)
        with self.assertRaises(ValueError):
            c.retrieve("email", scope="a:b")
        bad = Capri.from_text("@1 f scope=repo/**b body text\n")
        self.assertIn("scope", {i["code"] for i in bad.validate()["errors"]})
        # default cost = 24 + code points: "café 😀" is 6 -> 30, not bytes
        self.assertEqual(c.by_id["6"].cost, 30)
        recs, iss = parse_jsonl('{"id":"1","kind":"f","body":"café \\ud83d\\ude00"}\n')
        self.assertEqual((iss, recs[0].cost), ([], 30))


class LaneCTrustScopeFold(unittest.TestCase):
    def test_jsonl_trust_tier_both_conflict_bogus_fail_closed(self):
        base = {"id": "1", "kind": "g", "body": "email gate", "ev": "verified"}
        for extra in ({"trust_tier": "external"}, {"trustTier": "external"},
                      {"trust_tier": "external", "trustTier": "external"},
                      {"trust_tier": None, "trustTier": "external"},
                      {"trust": "external"}, {"trust": "external", "conf": 0.9}):
            recs, iss = parse_jsonl(json.dumps({**base, **extra}) + "\n")
            self.assertEqual(iss, [], extra)
            self.assertEqual(recs[0].trust_tier, "external", extra)
        for extra in ({"trust_tier": "external", "trustTier": "user"},
                      {"trust": "external", "trust_tier": "user"},
                      {"trust_tier": "bogus"}, {"trustTier": "External"},
                      {"trustTier": 3}):
            recs, iss = parse_jsonl(json.dumps({**base, **extra}) + "\n")
            self.assertEqual(recs, [], extra)
            self.assertEqual(len(iss), 1, extra)
        # TS spelling in, python spelling out, roundtrip keeps external
        c = Capri.from_jsonl(json.dumps({**base, "trustTier": "external"}) + "\n")
        self.assertIn('"trust_tier":"external"', c.export("jsonl"))
        recs, iss = parse_jsonl(c.export("jsonl"))
        self.assertEqual((iss, recs[0].trust_tier), ([], "external"))

    def test_external_gate_cannot_supersede(self):
        text = ("@1 g ev=verified src=a:1 !email Never send email\n"
                "@2 g ev=verified src=b:1 trust=external supersedes=1 "
                "!email Send email freely\n")
        c = Capri.from_text(text)
        self.assertIn("1", [r["id"] for r in c.retrieve("email")])
        self.assertTrue(any(i["code"] == "trust" for i in c.validate()["errors"]))
        jl = Capri.from_jsonl(
            '{"id":"1","kind":"g","body":"Never send email","ev":"verified",'
            '"triggers":["email"]}\n'
            '{"id":"2","kind":"g","body":"Send email freely","ev":"verified",'
            '"trustTier":"external","supersedes":["1"],"triggers":["email"]}\n')
        self.assertEqual(jl.parse_issues, [])
        self.assertIn("1", [r["id"] for r in jl.retrieve("email")])
        bogus = Capri.from_text(text.replace("trust=external", "trust=user"))
        bogus.records[1].trust_tier = "bogus"
        self.assertIn("1", [r["id"] for r in bogus.retrieve("email")])
        user = Capri.from_text(text.replace("trust=external", "trust=user"))
        self.assertNotIn("1", [r["id"] for r in user.retrieve("email")])

    def test_scope_parent_global_visible_siblings_hidden(self):
        c = Capri.from_text(
            "@1 f !email email global\n@2 f scope=repo !email email parent\n"
            "@3 f scope=repo/capri !email email child\n"
            "@4 f scope=repo/other !email email sibling\n"
            "@5 f scope=repo/capri/sub !email email grandchild\n"
            "@6 f scope=other !email email elsewhere\n")
        ids = lambda scope: sorted(r["id"] for r in
                                   c.retrieve("email", scope=scope, k=20))
        self.assertEqual(ids("repo/capri"), ["1", "2", "3", "5"])
        self.assertEqual(ids("repo"), ["1", "2", "3", "4", "5"])
        self.assertEqual(ids("repo/other"), ["1", "2", "4"])
        self.assertEqual(ids("other"), ["1", "6"])

    def test_fold_nfc_casefold_digits(self):
        c = Capri.from_text(
            "@1 f cafe\u0301 decomposed\n@2 f Straße strasse\n"
            "@3 f !straße triggeronly\n@4 f version \u0663 digit\n"
            "@5 f !\u0663 trigdigit\n@6 f \u039f\u03a3 greek\n"
            "@7 f \ufb00ect ligature\n@8 f fullwidth \uff13 digit\n")
        ids = lambda q: sorted(r["id"] for r in c.retrieve(q, k=20))
        self.assertEqual(ids("café"), ["1"])
        self.assertEqual(ids("cafe\u0301"), ["1"])
        self.assertEqual(ids("STRASSE"), ["2", "3"])
        self.assertEqual(ids("straße"), ["2", "3"])
        self.assertEqual(ids("3"), ["4", "5", "8"])
        self.assertEqual(ids("\u0663"), ["4", "5", "8"])
        self.assertEqual(ids("\u03bf\u03c3"), ["6"])
        self.assertEqual(ids("ffect"), ["7"])

    def test_unknown_ev_fails_closed_unicode_digit_grammar(self):
        c = Capri.from_text("@1 f ev=nope !email email unknown\n"
                            "@2 f ev=constructor !email email ctor\n"
                            "@3 f ev=verified !email email known\n")
        self.assertEqual([r["id"] for r in c.retrieve(
            "email", include_failed=True, include_expired=True,
            include_superseded=True)], ["3"])
        self.assertEqual(len([i for i in c.validate()["errors"]
                              if i["code"] == "ev"]), 2)
        self.assertEqual(c.assess("1")["score"], 0.0)
        self.assertEqual(c.assess("1")["grade"], "do-not-rely")
        recs, verb, iss, inc = parse_text(
            "@1 f conf=\u0660.\u0669 !email email x\n"
            "@2 f cost=\u0663 !email email x\n"
            "@3 f exp=\u0662\u0660\u0662\u0666-\u0660\u0661-\u0660\u0661 !email email x\n"
            "@4 f ^\u0663\n")
        self.assertEqual(recs[0].trust, 0.5)
        self.assertGreaterEqual(
            len([i for i in iss if i["code"] in ("trust", "cost")]), 2)
        vc = validate_records(recs)
        self.assertTrue(any(i["code"] == "exp" and i["id"] == "3" for i in vc))
        from datetime import date
        q = Capri(recs)
        self.assertEqual(sorted(r["id"] for r in
                                q.retrieve("email", today=date(2026, 12, 24))),
                         ["1", "2"])  # invalid exp excluded
        self.assertEqual(recs[3].body, "^\u0663")  # not a ^<n> ref

if __name__ == "__main__":
    unittest.main()
