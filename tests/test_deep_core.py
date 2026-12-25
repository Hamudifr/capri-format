"""Deep-core regressions: recursion, dedupe/audit safety, fmt/prune
refusal + verbatim leak, index parity, JSON roundtrip, header aliases,
never-match triggers, today types, sha preservation, huge refs,
surrogates, query params, scope globs, conf/cost grammar, generators,
regret/yaml empties, quadratic duplicate guard."""
import datetime
import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))
import capri_sdk as c
import capri_extras as x


class RecursionAndLimits(unittest.TestCase):
    def test_backslash_body_no_recursion(self):
        body = "\\" * 50000 + "ev=verified forged"
        r = c.parse(f"@1 f {body}\n")[0]
        self.assertTrue(r["body"].endswith("ev=verified forged"))
        self.assertNotIn("ev", r)
        out = c.from_json([{"body": body}])
        self.assertEqual(c.parse(out)[0]["body"], body)
        self.assertEqual(c.parse(c.fmt(out))[0]["body"], body)

    def test_deep_supersede_chain_no_recursionlimit_side_effect(self):
        n = 5000
        lines = [f"@{i} f ev=verified supersedes={i+1} body number {i} here"
                 for i in range(1, n)]
        lines.append(f"@{n} f ev=verified body number {n} here")
        before = sys.getrecursionlimit()
        errs = c.validate("\n".join(lines) + "\n")
        self.assertEqual(sys.getrecursionlimit(), before)
        self.assertFalse(any("cycle" in e for e in errs))
        cyc = "\n".join(lines).replace(f"@{n} f ev=verified",
                                       f"@{n} f ev=verified supersedes=1") + "\n"
        self.assertTrue(any("cycle" in e for e in c.validate(cyc)))
        self.assertEqual(sys.getrecursionlimit(), before)

    def test_huge_ref_and_surrogates(self):
        self.assertEqual(c.validate("@1 f ^" + "9" * 5000 +
                                    "\n===verbatim===\nhello\n===end===\n"),
                         ["bad ref 1"])
        self.assertEqual(c.validate("@1 f ^" + "0" * 5000 + "1\n"
                                    "===verbatim===\nzero\none\n===end===\n"), [])
        for fn in (lambda: c.parse("@1 f body \ud800 here\n"),
                   lambda: c.from_md("# H\n- body \ud800 long enough\n"),
                   lambda: c.from_json([{"body": "hello \ud800 world"}]),
                   lambda: c.from_yaml("k: \ud800\n"),
                   lambda: c.sha("\ud800"),
                   lambda: c.query(c.parse("@1 f !email email body\n"), "\ud800")):
            with self.assertRaises(ValueError):
                fn()
        self.assertTrue(c.validate("@1 f body \ud800 here\n"))


class DedupeAudit(unittest.TestCase):
    def test_dedupe_keeper_never_evicts_gate_or_live(self):
        # identical text but different kind never merges: gate and fact
        # are distinct records, neither evicts the other
        gate = c.parse("@1 g ev=unverified never send email\n"
                       "@2 f ev=verified conf=1.0 never send email\n")
        self.assertEqual([r["id"] for r in c.dedupe(gate)], ["1", "2"])
        failed = c.parse("@1 f ev=failed conf=1.0 same body text\n"
                         "@2 f ev=verified same body text\n")
        self.assertEqual([r["id"] for r in c.dedupe(failed)], ["2"])
        expired = c.parse("@1 g ev=verified exp=2020-01-01 never send email\n"
                          "@2 f ev=unverified never send email\n")
        self.assertEqual([r["id"] for r in c.dedupe(expired, today="2026-01-01")],
                         ["1", "2"])
        # within an identical kind+scope group the live twin is keeper
        live = c.parse("@1 g ev=verified exp=2020-01-01 never send email\n"
                       "@2 g ev=unverified never send email\n")
        self.assertEqual([r["id"] for r in c.dedupe(live, today="2026-01-01")],
                         ["2"])

    def test_tokenless_bodies_not_duplicates(self):
        recs = c.parse("@1 f a b\n@2 f x y\n@3 f the and\n@4 f a b\n")
        self.assertEqual(c.duplicates(recs), [["1", "4"]])
        self.assertEqual([r["id"] for r in c.dedupe(recs)], ["1", "2", "3"])

    def test_audit_dup_garbage_status(self):
        dup = x.audit("@1 f ev=failed !email email bad\n"
                      "@1 f ev=verified src=a !email email good\n", "email")
        self.assertEqual(dup["status"], "INVALID")
        self.assertEqual(dup["hits"], [])
        self.assertEqual(dup["failed"], ["1"])  # deduped
        gar = x.audit("garbage line\n@1 f ev=verified src=a !email email good\n",
                      "email")
        self.assertEqual(gar["status"], "INVALID")
        self.assertTrue(gar["errors"])
        bad = x.audit("@1 f ev=bogus !email email fact\n", "email")
        self.assertEqual(bad["status"], "INVALID")
        ok = x.audit("@1 f ev=verified src=a !email email fact\n", "email")
        self.assertEqual((ok["status"], ok["errors"]), ("OK", []))
        with self.assertRaises(ValueError):
            x.suggest("garbage\n")
        with self.assertRaises(ValueError):
            x.suggest("@1 f body one\n@1 f body two\n")
        with self.assertRaises(ValueError):
            x.audit("@1 f !email email fact\n", None)
        with self.assertRaises(ValueError):
            x.audit("@1 f !email email fact\n", "email", top="x")

    def test_regret_validation(self):
        for rec, outcome in (({}, "wrong"), ({"id": None}, "wrong"),
                             ({"id": "1", "ev": None}, "wrong"),
                             ({"id": "1", "ev": "bogus"}, "wrong"),
                             ("nope", "wrong")):
            with self.assertRaises((ValueError, TypeError)):
                x.regret_downgrade(rec, outcome)
        self.assertEqual(x.regret_downgrade({"id": "1"}, "wrong")["ev"], "waived")


class FmtPrune(unittest.TestCase):
    def test_semantic_invalid_refused(self):
        for bad in ("@1 x ev=bogus body here\n",
                    "@1 f ev=bogus body here\n",
                    "@1 f conf=9 body here\n",
                    "@1 f cost=-1 body here\n",
                    "@1 f exp=2027-02-30 body here\n",
                    "@1 f scope=../etc body here\n",
                    "@1 f !the body here\n",
                    "@1 f supersedes=99 body here\n",
                    "@1 f body here\n@1 f other body\n",
                    "@1 f ^9\n", "", "garbage\n"):
            with self.assertRaises(ValueError, msg=bad):
                c.fmt(bad)
            with self.assertRaises(ValueError, msg=bad):
                c.prune(bad)
        # expired is preserved by fmt, dropped by prune
        self.assertIn("exp=2020-01-01", c.fmt("@1 f exp=2020-01-01 body here\n"))

    def test_sha_preserved_and_triggers_not_inherited(self):
        md = ("# Email Guide\n- Never send email without approval\n"
              "- Second guidance line here\n")
        out = c.fmt(c.from_md(md))
        self.assertIn("sha=", out.splitlines()[0])
        self.assertEqual(c.validate(out), [])
        self.assertEqual(c.validate(out.replace("Never send", "Nevar send")),
                         ["src drift: verbatim hash mismatch"])
        self.assertEqual(c.fmt(out), out)
        self.assertEqual(c.verbatim(out), md)
        recs = c.parse(out)
        self.assertEqual(recs[0]["triggers"], recs[1]["triggers"])
        self.assertTrue(recs[0]["triggers"])

    def test_prune_verbatim_leak_and_no_drop_preserve(self):
        comp = ("#capri/1 src=doc eol=1\n@1 f ev=failed ^1\n"
                "@2 f ev=verified src=doc ^2\n===verbatim===\n# H\n"
                "- Secret failed claim long enough\n"
                "- Keep this guidance long enough\n===end===\n")
        out, dropped = c.prune(comp, today="2026-01-01")
        self.assertEqual(dropped, ["1"])
        self.assertNotIn("Secret", out)
        self.assertNotIn("verbatim", out)
        clean = c.from_md("# H\n- body line long enough\n")
        out, dropped = c.prune(clean, today="2026-01-01")
        self.assertEqual(dropped, [])
        self.assertIn("sha=", out)
        self.assertEqual(c.validate(out), [])
        # supersedes to a dropped record is cleaned, not left dangling
        out, _ = c.prune("@1 f ev=failed old body\n"
                         "@2 f ev=verified supersedes=1 new body\n")
        self.assertEqual(c.validate(out), [])
        self.assertNotIn("supersedes", c.parse(out)[0])

    def test_order_preserved(self):
        text = "@b f body bee here\n@aa f body aa here\n@1 f body one here\n"
        self.assertEqual([r["id"] for r in c.parse(c.fmt(text))],
                         ["b", "aa", "1"])


class QueryIndexScope(unittest.TestCase):
    def test_index_tie_parity(self):
        recs = [{"id": str(i), "kind": "g" if i % 7 == 0 else "f",
                 "triggers": ["email"], "body": "email guidance here",
                 "ev": "verified"} for i in range(50)]
        for kw in ({}, {"budget": 100}, {"gates_first": False}):
            self.assertEqual([r["id"] for r in c.query(recs, "email", top=50, **kw)],
                             [r["id"] for r in c.query(c.index(recs), "email",
                                                       top=50, **kw)])
        self.assertEqual(c.explain(recs, "email", top=50),
                         c.explain(c.index(recs), "email", top=50))

    def test_query_params(self):
        recs = c.parse("@1 f ev=verified !email email guidance\n")
        for kw in ({"top": float("inf")}, {"top": 2.9}, {"top": "3"},
                   {"top": True}, {"budget": "40"}, {"budget": float("nan")},
                   {"budget": True}, {"trigger_boost": -1},
                   {"trigger_boost": float("inf")}, {"scope": 123},
                   {"scope": "../etc"}, {"synonyms": {"mail": 123}},
                   {"synonyms": [("mail", "email")]}, {"fuzzy": "yes"},
                   {"include_failed": "yes"}, {"min_confidence": float("nan")},
                   {"tier": 123}, {"today": "garbage"}, {"today": 20260101}):
            with self.assertRaises((ValueError, TypeError), msg=str(kw)):
                c.query(recs, "email", **kw)
        for bad_recs in ("string", {"a": 1}, [None], [{"id": "1"}]):
            with self.assertRaises((ValueError, TypeError)):
                c.query(bad_recs, "email")
        self.assertEqual(c.query(recs, "email", top=0), [])
        self.assertEqual(c.query(recs, "email", budget=0), [])

    def test_scope_glob(self):
        recs = c.parse("@1 f ev=verified scope=backend/** !db database postgres\n"
                       "@2 f ev=verified scope=backend/* !db database mysql\n"
                       "@3 f ev=verified scope=frontend/api !db database sqlite\n"
                       "@4 f ev=verified !db database global\n")
        ids = lambda **kw: {r["id"] for r in c.query(recs, "database", top=9, **kw)}
        self.assertEqual(ids(scope="backend/api"), {"1", "2", "4"})
        self.assertEqual(ids(scope="backend/api/v2"), {"1", "4"})
        self.assertEqual(ids(scope="backend/**"), {"1", "2", "4"})
        self.assertEqual(ids(scope="frontend/**"), {"3", "4"})
        sup = c.parse("@1 f ev=verified !db database old\n"
                      "@2 f ev=verified scope=backend/** supersedes=1 !db database new\n")
        self.assertEqual({r["id"] for r in c.query(sup, "database",
                                                   scope="backend/api", top=9)},
                         {"2"})
        self.assertIn("1", {r["id"] for r in c.query(sup, "database", top=9)})
        for bad in ("backend//api", "../etc", "**x", "backend/", "a/**b"):
            self.assertTrue(c.validate(f"@1 f scope={bad} body here\n"), bad)

    def test_trigger_never_match_and_single_letter(self):
        for t in ("a", "the", "--", ",", "email,,send", "email,-email", "_x"):
            self.assertTrue(c.validate(f"@1 f !{t} body here ok\n"), t)
        recs = c.parse("@1 f !x alpha beta\n@2 f !email,-x email guidance\n")
        self.assertEqual(c.validate("@1 f !x alpha beta\n"), [])
        self.assertEqual([r["id"] for r in c.query(recs, "x")], ["1"])
        self.assertEqual([r["id"] for r in c.query(c.index(recs), "x")], ["1"])
        # neg trigger -x suppresses record 2 when the query mentions x
        self.assertEqual([r["id"] for r in c.query(recs, "email x")], ["1"])
        self.assertEqual([r["id"] for r in c.query(recs, "email -email")], [])


class JsonConverters(unittest.TestCase):
    def test_roundtrip_exact(self):
        orig = c.parse("@1 f ev=verified src=doc:1 cost=5 !email,-spam ^0\n"
                       "@2 f ev=reported src=a/b.md cost=0 !db body two here\n"
                       "@3 g ev=verified conf=0.5 scope=backend/** !gate gate body\n")
        back = c.parse(c.from_jsonl(c.to_jsonl(orig)))
        self.assertEqual(back, orig)  # cost/src/^0/neg/order all exact
        back = c.parse(c.from_json(json.loads(c.to_json(orig))))
        self.assertEqual(back, orig)
        neg_only = c.parse(c.from_json([{"body": "hello world", "neg": ["spam"]}]))
        self.assertEqual(neg_only[0]["neg"], ["spam"])
        self.assertEqual(neg_only[0]["triggers"], [])

    def test_verbatim_roundtrip_via_to_json(self):
        recs = c.parse(c.from_md("# H\n- body line long enough\n"))
        back = c.parse(c.from_json(json.loads(c.to_json(recs))))
        self.assertEqual(back[-1]["verbatim"], recs[-1]["verbatim"])

    def test_none_fabricated_alias_unknown(self):
        self.assertEqual(c.parse(c.from_json(
            [{"id": None, "body": "hello world", "src": None}]))[0]["id"], "1")
        for bad in ([{"id": "1", "body": None}], [{"body": "x y", "kind": None}],
                    [{"body": "x y", "ev": None}], [123], [None], [True], [{}],
                    [{"body": "x y", "kind": "x"}], [{"body": "x y", "ev": "bogus"}],
                    [{"body": {"a": 1}}], [{"body": "x y", "mystery": 1}],
                    [{"body": "x y", "evidence": "verified", "ev": "failed"}],
                    [{"body": "x y", "source": "a", "src": "b"}],
                    [{"body": "x y", "trust": 0.9, "conf": 0.5}],
                    [{"body": "x y", "src": "a b"}], [], {}):
            with self.assertRaises(ValueError, msg=repr(bad)):
                c.from_json(bad)
        with self.assertRaises(ValueError):
            c.from_jsonl('{"body": "x y", "body": "z w"}\n')
        with self.assertRaises(ValueError):
            c.from_jsonl('{"body": NaN}\n')
        with self.assertRaises(ValueError):
            c.from_jsonl("")

    def test_yaml_empty_garbage(self):
        for bad in ("", "  \n# comment\n", "just garbage\n", "- list\n",
                    "a: 1\na: 2\n", "a:\n  b: 1\n", "a: \n"):
            with self.assertRaises(ValueError, msg=repr(bad)):
                c.from_yaml(bad)
        recs = c.parse(c.from_yaml("name: capri\nrole: 'core dev'\n"))
        self.assertEqual([r["body"] for r in recs], ["capri", "core dev"])

    def test_generators_everywhere(self):
        recs = c.parse("@1 f ev=verified !email email guidance here\n"
                       "@2 f ev=verified !email email guidance here\n")
        self.assertEqual(c.duplicates(iter(recs)), [["1", "2"]])
        self.assertEqual(len(c.dedupe(iter(recs))), 1)
        self.assertIsInstance(c.contradictions(iter(recs)), list)
        self.assertTrue(json.loads(c.to_json(iter(recs))))
        self.assertTrue(c.to_jsonl(iter(recs)))
        self.assertTrue(c.to_md(iter(recs)))
        self.assertEqual(c.coverage(iter(recs), "email"), 1.0)
        self.assertTrue(c.parse(c.from_json(iter([{"body": "hello world"}]))))
        self.assertEqual([r["id"] for r in c.query(iter(recs), "email")],
                         ["1", "2"])


class GrammarHeaderToday(unittest.TestCase):
    def test_conf_cost_grammar(self):
        for v in ("nan", "inf", "+0.5", "1_0", "00.50", "0x1", "2", "-0.1"):
            self.assertTrue(c.validate(f"@1 f conf={v} body here\n"), v)
        for v in ("0", "1", "0.5", ".5", "1e-1", "0.50"):
            self.assertEqual(c.validate(f"@1 f conf={v} body here\n"), [], v)
        for v in ("001", "+5", "-0", "5.0", "1e3", "٥", "9" * 100):
            self.assertTrue(c.validate(f"@1 f cost={v} body here\n"), v)
        for v in ("0", "5", "999999999999999"):
            self.assertEqual(c.validate(f"@1 f cost={v} body here\n"), [], v)
        with self.assertRaises(ValueError):
            c.from_json([{"body": "x y", "cost": 5.0}])
        self.assertIn("cost=5", c.from_json([{"body": "x y", "cost": "5"}]))

    def test_header_alias_dup(self):
        for hdr in ("trust=0.9 conf=0.5", "conf=0.5 trust=0.9",
                    "rev=2027-01-01 review=2027-02-02",
                    "review=2027-02-02 rev=2027-01-01", "src=a src=b",
                    "trust=system trust=0.9"):
            self.assertTrue(any("duplicate header" in e for e in
                                c.validate(f"#capri/1 {hdr}\n@1 f body here\n")),
                            hdr)
        # ev=/trust= are per-record only: a header cannot stamp them
        self.assertEqual(c.validate("#capri/1 trust=system conf=0.5\n"
                                    "@1 f body here\n"),
                         ["header cannot set trust (per-record only)"])
        self.assertEqual(c.validate("#capri/1 conf=0.5\n"
                                    "@1 f body here\n"), [])
        self.assertEqual(c.validate("#capri/1 review=2027-01-01\n"
                                    "@1 f body here\n"), [])
        self.assertTrue(c.validate("#capri/1 ev=bogus\n@1 f body here\n"))
        self.assertTrue(c.validate("@1 f trust=system trust=0.9 body here\n"))

    def test_today_types_everywhere(self):
        text = "@1 f exp=2020-01-01 !email email old\n"
        for today in (datetime.date(2026, 1, 1),
                      datetime.datetime(2026, 1, 1, 12, 30), "2026-01-01"):
            self.assertEqual(c.validate(text, today=today), ["expired 1"])
            self.assertEqual(c.prune(text, today=today)[1], ["1"])
            self.assertEqual(c.query(c.parse(text), "email", today=today), [])
            self.assertEqual(x.audit(text, "email", today=today)["expired"], ["1"])
            self.assertIsInstance(x.suggest(text, today=today), list)
            self.assertIsInstance(c.lint(text, today=today), list)
        for today in ("garbage", "", 20260101, 1.5, [], True):
            with self.assertRaises(ValueError, msg=repr(today)):
                c.validate(text, today=today)
            with self.assertRaises(ValueError, msg=repr(today)):
                c.prune(text, today=today)
            with self.assertRaises(ValueError, msg=repr(today)):
                x.audit(text, "email", today=today)


class QuadraticGuard(unittest.TestCase):
    def test_identical_corpus_fast_and_near_corpus_capped(self):
        same = [{"id": str(i), "kind": "f", "triggers": [],
                 "body": "alpha beta gamma delta epsilon zeta eta theta",
                 "ev": "verified"} for i in range(20000)]
        groups = c.duplicates(same)
        self.assertEqual(len(groups), 1)
        self.assertEqual(len(groups[0]), 20000)
        self.assertEqual(len(c.dedupe(same)), 1)
        near = [{"id": str(i), "kind": "f", "triggers": [],
                 "body": f"alpha beta gamma delta epsilon zeta eta theta item{i}",
                 "ev": "verified"} for i in range(3000)]
        with self.assertRaises(ValueError):  # cap, not a quadratic hang
            c.duplicates(near, threshold=0.6)
        # contradictions is heuristic: partial/capped, never hangs
        self.assertLessEqual(len(c.contradictions(near, threshold=0.6)), 1000)
        disjoint = [{"id": str(i), "kind": "f", "triggers": [],
                     "body": f"alpha{i} beta{i}", "ev": "verified"}
                    for i in range(1100)]
        with self.assertRaises(ValueError):
            c.duplicates(disjoint, threshold=0)


if __name__ == "__main__":
    unittest.main()
