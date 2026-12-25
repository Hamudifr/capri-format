"""Lane G tests: secrets, fail-closed ev, duplicate-why, stripped
converter, hash ids/merge, grammar migrate, filter-before-rank,
trigger/min-score labelled fixture, cache, CLI, AGENTS export,
valid_from/owner. Fake credential shapes are built dynamically so
this file itself stays clean under the scanner it tests."""
import json, os, subprocess, sys, tempfile, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tooling"))
import capri_sdk as sdk
import capri_lane_g as g


def fake(kind):
    return {
        "aws": "AKIA" + "IOSFODNN7EXAMPLE",
        "github": "ghp_" + "A" * 36,
        "slack": "xoxb-" + "1234567890-abcdefghij",
        "jwt": "eyJ" + "hbGciOiJIUzI1NiJ9" + ".eyJ" + "zdWIiOiIxIn0" + "." + "signaturepart",
        "pem": "-----BEGIN " + "PRIVATE KEY-----",
        "bearer": "Bearer " + "a" * 24,
        "assign": "api" + "_key = " + "hunter2hunter2",
    }[kind]


class Secrets(unittest.TestCase):
    def test_each_shape_found_and_redacted(self):
        for kind in ("aws", "github", "slack", "jwt", "pem", "bearer", "assign"):
            text = f"@1 f note {fake(kind)} trailing body\n"
            hits = g.scan_secrets(text)
            self.assertTrue(hits, kind)
            self.assertNotIn(fake(kind).split()[-1], json.dumps(hits), kind)
            self.assertEqual(hits[0]["line"], 1)

    def test_prose_and_placeholders_pass(self):
        for text in ("@1 g never share secret credentials anywhere\n",
                     "@1 f token=<redacted> example only\n",
                     "@1 f api_key = ${API_KEY} from env\n",
                     "@1 f password: changeme in the example\n"):
            self.assertEqual(g.scan_secrets(text), [], text)

    def test_core_validate_also_catches_what_scanner_catches(self):
        # core validate() now flags secrets itself (redacted); the
        # scanner still adds line/col/fingerprint detail on top
        text = f"@1 f note {fake('aws')} trailing body\n"
        self.assertEqual(sdk.validate(text),
                         ["secret detected @1 (aws-access-key, redacted)"])
        self.assertTrue(g.scan_secrets(text))


class FailClosedEv(unittest.TestCase):
    TXT = ("@1 f ev=bogus hello world fact\n"
           "@2 f ev=verified hello world fact\n"
           "@3 f hello world other\n")

    def test_unknown_ev_hidden_by_default(self):
        ids = [h["id"] for h in g.query_filtered(sdk.parse(self.TXT), "hello", top=9)]
        self.assertNotIn("1", ids)
        self.assertIn("2", ids)
        self.assertIn("3", ids)  # absent ev = unverified, core semantics

    def test_core_query_hides_unknown_ev(self):
        # core query() itself now fails closed on unknown ev
        ids = [r["id"] for r in sdk.query(sdk.parse(self.TXT), "hello", top=9)]
        self.assertNotIn("1", ids)
        self.assertIn("2", ids)
        self.assertIn("3", ids)  # absent ev = unverified, still served

    def test_opt_in_and_why(self):
        recs = sdk.parse(self.TXT)
        ids = [h["id"] for h in g.query_filtered(
            recs, "hello", top=9, include_unknown_ev=True)]
        # opt-in lifts the lane filter, but core explain() underneath
        # still fails closed, so unknown-ev stays hidden end to end
        self.assertNotIn("1", ids)
        self.assertTrue(any("unknown evidence" in r
                            for r in g.why_excluded(recs[0], "hello")))


class DuplicateWhy(unittest.TestCase):
    def test_locations_differences_why(self):
        txt = ("@1 f ev=verified alpha beta gamma\n"
               "@2 f ev=verified other body here\n"
               "@1 g ev=verified delta epsilon zeta\n")
        groups = g.explain_duplicate_ids(txt)
        self.assertEqual(len(groups), 1)
        self.assertEqual([o["line"] for o in groups[0]["occurrences"]], [1, 3])
        self.assertFalse(groups[0]["identical_body"])
        self.assertIn("supersedes", groups[0]["why"])

    def test_identical_and_clean(self):
        self.assertTrue(g.explain_duplicate_ids(
            "@1 f same body here\n@1 f same body here\n")[0]["identical_body"])
        self.assertEqual(g.explain_duplicate_ids("@1 f a body here\n"), [])


class StrippedConverter(unittest.TestCase):
    MD = ("# Email Rules\n\nSend **messages** only after [approval](https://x.example/y)\n"
          "from a human reviewer today.\n\n- bullet one is here\n"
          "> quoted guidance lives here\n\n| col a | col b |\n|---|---|\n"
          "| cell one | cell two |\n")

    def test_paragraph_joined_and_stripped(self):
        out, stats = g.convert_md_stripped(self.MD, "AGENTS.md")
        recs = sdk.parse(out)
        self.assertEqual(sdk.validate(out), [])
        bodies = [r["body"] for r in recs]
        self.assertTrue(any("Send messages only after approval from a human"
                            in b for b in bodies), bodies)
        self.assertFalse(any("**" in b or "https://" in b or b.startswith(">")
                             for b in bodies), bodies)
        self.assertTrue(stats["lossy"])
        self.assertLess(stats["stripped_chars"], stats["core_chars"])

    def test_readme_size_measured(self):
        md = (ROOT / "README.md").read_text(encoding="utf-8")
        _, stats = g.convert_md_stripped(md, "README.md")
        self.assertLess(stats["stripped_ratio"], stats["core_ratio"])
        self.assertLess(stats["stripped_ratio"], 1.0)


class HashIdsMerge(unittest.TestCase):
    def test_deterministic_and_positional_replaced(self):
        recs = sdk.parse("@1 f alpha body here\n@named f beta body here\n")
        a, b = g.assign_hash_ids(recs), g.assign_hash_ids(recs)
        self.assertEqual([r["id"] for r in a], [r["id"] for r in b])
        self.assertTrue(a[0]["id"].startswith("h"))
        self.assertEqual(a[1]["id"], "named")

    def test_merge_dedupe_conflict_rename(self):
        a = sdk.parse("@1 f alpha body here\n@2 f beta body here\n")
        b = sdk.parse("@1 f alpha body here\n@2 f CHANGED body here\n@3 f gamma body\n")
        merged, rep = g.merge_records(a, b)
        self.assertEqual(rep["deduped"], ["1"])
        self.assertEqual([c["id"] for c in rep["conflicts"]], ["2"])
        self.assertEqual({r["id"] for r in merged}, {"1", "2", "3"})
        merged2, rep2 = g.merge_records(a, b, on_conflict="rename-hash")
        self.assertEqual(len(merged2), 4)
        self.assertEqual(rep2["renamed"][0]["from"], "2")
        with self.assertRaises(ValueError):
            g.merge_records(a, b, on_conflict="overwrite")


class GrammarMigrate(unittest.TestCase):
    def test_aliases_canonicalised(self):
        txt = ("@1 f ev=verified src=a sup=2 trust=0.9 tier=L1 !x New body\n"
               "@2 f ev=verified src=a !x Old body\n")
        out, rep = g.migrate_grammar(txt)
        self.assertIn("supersedes=2", out)
        self.assertIn("conf=0.9", out)
        self.assertIn("tier=hot", out)
        self.assertTrue(rep["aliases_present"])

    def test_legacy_routed_or_refused_never_guessed(self):
        out, rep = g.migrate_grammar("#capri/3 generated-from x.md\n@0 n 0:1 hi\n")
        self.assertIsNone(out); self.assertEqual(rep["action"], "route")
        out, rep = g.migrate_grammar("#capri/2 x\n@1 f body here ok\n")
        self.assertIsNone(out); self.assertEqual(rep["action"], "refuse")
        out, rep = g.migrate_grammar("@1 f ev=bogus body here ok\n")
        self.assertIsNone(out)


class FilterRankLabelled(unittest.TestCase):
    def test_filter_before_rank_not_crowded(self):
        txt = "\n".join(
            [f"@{i} f ev=verified !email Email email email fact {i}"
             for i in range(1, 8)]
            + ["@9 f ev=reported !email Email reported fact"])
        recs = sdk.parse(txt)
        hits = g.query_filtered(recs, "email", top=3, evs={"reported"})
        self.assertEqual([h["id"] for h in hits], ["9"])
        with self.assertRaises(ValueError):
            g.query_filtered(recs, "email", kinds={"z"})

    def test_trigger_weight_and_min_score_labelled_fixture(self):
        # Small labelled fixture (synthetic, NOT a real held-out set):
        # heading terms live only in triggers, so boost=0 must lose.
        md = ("# Email approval\n- Send messages only after a human confirms the draft\n"
              "# Database migration\n- Run the schema change during the maintenance window\n"
              "# Release checklist\n- Tag the build and publish notes after tests pass\n"
              "# Cooking pasta\n- Boil salted water and stir the noodles occasionally\n")
        recs = sdk.parse(sdk.from_md(md))
        cases = [("email approval", "1"), ("database migration", "2"),
                 ("release checklist", "3"), ("cooking pasta", "4"),
                 ("send messages human confirms", "1"),
                 ("schema maintenance window", "2"),
                 ("quantum teleportation zebra", None),
                 ("underwater basket weaving", None)]
        def acc(boost, ms=0.0):
            ok = 0
            for q, exp in cases:
                hits = g.query_filtered(recs, q, top=1,
                                        trigger_boost=boost, min_score=ms)
                ok += (hits[0]["id"] if hits else None) == exp
            return ok
        self.assertEqual(acc(0), 4)
        self.assertEqual(acc(0.5), 8)
        self.assertEqual(acc(1.0), 8)   # current default: keep
        self.assertEqual(acc(2.0), 8)   # no gain over 1.0: no change
        self.assertEqual(acc(1.0, ms=0.3), 8)
        self.assertLess(acc(1.0, ms=99.0), 8)  # absolute threshold fragility


class CacheBudget(unittest.TestCase):
    def test_cache_hits_and_key_sensitivity(self):
        recs = sdk.parse("@1 f ev=verified !email Email approval fact\n"
                         "@2 f ev=failed !email Email failed fact\n")
        cache = g.QueryCache(recs, max_entries=2)
        first = cache.query("email")
        second = cache.query("email")
        self.assertEqual([r["id"] for r in first], [r["id"] for r in second])
        cache.query("email", include_failed=True)  # different key
        cache.query("approval")
        cache.query("fact")  # evicts LRU
        s = cache.stats()
        self.assertEqual(s["hits"], 1)
        self.assertLessEqual(s["entries"], 2)
        with self.assertRaises(ValueError):
            g.QueryCache(recs, max_entries=0)

    def test_budget_still_core_enforced(self):
        recs = sdk.parse("@1 g ev=verified !email " + "word " * 40 +
                         "\n@2 f ev=verified !email Email short fact\n")
        hits = g.query_filtered(recs, "email", top=9, budget=50)
        self.assertEqual([h["id"] for h in hits], ["2"])


class FieldsAndAgents(unittest.TestCase):
    def test_swallowed_fields_flagged(self):
        txt = "@1 f valid_from=2999-01-01 future fact here\n@2 f owner=hamudi owned fact\n"
        # core now flags the metadata-like valid_from= itself;
        # owner= stays body text, so lint_fields still earns its keep
        self.assertEqual(sdk.validate(txt),
                         ["unknown field valid_from @1"])
        fields = g.lint_fields(txt)
        self.assertEqual([f["field"] for f in fields], ["valid_from", "owner"])

    def test_temporal_filter_dict_keys(self):
        recs = [{"id": "1", "kind": "f", "body": "future fact",
                 "triggers": [], "valid_from": "2999-01-01"},
                {"id": "2", "kind": "f", "body": "owned fact",
                 "triggers": [], "owner": "other"},
                {"id": "3", "kind": "f", "body": "review fact",
                 "triggers": [], "rev": "2020-01-01"}]
        kept, due = g.temporal_filter(recs, today="2026-12-25", owner="hamudi")
        self.assertEqual([r["id"] for r in kept], ["3"])
        self.assertEqual(due, ["3"])

    def test_export_agents_fail_closed_gates_first(self):
        txt = ("@1 f ev=verified Zebra fact here\n"
               "@2 g ev=verified Never send email\n"
               "@3 f ev=failed Failed claim here\n"
               "@4 f ev=bogus Bogus claim here\n"
               "@5 f ev=verified exp=2020-01-01 Expired claim here\n")
        out = g.export_agents_md(sdk.parse(txt), today="2026-12-25")
        self.assertLess(out.index("Never send email"), out.index("Zebra"))
        for absent in ("Failed claim", "Bogus claim", "Expired claim"):
            self.assertNotIn(absent, out)
        self.assertIn("[ev=verified]", out)
        # re-import: annotations are prose, records still parse
        back, _ = g.convert_md_stripped(out, "AGENTS.md")
        self.assertEqual(sdk.validate(back), [])


class Cli(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, str(ROOT / "tooling" / "capri_lane_g.py"), *args],
            capture_output=True, text=True)

    def test_init_add_lint_why_diff_stats_fix_errors(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "a.capri")
            self.assertEqual(self.run_cli("init", p).returncode, 0)
            self.assertEqual(self.run_cli("init", p).returncode, 2)  # no overwrite
            self.assertEqual(self.run_cli(
                "add", p, "Never deploy on friday", "--kind", "g",
                "--triggers", "deploy").returncode, 0)
            self.assertEqual(self.run_cli(
                "add", p, "dup", "--id", "1").returncode, 2)
            self.assertEqual(self.run_cli(
                "add", p, f"key {fake('aws')}").returncode, 2)
            self.assertEqual(self.run_cli("lint", p).returncode, 0)
            why = self.run_cli("why", p, "deploy friday", "--id", "3")
            self.assertIn("surfaces", why.stdout)
            stats = self.run_cli("stats", p, "--json")
            self.assertEqual(json.loads(stats.stdout)[p]["records"], 3)
            q = os.path.join(d, "b.capri")
            Path(q).write_text(Path(p).read_text(encoding="utf-8").replace(
                "Never deploy on friday", "Never deploy on monday"))
            diff = self.run_cli("diff", p, q)
            self.assertEqual(diff.returncode, 1)
            self.assertIn("~ @3", diff.stdout)
            self.assertEqual(self.run_cli("diff", p, p).returncode, 0)
            self.assertEqual(self.run_cli("lint", os.path.join(d, "nope")).returncode, 2)
            # fix: aliases canonicalised, check exit codes
            Path(q).write_text("@1 f ev=verified src=a tier=L1 !x Body here\n")
            self.assertEqual(self.run_cli("fix", q, "--check").returncode, 1)
            self.assertEqual(self.run_cli("fix", q, "--write").returncode, 0)
            self.assertIn("tier=hot", Path(q).read_text(encoding="utf-8"))
            self.assertEqual(self.run_cli("fix", q, "--check").returncode, 0)

    def test_scan_secrets_precommit_shape(self):
        with tempfile.TemporaryDirectory() as d:
            good = os.path.join(d, "good.capri")
            bad = os.path.join(d, "bad.capri")
            Path(good).write_text("@1 f clean body here\n")
            Path(bad).write_text(f"@1 f note {fake('github')} body\n")
            self.assertEqual(self.run_cli("scan-secrets", good).returncode, 0)
            r = self.run_cli("scan-secrets", good, bad)  # many files, like pre-commit
            self.assertEqual(r.returncode, 1)
            self.assertNotIn(fake("github"), r.stdout)
            self.assertEqual(self.run_cli("checksum", good).returncode, 0)


if __name__ == "__main__":
    unittest.main()
