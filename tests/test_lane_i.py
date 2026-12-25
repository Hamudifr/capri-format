"""Lane I tests: merge markers, audit metrics, plural retrieval,
proposal queue (citation/dedupe/lock/second reviewer), proposed-
field lint, CLI exit codes + JSON. Core behaviour pinned where the
lane exists because core is silent (fields, plurals)."""
import json, os, subprocess, sys, tempfile, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tooling"))
import capri_sdk as sdk
import capri_lane_i as i


class Markers(unittest.TestCase):
    def test_full_conflict_found(self):
        text = "a\n<<<<<<< HEAD\nx\n=======\ny\n>>>>>>> branch\nb\n"
        hits = i.check_merge_markers(text, "f.capri")
        self.assertEqual([h["line"] for h in hits], [2, 4, 6])
        self.assertEqual(hits[0]["path"], "f.capri")

    def test_setext_and_verbatim_not_flagged(self):
        text = "Title\n=======\n===verbatim===\n=======\n===end===\n"
        self.assertEqual(i.check_merge_markers(text), [])

    def test_unterminated_conflict_flagged(self):
        hits = i.check_merge_markers("<<<<<<< HEAD\nx\n")
        self.assertEqual(hits[-1]["marker"], "unterminated-conflict")

    def test_diff3_base_marker(self):
        text = "<<<<<<< a\nx\n||||||| base\ny\n=======\nz\n>>>>>>> b\n"
        self.assertEqual(len(i.check_merge_markers(text)), 4)


class Audit(unittest.TestCase):
    TXT = ("@1 g ev=verified exp=2020-01-01 src=no/such/file.py:9 old gate\n"
           "@2 r ev=reported rev=2020-06-01 src=https://example.com/x rule\n"
           "@3 f ev=reported src=capri_sdk.py fresh fact\n"
           "@4 f src=msg-123 bare id fact\n")

    def test_counts(self):
        r = i.audit(self.TXT, root=str(ROOT), today="2026-12-25")
        self.assertEqual((r["records"], r["gates"]), (4, 1))
        self.assertEqual(r["expired"], ["1"])
        self.assertEqual(r["review_due"], ["2"])
        self.assertEqual(r["stale"], 2)
        self.assertEqual(r["dead_src"],
                         [{"id": "1", "src": "no/such/file.py:9"}])
        self.assertGreater(r["est_tokens"], 0)
        json.dumps(r)  # JSON-able

    def test_parse_failure_is_violation_not_raise(self):
        r = i.audit("@1 g\n@bad\n", today="2026-12-25")
        self.assertTrue(r["violations"])

    def test_bad_today_rejected(self):
        with self.assertRaises(ValueError):
            i.audit("@1 f hi\n", today="25-12-2026")


class Plural(unittest.TestCase):
    RECS = sdk.parse("@1 r !rule one rule for deploys\n"
                     "@2 f policy governs categories\n"
                     "@3 f unrelated banana\n")

    def test_core_misses_plural_lane_finds(self):
        self.assertEqual(sdk.query(self.RECS, "rules"), [])
        ids = [r["id"] for r in i.query_plural(self.RECS, "rules")]
        self.assertEqual(ids, ["1"])

    def test_singular_query_finds_plural_body(self):
        ids = [r["id"] for r in i.query_plural(self.RECS, "category")]
        self.assertIn("2", ids)

    def test_caller_synonyms_preserved(self):
        ids = [r["id"] for r in i.query_plural(
            self.RECS, "fruit", synonyms={"fruit": ["banana"]})]
        self.assertEqual(ids, ["3"])

    def test_variants_rules(self):
        self.assertIn("rule", i.plural_variants("rules"))
        self.assertIn("category", i.plural_variants("categories"))
        self.assertIn("policies", i.plural_variants("policy"))
        self.assertNotIn("clas", i.plural_variants("class"))
        self.assertEqual(i.plural_variants("a"), [])


class Queue(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.q = os.path.join(self.dir, "queue.jsonl")

    def test_propose_dedupe_decide(self):
        e = i.propose(self.q, "@9 r never deploy friday",
                      src="chat:1", proposer="capri")
        self.assertFalse(e["deduped"])
        again = i.propose(self.q, "@9 r never deploy friday",
                          src="chat:1", proposer="capri")
        self.assertTrue(again["deduped"])
        self.assertEqual(len(i.list_queue(self.q, "pending")), 1)
        done = i.decide(self.q, e["id"], "approved", reviewer="hamudi")
        self.assertEqual(done["status"], "approved")
        self.assertEqual(i.list_queue(self.q, "pending"), [])

    def test_citation_and_validation_required(self):
        with self.assertRaises(ValueError):
            i.propose(self.q, "@9 r hi there", src="")
        with self.assertRaises(ValueError):
            i.propose(self.q, "@9 z hi there", src="chat:1")

    def test_second_reviewer_enforced(self):
        e = i.propose(self.q, "@9 r hi there", src="s", proposer="capri")
        with self.assertRaises(ValueError):
            i.decide(self.q, e["id"], "approved", reviewer="capri")
        with self.assertRaises(ValueError):
            i.decide(self.q, "nope", "approved", reviewer="hamudi")
        i.decide(self.q, e["id"], "rejected", reviewer="hamudi")
        with self.assertRaises(ValueError):  # already decided
            i.decide(self.q, e["id"], "approved", reviewer="hamudi")

    def test_lock_blocks_and_releases(self):
        with i.file_lock(self.q, timeout=0.2):
            with self.assertRaises(TimeoutError):
                with i.file_lock(self.q, timeout=0.2):
                    pass
        with i.file_lock(self.q, timeout=0.2):  # released
            pass


class ProposedFields(unittest.TestCase):
    TXT = ("@1 g severity=high applies=prod unless=hotfix why=safety "
           "Never deploy friday\n"
           "@2 r severity=spicy requires=1,99 conflicts=1 do thing\n"
           "@3 f prose mentions severity=high later in body\n")

    def test_core_silent_lane_counts(self):
        self.assertEqual(sdk.validate(self.TXT), [])
        hits = i.lint_proposed_fields(self.TXT)
        fields = [(h["id"], h["field"], h["issue"]) for h in hits]
        self.assertIn(("1", "severity", "swallowed-into-body"), fields)
        self.assertIn(("1", "unless", "swallowed-into-body"), fields)
        self.assertIn(("2", "severity", "bad-severity"), fields)
        self.assertIn(("2", "requires", "dangling-ref"), fields)
        self.assertIn(("2", "conflicts", "swallowed-into-body"), fields)
        self.assertNotIn("3", [h["id"] for h in hits])  # prose, not leading

    def test_namespace_already_core_error(self):
        self.assertTrue(sdk.validate("@1 f namespace=core hello\n"))


class Cli(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, str(ROOT / "tooling" / "capri_lane_i.py"),
             *args], capture_output=True, text=True, cwd=str(ROOT))

    def test_markers_exit_and_json(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "x.capri")
            Path(p).write_text("<<<<<<< HEAD\nx\n>>>>>>> b\n")
            r = self.run_cli("markers", "--json", p)
            self.assertEqual(r.returncode, 1)
            self.assertEqual(len(json.loads(r.stdout)), 2)
            Path(p).write_text("@1 f clean record\n")
            self.assertEqual(self.run_cli("markers", p).returncode, 0)

    def test_audit_exit_codes(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "x.capri")
            Path(p).write_text("@1 f src=no/such.py hi\n")
            r = self.run_cli("audit", "--json", "--root", d, p)
            self.assertEqual(r.returncode, 1)
            self.assertEqual(
                len(json.loads(r.stdout)[p]["dead_src"]), 1)
            self.assertEqual(
                self.run_cli("audit", os.path.join(d, "missing")).returncode,
                2)


if __name__ == "__main__":
    unittest.main()
