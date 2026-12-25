"""Lane H: strict disposition tests (see LANE-H.md).

Seeded random differential parity (scan vs index, SDK vs tooling parse,
SDK vs sdk/python runtime, fmt/jsonl roundtrips, merge identity, diff
antisymmetry), deterministic ties, one-CLI surface (doctor/diff/fmt/add;
merge stays a git driver), capri3 leftover guard, capri/1 conflict
warnings, scope-path visibility, token-stats pin, safe add/retire atomic.

Stdlib only, bounded trials so CI stays fast. Run from repo root:
  python3 -m unittest discover -s tooling/tests -p test_lane_h.py -v
"""
import json
import os
import random
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tooling"))
sys.path.insert(0, str(ROOT / "tooling" / "merge"))
sys.path.insert(0, str(ROOT / "sdk" / "python"))
import capri as tool  # noqa: E402
import capri_merge as merge_driver  # noqa: E402
import capri_sdk as sdk  # noqa: E402
from capri_runtime import Capri as RuntimeCapri  # noqa: E402

WORDS = ("alpha beta gamma delta email merge cache deploy database "
         "gate rule never always").split()
CONFLICT = ("#capri/1\n"
            "@1 r ev=verified !deploy Always deploy the service after checks pass\n"
            "@2 r ev=verified !deploy Never deploy the service after checks pass\n")
SCOPED = ("#capri/1\n"
          "@1 f scope=repo/capri !email email in capri repo\n"
          "@2 f scope=repo/other !email email in other repo\n"
          "@3 f !email email global rule\n"
          "@4 f scope=repo/capri/sub !email email in sub path\n")


def gen(rng, n, prefix=""):
    lines = ["#capri/1"]
    for i in range(n):
        kind = rng.choice("rgsfdq")
        ev = rng.choice(["verified", "reported", "inferred",
                         "unverified", "waived", "failed"])
        scope = rng.choice(["", " scope=repo/capri", " scope=repo/other",
                            " scope=repo/**", " scope=home"])
        exp = rng.choice(["", "", " exp=2020-01-01", " exp=2999-01-01"])
        body = " ".join(rng.choices(WORDS, k=rng.randint(2, 6)))
        lines.append(f"@{prefix}{i} {kind} ev={ev}{exp}{scope} "
                     f"!{rng.choice(WORDS)} {body}")
    return "\n".join(lines) + "\n"


def cli(*args):
    return subprocess.run([sys.executable, str(ROOT / "tooling" / "capri.py"),
                           *args], capture_output=True, text=True, timeout=60)


class RandomDifferentialParity(unittest.TestCase):
    """Seeded fixtures, generated in-code: no fixture files to rot."""

    def test_seeded_differential(self):
        rng = random.Random(20261225)
        for trial in range(60):
            txt = gen(rng, rng.randint(1, 20))
            recs = sdk.parse(txt)
            idx = sdk.index(recs)
            queries = [rng.choice(WORDS),
                       " ".join(rng.choices(WORDS, k=2)), "email -spam"]
            for q in queries:
                for kw in ({}, {"top": 5}, {"top": 5, "budget": 60},
                           {"scope": "repo/capri", "top": 9},
                           {"gates_first": False, "top": 9}):
                    self.assertEqual(sdk.explain(recs, q, **kw),
                                     sdk.explain(idx, q, **kw),
                                     (trial, q, kw))
            once = sdk.fmt(txt)
            self.assertEqual(sdk.fmt(once), once, trial)
            self.assertEqual(
                [(r["id"], r["kind"], r["body"]) for r in sdk.parse(once)],
                [(r["id"], r["kind"], r["body"]) for r in recs], trial)
            doc = tool.parse("x.capri", txt)
            self.assertEqual(
                [(r.uid, r.kind, r.text, r.scope) for r in doc.records],
                [(r["id"], r["kind"], r["body"], r.get("scope", ""))
                 for r in recs], trial)
            rt = sdk.parse(sdk.from_jsonl(sdk.to_jsonl(recs)))
            self.assertEqual([(r["id"], r["body"]) for r in rt],
                             [(r["id"], r["body"]) for r in recs], trial)
            runtime = RuntimeCapri.from_text(txt).records
            self.assertEqual(
                [(r.id, r.kind, r.body, r.ev, list(r.triggers))
                 for r in runtime],
                [(r["id"], r["kind"], r["body"], r["ev"],
                  list(r["triggers"])) for r in recs], trial)
            if trial % 3 == 0:  # merge identity law on a subset (cost)
                out, conf = merge_driver.merge(txt, txt, txt)
                self.assertEqual(conf, [], trial)
                self.assertEqual(
                    [r["id"] for r in sdk.parse(out)],
                    [r["id"] for r in recs], trial)

    def test_diff_antisymmetry_random(self):
        rng = random.Random(99)
        for _ in range(20):
            a = tool.parse("a.capri", gen(rng, 8))
            b = tool.parse("b.capri", gen(rng, 8, prefix="b"))
            d1, d2 = tool.diff_docs(a, b), tool.diff_docs(b, a)
            self.assertEqual([r["uid"] for r in d1["added"]],
                             [r["uid"] for r in d2["removed"]])
            self.assertEqual(d1["unchanged"], d2["unchanged"])


class DeterministicTies(unittest.TestCase):
    TIED = ("#capri/1\n@b f ev=verified !email email alpha beta\n"
            "@a f ev=verified !email email alpha beta\n"
            "@c f ev=verified !email email alpha beta\n")

    def test_query_ties_follow_input_order_not_id(self):
        recs = sdk.parse(self.TIED)
        for source in (recs, sdk.index(recs)):
            hits = sdk.explain(source, "email alpha", top=9)
            self.assertEqual([h["id"] for h in hits], ["b", "a", "c"])
            self.assertEqual(len({h["score"] for h in hits}), 1)
        rev = sdk.parse("#capri/1\n" + "\n".join(
            reversed(self.TIED.splitlines()[1:])) + "\n")
        self.assertEqual([r["id"] for r in sdk.query(rev, "email", top=9)],
                         ["c", "a", "b"])

    def test_tooling_search_ties_follow_input_order(self):
        doc = tool.parse("x.capri", self.TIED)
        hits = tool.Index(doc.records).search("email alpha", k=9)
        self.assertEqual([h["record"]["sid"] for h in hits],
                         ["b", "a", "c"])

    def test_dedupe_and_duplicates_tie_order(self):
        recs = sdk.parse(self.TIED)
        self.assertEqual([r["id"] for r in sdk.dedupe(recs)], ["b"])
        self.assertEqual(sdk.duplicates(recs), [["b", "a", "c"]])
        self.assertEqual(sdk.contradictions(sdk.parse(CONFLICT)),
                         sdk.contradictions(sdk.parse(CONFLICT)))

    def test_diff_order_is_lexical_by_id(self):
        a = tool.parse("a.capri", "#capri/1\n@1 f alpha body\n")
        b = tool.parse("b.capri", "#capri/1\n@1 f alpha body\n"
                                  "@2 f beta body\n@10 f gamma body\n")
        self.assertEqual([r["uid"] for r in tool.diff_docs(a, b)["added"]],
                         ["10", "2"])  # pinned: lexical, not numeric


class OneCliSurface(unittest.TestCase):
    def test_help_has_doctor_diff_fmt_add_not_merge(self):
        out = cli("--help").stdout
        for verb in ("doctor", "diff", "fmt", "add", "validate", "search"):
            self.assertIn(verb, out)
        # Merge is deliberately NOT a CLI verb: the git driver writes
        # into %A in place and exits 1 on conflict; as a general verb
        # that in-place contract is a footgun. See LANE-H.md.
        self.assertNotIn("merge", out.split("}", 1)[0].split("{", 1)[-1])

    def test_doctor_diff_fmt_via_one_cli(self):
        with tempfile.TemporaryDirectory() as d:
            a, b = Path(d) / "a.capri", Path(d) / "b.capri"
            a.write_text("#capri/1\n@1 f alpha body\n")
            b.write_text("#capri/1\n@1 f alpha changed\n@2 f beta body\n")
            self.assertEqual(cli("doctor", str(a)).returncode, 0)
            self.assertEqual(cli("diff", str(a), str(a)).returncode, 0)
            self.assertEqual(cli("diff", str(a), str(b)).returncode, 1)
            self.assertEqual(cli("fmt", "--check", str(a)).returncode, 1)
            self.assertEqual(cli("fmt", "--write", str(a)).returncode, 0)
            self.assertEqual(cli("fmt", "--check", str(a)).returncode, 0)

    def test_merge_driver_protocol(self):
        with tempfile.TemporaryDirectory() as d:
            base, ours, theirs = (Path(d) / n for n in
                                  ("base", "ours", "theirs"))
            base.write_text("#capri/1\n@1 f alpha body\n@2 f beta body\n")
            ours.write_text(base.read_text(encoding="utf-8").replace("alpha", "alpha ours"))
            theirs.write_text(base.read_text(encoding="utf-8").replace("beta", "beta theirs"))
            r = subprocess.run(
                [sys.executable, str(ROOT / "tooling/merge/capri_merge.py"),
                 str(base), str(ours), str(theirs), "x.capri"],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("alpha ours", ours.read_text(encoding="utf-8"))
            self.assertIn("beta theirs", ours.read_text(encoding="utf-8"))
            theirs.write_text(ours.read_text(encoding="utf-8").replace("alpha ours",
                                                      "alpha theirs"))
            r = subprocess.run(
                [sys.executable, str(ROOT / "tooling/merge/capri_merge.py"),
                 str(base), str(ours), str(theirs), "x.capri"],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 1)
            self.assertIn("<<<<<<<", ours.read_text(encoding="utf-8"))


class Capri3LeftoverGuard(unittest.TestCase):
    """capri3 refs are load-bearing (migrate/reject/validate legacy),
    so they are not deleted; they are fenced out of the canonical
    surface instead. New refs outside the fence fail this test."""

    ALLOWED_PREFIXES = ("tooling/", "tests/", ".github/")
    ALLOWED_FILES = {"capri_sdk.py", "README.md", "README.capri",
                     "SPEC.capri", ".pre-commit-config.yaml",
                     ".pre-commit-hooks.yaml"}

    def test_refs_only_inside_fence(self):
        offenders = []
        for path in ROOT.rglob("*"):
            if not path.is_file() or "__pycache__" in path.parts:
                continue
            if path.suffix not in (".py", ".md", ".capri", ".yml",
                                   ".yaml", ".json", ".toml", ".sh",
                                   ".example", ""):
                continue
            rel = path.relative_to(ROOT).as_posix()
            if rel.startswith(self.ALLOWED_PREFIXES) or \
                    rel in self.ALLOWED_FILES or \
                    (rel.startswith("LANE-") and rel.endswith(".md")):
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            if "capri3" in text or "capri/3" in text:
                offenders.append(rel)
        self.assertEqual(offenders, [])

    def test_legacy_support_is_load_bearing(self):
        fixture = ROOT / "tooling/fixtures/sample.capri"
        self.assertTrue(fixture.read_text(encoding="utf-8").startswith("#capri/3"))
        migrated = tool.migrate_text(fixture.read_text(encoding="utf-8"))
        self.assertEqual(sdk.validate(migrated), [])
        self.assertTrue(sdk.validate(
            "#capri/3 generated-from x.md\n@0 n 0:1 hi\n"))


class ConflictWarnings(unittest.TestCase):
    def test_capri1_conflict_is_warning_not_error(self):
        issues = tool.validate(tool.parse("x.capri", CONFLICT))
        self.assertEqual([(i["level"], i["code"]) for i in issues],
                         [("warning", "possible-contradiction")])
        self.assertEqual(sdk.validate(CONFLICT), [])  # format-valid
        self.assertTrue(sdk.lint(CONFLICT))            # lint already knew

    def test_doctor_and_strict_cli(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x.capri"
            p.write_text(CONFLICT)
            report = tool.doctor([str(p)])
            self.assertEqual(report["issues"], {"warning": 1})
            self.assertEqual(
                report["warning_rates"]["possible-contradiction"]["count"], 1)
            self.assertEqual(cli("validate", str(p)).returncode, 0)
            self.assertEqual(cli("validate", "--strict", str(p)).returncode, 1)
            p.write_text("#capri/1\n@1 f alpha body\n")
            self.assertEqual(tool.validate(tool.parse(str(p))), [])


class ScopePath(unittest.TestCase):
    EXPECTED = {None: {"1", "2", "3", "4"},
                "repo/capri": {"1", "3"},
                "repo/*": {"1", "2", "3"},
                "repo/**": {"1", "2", "3", "4"},
                "**": {"1", "2", "3", "4"},
                "*": {"3"},
                "repo/c?pri": {"1", "3"}}

    def test_sdk_scope_visibility(self):
        recs = sdk.parse(SCOPED)
        for scope, want in self.EXPECTED.items():
            kw = {} if scope is None else {"scope": scope}
            self.assertEqual(
                {r["id"] for r in sdk.query(recs, "email", top=9, **kw)},
                want, scope)
            self.assertEqual(
                {r["id"] for r in sdk.query(sdk.index(recs), "email",
                                            top=9, **kw)}, want, scope)

    def test_tooling_search_scope_parity_and_bad_scope(self):
        doc = tool.parse("x.capri", SCOPED)
        for scope, want in self.EXPECTED.items():
            hits = tool.Index(doc.records).search("email", k=9, scope=scope)
            self.assertEqual({h["record"]["sid"] for h in hits}, want, scope)
        with self.assertRaises(ValueError):
            tool.Index(doc.records).search("email", scope="repo/**b")
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x.capri"
            p.write_text(SCOPED)
            r = cli("search", "email", str(p), "--scope", "repo/capri",
                    "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual({h["record"]["sid"]
                              for h in json.loads(r.stdout)}, {"1", "3"})
            self.assertEqual(cli("search", "email", str(p), "--scope",
                                 "a:b").returncode, 2)

    def test_diff_detects_scope_only_change(self):
        a = tool.parse("a.capri", SCOPED)
        b = tool.parse("b.capri", SCOPED.replace("scope=repo/other",
                                                 "scope=home"))
        d = tool.diff_docs(a, b)
        self.assertEqual([c["id"] for c in d["changed"]], [2])
        self.assertEqual(d["changed"][0]["scope"], ["repo/other", "home"])
        self.assertEqual(d["unchanged"], 3)


class TokenStats(unittest.TestCase):
    """Pin, don't grow: est_tokens is chars/4 per file (min 1), an
    estimate, not a tokenizer. New stats need a decision they change."""

    def test_formula_and_doctor_exact(self):
        self.assertEqual(tool.est_tokens(""), 1)
        self.assertEqual(tool.est_tokens("abcd"), 1)
        self.assertEqual(tool.est_tokens("a" * 10), 2)
        self.assertEqual(tool.est_tokens("a" * 100), 25)
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "a.capri"
            p.write_text(CONFLICT)
            report = tool.doctor([str(p)])
            self.assertEqual(report["chars"], len(CONFLICT))
            self.assertEqual(report["records"], 2)
            self.assertEqual(report["est_tokens"],
                             max(1, round(len(CONFLICT) / 4)))
            self.assertEqual(set(report),
                             {"files", "records", "chars", "est_tokens",
                              "versions", "kinds", "issues", "warning_rates",
                              "files_with_errors"})


class SafeAddRetireAtomic(unittest.TestCase):
    BASE = ("#capri/1\n@1 g ev=verified !email "
            "Never send email without approval\n")

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = Path(self.dir.name) / "x.capri"
        self.path.write_text(self.BASE)

    def tearDown(self):
        self.dir.cleanup()

    def assert_refused_untouched(self, fn):
        before = self.path.read_bytes()
        with self.assertRaises(ValueError):
            fn()
        self.assertEqual(self.path.read_bytes(), before)

    def test_add_success_no_trigger_inheritance_body_escape(self):
        line, warnings = tool.add_record(
            str(self.path), "2", "f", "ev=verified is body text, not meta")
        self.assertEqual(warnings, [])
        recs = sdk.parse(self.path.read_text(encoding="utf-8"))
        self.assertEqual(recs[1]["triggers"], [])       # !- emitted
        self.assertEqual(recs[1]["ev"], "unverified")   # not spoofed
        self.assertIn("ev=verified", recs[1]["body"])
        self.assertEqual(sdk.validate(self.path.read_text(encoding="utf-8")), [])

    def test_add_dry_run_and_cli(self):
        before = self.path.read_bytes()
        line, _ = tool.add_record(str(self.path), "2", "f", "Beta body",
                                  dry_run=True)
        self.assertEqual(self.path.read_bytes(), before)
        r = cli("add", str(self.path), "--id", "2", "--kind", "f",
                "--trigger", "beta", "Beta", "body", "here")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("@2", self.path.read_text(encoding="utf-8"))
        r = cli("add", str(self.path), "--id", "2", "--kind", "f",
                "Duplicate", "body")
        self.assertEqual(r.returncode, 2)
        self.assertEqual(self.path.read_text(encoding="utf-8").count("@2"), 1)

    def test_refusals_leave_file_byte_identical(self):
        cases = [
            lambda: tool.add_record(str(self.path), "1", "f", "Dup body"),
            lambda: tool.add_record(str(self.path), "2", "x", "Bad kind"),
            lambda: tool.add_record(str(self.path), "2", "f", "Body",
                                    ev="certain"),
            lambda: tool.add_record(str(self.path), "2", "f", "Body",
                                    exp="2026-13-01"),
            lambda: tool.add_record(str(self.path), "2", "f", "Body",
                                    scope="repo/**b"),
            lambda: tool.add_record(str(self.path), "2", "f", "Body",
                                    triggers=["the"]),
            lambda: tool.add_record(str(self.path), "2", "f", "  "),
            lambda: tool.add_record(str(self.path), "bad id!", "f", "Body"),
            lambda: tool.add_record(str(self.path), "2", "f", "Body",
                                    supersedes="missing"),
            # unauthorized retire: weaker evidence cannot retire a gate
            lambda: tool.add_record(str(self.path), "2", "f",
                                    "Send email freely now",
                                    ev="unverified", supersedes="1"),
        ]
        for fn in cases:
            self.assert_refused_untouched(fn)
        for text, why in [
                ("#capri/3 generated-from x.md\nF0 x.md aabbccdd\n"
                 "@0 n 0:1 hi\n", "legacy"),
                ("#capri/1 ev=reported scope=repo/capri\n@1 f Alpha body\n",
                 "header defaults"),
                ("#capri/1\n@1 f Alpha body\n===verbatim===\nsrc\n"
                 "===end===\n", "verbatim")]:
            self.path.write_text(text)
            self.assert_refused_untouched(
                lambda: tool.add_record(str(self.path), "9", "f", "New body"))

    def test_inferred_cannot_retire_even_weaker_target(self):
        # Mutation survivor guard: here the ev gate is the ONLY guard
        # (inferred outranks unverified, same non-policy kind), so
        # removing it must turn this refusal into a silent retire.
        self.path.write_text("#capri/1\n@1 f ev=unverified !email "
                             "Old email fact here\n")
        self.assert_refused_untouched(
            lambda: tool.add_record(str(self.path), "2", "f",
                                    "New email fact here", ev="inferred",
                                    supersedes="1"))
        recs = sdk.parse(self.path.read_text(encoding="utf-8"))
        self.assertEqual(
            [r["id"] for r in sdk.query(recs, "email", top=9)], ["1"])

    def test_authorized_retire_then_prune(self):
        tool.add_record(str(self.path), "2", "g",
                        "Never send email without a second approval check",
                        ev="verified", supersedes="1", triggers=["email"])
        recs = sdk.parse(self.path.read_text(encoding="utf-8"))
        self.assertEqual(
            [r["id"] for r in sdk.query(recs, "email", top=9)], ["2"])
        out, dropped = tool.prune_text(self.path.read_text(encoding="utf-8"))
        self.assertEqual([d["id"] for d in dropped], ["1"])
        self.assertNotIn("@1", out)

    def test_add_allowed_despite_preexisting_expired(self):
        self.path.write_text("#capri/1\n@1 f exp=2020-01-01 Old body\n")
        self.assertTrue(sdk.validate(self.path.read_text(encoding="utf-8")))
        tool.add_record(str(self.path), "2", "f", "Fresh body here")
        self.assertIn("@2", self.path.read_text(encoding="utf-8"))

    def test_write_atomic_failure_mode_symlink(self):
        p = Path(self.dir.name) / "a.capri"
        p.write_text("orig\n")
        os.chmod(p, 0o640)
        real_replace = os.replace
        tool.os.replace = lambda a, b: (_ for _ in ()).throw(
            OSError("boom"))
        try:
            with self.assertRaises(OSError):
                tool.write_atomic(str(p), "new\n")
        finally:
            tool.os.replace = real_replace
        self.assertEqual(p.read_text(encoding="utf-8"), "orig\n")
        self.assertEqual(sorted(os.listdir(self.dir.name)),
                         ["a.capri", "x.capri"])  # no temp left behind
        tool.write_atomic(str(p), "new\n")
        self.assertEqual(p.read_text(encoding="utf-8"), "new\n")
        if os.name == "posix":  # mode bits not meaningful on Windows
            self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o640)
        link = Path(self.dir.name) / "link.capri"
        try:
            link.symlink_to(p)
        except OSError:
            self.skipTest("symlink creation not permitted")
        tool.write_atomic(str(link), "via link\n")
        self.assertTrue(link.is_symlink())
        self.assertEqual(p.read_text(encoding="utf-8"), "via link\n")


if __name__ == "__main__":
    unittest.main()
