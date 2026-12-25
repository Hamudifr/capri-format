"""Lane E: separator pin, shared-fixture properties, markdown metadata,
MCP compact measure, STATUS/CI-prep honesty. Docs/examples/tests only.

Run: python3 -m unittest tests.test_lane_e -v
"""
import json
import random
import sys
import unittest
from datetime import date
from pathlib import Path

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "examples" / "ci-prep"))
import capri_sdk as sdk  # noqa: E402
import check_md_expiry  # noqa: E402

EXAMPLES = sorted((ROOT / "examples").glob("*.capri"))


class SeparatorPin(unittest.TestCase):
    """-- separator: rejected for capri/1 (see STATUS.capri @7).
    These pin current behavior so a future spec change is deliberate."""

    def test_double_dash_is_body_text(self):
        recs = sdk.parse("#capri/1\n@1 f ev=verified -- hello world\n")
        self.assertEqual(recs[0]["body"], "-- hello world")

    def test_body_starting_with_flag_survives(self):
        recs = sdk.parse("#capri/1\n@1 f --current-mode is the flag\n")
        self.assertEqual(recs[0]["body"], "--current-mode is the flag")

    def test_metadata_after_double_dash_not_parsed(self):
        recs = sdk.parse("#capri/1\n@1 f -- ev=verified is body\n")
        self.assertEqual(recs[0]["ev"], "unverified")
        self.assertIn("ev=verified", recs[0]["body"])


class SharedFixtureProperties(unittest.TestCase):
    def test_examples_parse_unique_ids(self):
        self.assertTrue(EXAMPLES)
        for path in EXAMPLES:
            recs = sdk.parse(path.read_text(encoding="utf-8"))
            ids = [r["id"] for r in recs]
            self.assertEqual(len(ids), len(set(ids)), path.name)
            self.assertTrue(all(r["body"].strip() for r in recs), path.name)

    def test_examples_validate_except_intentionally_expired(self):
        for path in EXAMPLES:
            problems = sdk.validate(path.read_text(encoding="utf-8"))
            if path.name == "coding-assistant.capri":
                self.assertTrue(problems, "expired example must be flagged")
            else:
                self.assertEqual(problems, [], path.name)

    def test_fmt_idempotent_on_examples(self):
        for path in EXAMPLES:
            once = sdk.fmt(path.read_text(encoding="utf-8"))
            self.assertEqual(sdk.fmt(once), once, path.name)

    def test_query_deterministic_and_subset(self):
        for path in EXAMPLES:
            recs = sdk.parse(path.read_text(encoding="utf-8"))
            for q in ("rule gate", "memory", "project status", "zzzqqq"):
                a = [r["id"] for r in sdk.query(recs, q)]
                b = [r["id"] for r in sdk.query(recs, q)]
                self.assertEqual(a, b, (path.name, q))
                self.assertTrue(set(a) <= {r["id"] for r in recs})

    def test_conformance_fixture_expectations(self):
        expect = json.loads((ROOT / "sdk/conformance.json").read_text(encoding="utf-8"))
        recs = sdk.parse((ROOT / "sdk/conformance.capri").read_text(encoding="utf-8"))
        self.assertEqual(len(recs), expect["records"])
        by_id = {r["id"]: r for r in recs}
        self.assertEqual(by_id[expect["gate"]]["kind"], "g")
        for rid, sup in expect["supersedes"].items():
            # Core SDK keeps supersedes as a string; sdk/ runtime and the
            # conformance expectations use a list. Normalize, don't hide it.
            got = by_id[rid].get("supersedes")
            self.assertEqual(got if isinstance(got, list) else [got], sup)
        for rid, conf in expect["conf"].items():
            self.assertAlmostEqual(by_id[rid]["conf"], conf)
        for rid, tier in expect["tier"].items():
            self.assertEqual(by_id[rid].get("tier"), tier)
        self.assertEqual(sdk.query(recs, ""), expect["empty_query"])

    def test_random_records_query_invariants(self):
        rng = random.Random(20261225)
        words = "alpha beta gamma delta email merge cache deploy".split()
        for trial in range(60):
            lines = ["#capri/1"]
            for i in range(rng.randint(1, 12)):
                kind = rng.choice("rgsf")
                ev = rng.choice(["verified", "reported", "failed", "unverified"])
                exp = rng.choice(["", " exp=2020-01-01", " exp=2999-01-01"])
                body = " ".join(rng.choices(words, k=4))
                lines.append(f"@{i} {kind} ev={ev}{exp} !{rng.choice(words)} {body}")
            recs = sdk.parse("\n".join(lines) + "\n")
            hits = sdk.query(recs, rng.choice(words), today="2026-12-25")
            for h in hits:  # expired/failed never surface by default
                self.assertNotEqual(h.get("ev"), "failed")
                self.assertFalse(h.get("exp") and h["exp"] < "2026-12-25")
            kinds = [h["kind"] for h in hits]  # gates first
            if "g" in kinds:
                first_non_gate = next(
                    (i for i, k in enumerate(kinds) if k != "g"), len(kinds))
                self.assertNotIn("g", kinds[first_non_gate:])


class MarkdownMetadata(unittest.TestCase):
    def test_frontmatter_tags_seed_triggers(self):
        md = (ROOT / "examples/markdown-metadata.md").read_text(encoding="utf-8")
        recs = sdk.parse(sdk.from_md(md))
        self.assertTrue(any("auth" in r["triggers"] for r in recs))

    def test_comment_metadata_not_honored_by_converter(self):
        # Honest pin: ev/exp in HTML comments do not transfer.
        md = ("# Rules\n## auth\n<!-- id=a ev=verified exp=2027-12-31 -->\n"
              "For auth work use the current header always.\n")
        recs = sdk.parse(sdk.from_md(md))
        self.assertTrue(all(r["ev"] == "unverified" for r in recs))
        self.assertTrue(all("exp" not in r for r in recs))

    def test_expiry_checker(self):
        today = date(2026, 12, 25)
        self.assertEqual(check_md_expiry.check(
            "<!-- exp=2027-12-31 -->", today), [])
        self.assertEqual(len(check_md_expiry.check(
            "<!-- exp=2020-01-01 -->", today)), 1)
        self.assertEqual(len(check_md_expiry.check(
            "<!-- exp=not-a-date -->", today)), 1)
        self.assertEqual(check_md_expiry.check("exp=2020-01-01 prose", today), [])
        example = (ROOT / "examples/markdown-metadata.md").read_text(encoding="utf-8")
        self.assertEqual(check_md_expiry.check(example, today), [])


class McpCompactMeasure(unittest.TestCase):
    def test_compact_json_separators_save_without_semantic_change(self):
        import mcp_server as mcp
        cur = comp = 0
        for path in EXAMPLES:
            text = path.read_text(encoding="utf-8")
            for q in ("rule gate", "memory preference", "project status"):
                r = mcp.call("capri_query", {"text": text, "q": q})
                cur += len(json.dumps(r, ensure_ascii=False))
                packed = json.dumps(r, ensure_ascii=False,
                                    separators=(",", ":"))
                comp += len(packed)
                self.assertEqual(json.loads(packed), r)
        self.assertLess(comp, cur)  # measured ~8% 2026-12-25; see LANE-E.md


class StatusAndPrep(unittest.TestCase):
    def test_status_doc_validates_and_labels(self):
        text = (ROOT / "STATUS.capri").read_text(encoding="utf-8")
        self.assertEqual(sdk.validate(text), [])
        for needle in ("EXPERIMENTAL", "Frozen, not deleted",
                       "not a security boundary", "no optional --"):
            self.assertIn(needle, text)

    def test_ci_prep_not_active_and_pinned(self):
        prep = (ROOT / "examples/ci-prep/capri-lint.yml").read_text(encoding="utf-8")
        self.assertIn("PREP ONLY", prep)
        self.assertIn("actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683", prep)
        self.assertFalse((ROOT / ".github/workflows/capri-lint.yml").exists())
        readme = (ROOT / "examples/ci-prep/README.capri").read_text(encoding="utf-8")
        self.assertEqual(sdk.validate(readme), [])


if __name__ == "__main__":
    unittest.main()
