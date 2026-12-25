"""Lane F tests: drift_check, rule_use_log privacy, enforce_gates hook,
root-cleanup guard. Stdlib unittest; run from repo root:
  python3 -m unittest discover -s tooling/tests -v
"""
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tooling"))
sys.path.insert(0, str(ROOT / "examples" / "hooks"))
import capri_sdk as sdk  # noqa: E402
import drift_check  # noqa: E402
import enforce_gates  # noqa: E402
import rule_use_log  # noqa: E402

RULES = ROOT / "examples" / "rules.capri"


class DriftCheck(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.src = self.dir / "source.md"
        self.src.write_text("# Title\n\n- Never deploy without tests.\n")
        self.cap = self.dir / "pinned.capri"
        self.cap.write_text(sdk.from_md(self.src.read_text(encoding="utf-8"), src="source.md"))

    def test_pinned_ok(self):
        status, _ = drift_check.check_file(self.cap)
        self.assertEqual(status, "ok")

    def test_source_edit_is_drift(self):
        self.src.write_text("# Title\n\n- Deploy whenever.\n")
        status, detail = drift_check.check_file(self.cap)
        self.assertEqual(status, "drift")
        self.assertIn("source.md", detail)

    def test_verbatim_edit_is_drift(self):
        self.cap.write_text(self.cap.read_text(encoding="utf-8").replace("Never deploy", "Always deploy"))
        self.assertEqual(drift_check.check_file(self.cap)[0], "drift")

    def test_unpinned_and_pin_roundtrip(self):
        text = self.cap.read_text(encoding="utf-8")
        import re
        self.cap.write_text(re.sub(r" sha=[0-9a-f]{12}", "", text))
        self.assertEqual(drift_check.check_file(self.cap)[0], "unpinned")
        drift_check.pin_file(self.cap)
        self.assertEqual(drift_check.check_file(self.cap)[0], "ok")

    def test_pin_refuses_to_bless_drift(self):
        self.src.write_text("changed source\n")
        with self.assertRaises(ValueError):
            drift_check.pin_file(self.cap)

    def test_unverifiable_url_pin(self):
        cap = self.dir / "url.capri"
        cap.write_text("#capri/1 src=https://example.com/doc.md sha=0123456789ab\n"
                       "@1 f !x Some fact here\n")
        self.assertEqual(drift_check.check_file(cap)[0], "unverifiable")

    def test_shipped_example_ok(self):
        status, _ = drift_check.check_file(
            ROOT / "examples" / "source-drift" / "pinned.capri")
        self.assertEqual(status, "ok")


class RuleUseLog(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.log = self.dir / "rule-use.jsonl"
        self.recs = sdk.parse(RULES.read_text(encoding="utf-8"))

    def test_opt_in_noop(self):
        self.assertIsNone(rule_use_log.log_hits(None, RULES, []))
        self.assertFalse(self.log.exists())

    def test_privacy_no_query_or_body_or_path(self):
        hits = sdk.query(self.recs, "send email to secret-person@example.com")
        entry = rule_use_log.log_hits(self.log, RULES, hits)
        raw = self.log.read_text(encoding="utf-8")
        for forbidden in ("secret-person", "send email", "Never send",
                          str(RULES), "examples/rules"):
            self.assertNotIn(forbidden, raw)
        self.assertIn("1", entry["ids"])
        self.assertEqual(entry["outcome"], "hits")
        self.assertEqual(set(entry), {"v", "day", "file", "outcome",
                                      "ids", "kinds", "ev"})

    @unittest.skipUnless(os.name == "posix",
                         "POSIX mode bits not meaningful on Windows")
    def test_permissions_0600(self):
        rule_use_log.log_hits(self.log, RULES, [])
        for p in (self.log, Path(str(self.log) + ".key")):
            self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o600)

    def test_abstain_and_no_verified_outcomes(self):
        e = rule_use_log.log_hits(self.log, RULES, [])
        self.assertEqual(e["outcome"], "abstain")
        unverified = [{"id": "9", "kind": "r", "ev": "unverified"}]
        e = rule_use_log.log_hits(self.log, RULES, unverified)
        self.assertEqual(e["outcome"], "no_verified")

    def test_aggregate_and_never_surfaced(self):
        rule_use_log.log_hits(self.log, RULES, sdk.query(self.recs, "send email"))
        agg = rule_use_log.aggregate(self.log, RULES)
        self.assertEqual(agg["queries"], 1)
        self.assertEqual(agg["surfaced"]["1"]["count"], 1)
        self.assertIn("2", agg["never_surfaced"])

    def test_prune_drops_old(self):
        rule_use_log.log_hits(self.log, RULES, [], today=date(2026, 1, 1))
        rule_use_log.log_hits(self.log, RULES, [], today=date(2026, 12, 25))
        kept, dropped = rule_use_log.prune(self.log, 90, today=date(2026, 12, 25))
        self.assertEqual((kept, dropped), (1, 1))

    def test_symlink_refused_and_torn_line_skipped(self):
        rule_use_log.log_hits(self.log, RULES, [])
        with open(self.log, "a") as f:
            f.write('{"v":1,"day":"2026-12-2')  # torn append
        self.assertEqual(len(rule_use_log.read_entries(self.log)), 1)
        link = self.dir / "link.jsonl"
        try:
            link.symlink_to(self.log)
        except OSError:
            self.skipTest("symlink creation not permitted")
        with self.assertRaises(ValueError):
            rule_use_log.log_hits(link, RULES, [])


class EnforceGates(unittest.TestCase):
    def setUp(self):
        self.recs = sdk.parse(RULES.read_text(encoding="utf-8"))

    def test_verified_gate_blocks(self):
        blocked, blocking, _, _ = enforce_gates.decide(
            self.recs, "send email to the team")
        self.assertTrue(blocked)
        self.assertEqual([g["id"] for g in blocking], ["1"])

    def test_unrelated_action_allowed_no_verified(self):
        blocked, _, _, any_verified = enforce_gates.decide(
            self.recs, "water the plants")
        self.assertFalse(blocked)
        self.assertFalse(any_verified)

    def test_approval_exact_id_only(self):
        blocked, _, _, _ = enforce_gates.decide(
            self.recs, "send email and delete files", approved=["1"])
        self.assertTrue(blocked)  # gate 2 (delete) still blocks
        blocked, _, _, _ = enforce_gates.decide(
            self.recs, "send email", approved=["1"])
        self.assertFalse(blocked)

    def test_unverified_gate_warns_never_blocks(self):
        recs = sdk.parse("@1 g ev=unverified !deploy,prod Never deploy to prod\n")
        blocked, blocking, warnings, _ = enforce_gates.decide(
            recs, "deploy to prod")
        self.assertFalse(blocked)
        self.assertEqual(len(warnings), 1)

    def test_expired_gate_does_not_block(self):
        recs = sdk.parse("@1 g ev=verified exp=2020-01-01 !deploy Never deploy\n")
        blocked, _, _, _ = enforce_gates.decide(recs, "deploy now")
        self.assertFalse(blocked)

    def test_cli_exit_codes_and_json(self):
        hook = str(ROOT / "examples" / "hooks" / "enforce_gates.py")
        r = subprocess.run([sys.executable, hook, "--file", str(RULES),
                            "send", "email"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)
        self.assertIn("BLOCK gate @1", r.stderr)
        r = subprocess.run([sys.executable, hook, "--file", str(RULES), "--json"],
                           input='{"command": "delete the database"}',
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)
        r = subprocess.run([sys.executable, hook, "--file", "/nonexistent.capri",
                            "send", "email"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)  # fail closed
        self.assertIn("fail closed", r.stderr)


class RootCleanup(unittest.TestCase):
    def test_moved_files(self):
        for name in ("LAUNCH.capri", "DISPOSITION.capri", "GROK-DISPOSITION.capri"):
            self.assertTrue((ROOT / "docs" / name).is_file(), name)
            self.assertFalse((ROOT / name).exists(), name)

    def test_new_docs_validate_and_pin_ok(self):
        for name in ("THREAT-MODEL", "RULE-USE-LOG", "GATES-HOOK",
                     "REAL-MODEL-EVAL-GATE", "SOURCE-DRIFT"):
            p = ROOT / "docs" / f"{name}.capri"
            self.assertEqual(sdk.validate(p.read_text(encoding="utf-8")), [], name)
            self.assertEqual(drift_check.check_file(p)[0], "ok", name)


if __name__ == "__main__":
    unittest.main()
