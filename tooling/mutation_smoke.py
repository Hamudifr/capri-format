#!/usr/bin/env python3
"""Seeded mutation smoke for capri_sdk.py's fail-closed gates.

Gap (gaps-vs-helpers lane D #11): reproduce-bug passes were manual; no
standing gate proved the existing tests catch the next gate-weakening
bug. This runner plants 8 small mutants in a *copy* of capri_sdk.py
(original never touched, hash checked) and runs the existing fast core
tests against each copy. Killed = suite noticed (exit != 0 with a real
test failure). Survived = named blind spot, exit 1. Syntax/import
errors and timeouts are invalid, never counted as killed.

Scope is deliberately targeted, not a whole-suite mutation score: the
mutants sit on the trust gates (unknown/failed/external ev, header
ev/trust stamping, confidence cap, ev rank, secret scan) and the test
set is the fast core classes (PairCaps excluded: it is the slow class
and covers pair-scan caps, none of these mutants). A green run proves
these 8 gate weakenings are caught by these tests -- nothing broader.

Run: python3 tooling/mutation_smoke.py   (exit 0 = all killed)
Anchor rot (a mutant's exact source text no longer occurs exactly
once) fails loudly here and in tests/test_mutation_smoke.py, so the
smoke cannot silently stop mutating anything.
"""
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SDK = ROOT / "capri_sdk.py"

# (name, exact old, exact new) -- production code only, each old must
# occur exactly once in capri_sdk.py.
MUTANTS = [
    ("unknown_ev_gate_off",
     "if ev is not None and ev not in EV: return False",
     "if False: return False"),
    ("failed_gate_inverted",
     'if ev=="failed" and not include_failed: return False',
     'if ev=="failed" and include_failed: return False'),
    ("external_gate_kind_swapped",
     'if r.get("trust")=="external" and r.get("kind")=="g": return False',
     'if r.get("trust")=="external" and r.get("kind")=="f": return False'),
    ("failed_confidence_raised",
     '"failed":0.0}',
     '"failed":0.9}'),
    ("confidence_cap_becomes_floor",
     "return min(float(c),cap)",
     "return max(float(c),cap)"),
    ("ev_rank_verified_zeroed",
     "'verified':5}",
     "'verified':0}"),
    ("header_may_stamp_ev",
     'if k in ("ev","trust"):',
     'if k in ("trust",):'),
    ("secret_scan_off",
     "return [name for name,pat in SECRET_PATTERNS if pat.search(text)]",
     "return []"),
]

TEST_FILES = ["tests/test_p0_core.py", "tests/test_lane_a_core.py"]
TEST_TARGETS = [
    "tests.test_p0_core.FailClosedQuery",
    "tests.test_p0_core.HeaderDefaults",
    "tests.test_p0_core.Dedupe",
    "tests.test_p0_core.ScopeSemantics",
    "tests.test_p0_core.Tokenisation",
    "tests.test_p0_core.TypoMeta",
    "tests.test_p0_core.SecretScan",
    "tests.test_p0_core.Converter",
    "tests.test_p0_core.ConfidenceCaps",
    "tests.test_lane_a_core",
]
TIMEOUT_S = 30


def run_suite(sdk_text):
    """Run the fast core tests against a temp copy of the SDK.
    Returns (exit_code, stderr_tail)."""
    with tempfile.TemporaryDirectory(prefix="capri-mutant-") as td:
        tmp = Path(td)
        (tmp / "capri_sdk.py").write_text(sdk_text)
        (tmp / "tests").mkdir()
        for rel in TEST_FILES:
            shutil.copy(ROOT / rel, tmp / rel)
        env = dict(os.environ, PYTHONPATH=str(tmp))
        try:
            p = subprocess.run(
                [sys.executable, "-m", "unittest", *TEST_TARGETS],
                cwd=tmp, env=env, capture_output=True, text=True,
                timeout=TIMEOUT_S)
        except subprocess.TimeoutExpired:
            return None, f"timeout after {TIMEOUT_S}s"
        return p.returncode, (p.stderr or "")[-2000:]


def main():
    src = SDK.read_text()
    before = hashlib.sha256(src.encode()).hexdigest()

    invalid = [name for name, old, _ in MUTANTS if src.count(old) != 1]
    if invalid:
        print(f"INVALID anchor rot (old text not exactly once): {invalid}")
        return 2

    code, tail = run_suite(src)
    if code != 0:
        print(f"BASELINE NOT GREEN (exit={code}); no score from a "
              f"failing/flaky suite.\n{tail}")
        return 2
    print("baseline: green")

    killed, survived, broken = [], [], []
    for name, old, new in MUTANTS:
        code, tail = run_suite(src.replace(old, new, 1))
        if code is None or "SyntaxError" in tail or \
                "ImportError" in tail or "ModuleNotFoundError" in tail:
            broken.append(name)
            print(f"INVALID {name}: exit={code}\n{tail}")
        elif code != 0:
            killed.append(name)
            print(f"KILLED  {name}")
        else:
            survived.append(name)
            print(f"SURVIVED {name}  <-- blind spot: add a killing test")

    after = hashlib.sha256(SDK.read_bytes()).hexdigest()
    assert before == after, "original capri_sdk.py changed during smoke"
    total = len(killed) + len(survived)
    print(f"mutation smoke: killed {len(killed)}/{total}"
          + (f", invalid {broken}" if broken else "")
          + (f", survivors {survived}" if survived else ""))
    return 1 if (survived or broken) else 0


if __name__ == "__main__":
    sys.exit(main())
