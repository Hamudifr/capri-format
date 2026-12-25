#!/usr/bin/env python3
"""Lane J first-example demo: run the lane-F gate hook through the cases
GATE-HOOK-FIRST.md documents and assert every exit code. Exit 0 only if
all cases behave as documented; prints one line per case. Stdlib only,
no network, writes only to a temp dir."""
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HOOK = ROOT / "examples" / "hooks" / "enforce_gates.py"
RULES = ROOT / "examples" / "rules.capri"

STALE_RULES = """#capri/1
@1 g ev=verified exp=2020-01-01 !deploy Never deploy on Friday
@2 g ev=waived !email,send Prefer approval before sending email
@3 r ev=verified !test Run the tests before claiming done
"""


def run(args, stdin="", env_extra=None):
    env = dict(os.environ)
    env.pop("CAPRI_GATE_APPROVAL", None)
    env.update(env_extra or {})
    r = subprocess.run([sys.executable, str(HOOK)] + args, input=stdin,
                       capture_output=True, text=True, env=env)
    return r.returncode, r.stdout + r.stderr


def main():
    cases = []

    def check(name, got, want_code, want_text):
        code, out = got
        ok = code == want_code and want_text in out
        cases.append(ok)
        print(f"{'ok  ' if ok else 'FAIL'} {name}: exit {code} "
              f"(want {want_code}), {want_text!r} "
              f"{'found' if want_text in out else 'MISSING in: ' + out.strip()[:200]}")

    check("verified gate blocks",
          run(["--file", str(RULES), "send", "email", "to", "the", "team"]),
          2, "BLOCK gate @1")
    check("exact approval allows",
          run(["--file", str(RULES), "send", "email"],
              env_extra={"CAPRI_GATE_APPROVAL": "1"}),
          0, "approval applied for gate ids: 1")
    check("wrong-id approval still blocks",
          run(["--file", str(RULES), "send", "email"],
              env_extra={"CAPRI_GATE_APPROVAL": "99"}),
          2, "BLOCK gate @1")
    check("JSON tool call blocks",
          run(["--file", str(RULES), "--json"],
              stdin='{"command":"delete the database"}'),
          2, "BLOCK gate @2")
    check("missing rules file fails closed",
          run(["--file", "/nonexistent.capri", "send", "email"]),
          2, "fail closed")
    check("missing option value fails closed, no traceback",
          run(["--file"]), 2, "needs a value")
    with tempfile.TemporaryDirectory() as td:
        stale = Path(td) / "stale.capri"
        stale.write_text(STALE_RULES, encoding="utf-8")
        check("expired gate excluded + warned, action allowed",
              run(["--file", str(stale), "deploy", "now"]),
              0, "stale records excluded")
        check("waived gate warns, never blocks",
              run(["--file", str(stale), "send", "email"]),
              0, "ev=waived not blocking")
    print(f"{sum(cases)}/{len(cases)} cases as documented")
    return 0 if all(cases) else 1


if __name__ == "__main__":
    sys.exit(main())
