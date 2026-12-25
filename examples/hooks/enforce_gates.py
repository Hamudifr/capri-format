#!/usr/bin/env python3
"""Enforce-gates hook example: block an action a verified gate covers.

Wire this in front of a tool call (agent PreToolUse hook, CI step, or
git pre-commit wrapper) so `g` (gate) records are enforced by code,
not by hoping the model remembers them. See docs/GATES-HOOK.capri for
copy-paste configs.

Input: the action description, from argv words or stdin. With --json,
stdin is a JSON object and the action text is taken from its
"action"/"command"/"tool_input" fields (stringified) -- the shape most
agent hook systems pass.

Decision rules (strict, evidence-honest):
  * A gate blocks only if it surfaces for the action AND its evidence
    is verified or reported. Unverified/waived gates warn, never block:
    an unproven record must not become a hard stop, and a proven one
    must not be silently ignored. Failed/expired gates never surface
    (capri_sdk.query excludes them); expired records warn by id on
    stderr instead of invalidating the whole file.
  * Surfacing = capri_sdk.query hit OR a gate trigger word appearing
    in the action text. The trigger union keeps enforcement
    deterministic even when BM25 ranking would bury the gate.
  * Approval overrides exactly the named gate ids:
    CAPRI_GATE_APPROVAL=1,3 (or --approved 1,3). No blanket bypass;
    an approval for gate 1 does not clear gate 3. Approvals are echoed
    to stderr so the surrounding system can log them.
  * Fail closed: unreadable/invalid rules file -> block (exit 2).
    No gate and no verified hit -> allow, but print NO_VERIFIED_RULES
    so "nothing covered this" is visible, not silent.

Exit: 0 allow, 2 block (hook convention), 2 also on fail-closed error
with the reason on stderr. Stdlib only.

Usage:
  python3 examples/hooks/enforce_gates.py --file examples/rules.capri \
      send email to the team
  echo '{"command":"rm -rf build"}' | python3 \
      examples/hooks/enforce_gates.py --file examples/rules.capri --json
"""
import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import capri_sdk as sdk  # noqa: E402

BLOCKING_EV = ("verified", "reported")


def surfacing_gates(recs, action):
    """All gate records covering `action`: query hits union trigger hits."""
    words = set(re.findall(r"[^\W_]+", action.lower(), re.UNICODE))
    gates = {}
    for hit in sdk.query(recs, action, top=25, concepts=False, evidence_tier=False, min_score_frac=0):
        if hit.get("kind") == "g":
            gates[str(hit["id"])] = hit
    for rec in recs:
        if rec.get("kind") != "g" or rec.get("ev") == "failed":
            continue
        if words & {t.lower() for t in rec.get("triggers", [])}:
            # Re-check expiry/supersession through query semantics: a
            # gate query() would exclude must not block via triggers.
            if rec in sdk.query(recs, " ".join(rec.get("triggers", [])), top=25, concepts=False, evidence_tier=False, min_score_frac=0):
                gates[str(rec["id"])] = rec
    return [gates[k] for k in sorted(gates, key=lambda x: (len(x), x))]


def decide(recs, action, approved=()):
    """Return (blocked, blocking_gates, warning_gates, any_verified)."""
    gates = surfacing_gates(recs, action)
    approved = {str(a) for a in approved}
    blocking = [g for g in gates
                if g.get("ev") in BLOCKING_EV and str(g["id"]) not in approved]
    warnings = [g for g in gates if g.get("ev") not in BLOCKING_EV]
    hits = sdk.query(recs, action, top=10, concepts=False, evidence_tier=False, min_score_frac=0)
    any_verified = any(h.get("ev") in BLOCKING_EV for h in hits) or bool(gates)
    return bool(blocking), blocking, warnings, any_verified


def _action_text(argv):
    if "--json" in argv:
        raw = sys.stdin.read()
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            return raw.strip()
        if isinstance(obj, dict):
            parts = [str(obj[k]) for k in ("action", "command", "tool", "tool_name")
                     if k in obj]
            if "tool_input" in obj:
                parts.append(json.dumps(obj["tool_input"], sort_keys=True))
            return " ".join(parts) or json.dumps(obj, sort_keys=True)
        return str(obj)
    words = [a for a in argv if not a.startswith("--")]
    return " ".join(words) if words else sys.stdin.read().strip()


def main(argv):
    # Missing option values are a misconfiguration: fail closed with the
    # hook block code (2), never a traceback (exit 1 reads as a
    # non-blocking hook error in several harnesses -- fail-open risk).
    for opt in ("--file", "--approved"):
        if opt in argv and argv.index(opt) + 1 >= len(argv):
            print(f"BLOCK: {opt} needs a value (fail closed)",
                  file=sys.stderr)
            return 2
    if "--file" not in argv:
        print("usage: enforce_gates.py --file RULES.capri [--json] "
              "[--approved ID,ID] ACTION...", file=sys.stderr)
        return 2
    rules = argv[argv.index("--file") + 1]
    approved = []
    if "--approved" in argv:
        approved += argv[argv.index("--approved") + 1].split(",")
    approved += [a for a in os.environ.get("CAPRI_GATE_APPROVAL", "").split(",") if a]
    # Strip option values from the action words.
    skip = {argv.index("--file") + 1}
    if "--approved" in argv:
        skip.add(argv.index("--approved") + 1)
    action = _action_text([a for i, a in enumerate(argv) if i not in skip])
    if not action:
        print("BLOCK: empty action description (fail closed)", file=sys.stderr)
        return 2
    try:
        text = Path(rules).read_text(encoding="utf-8")
        # Expired is stale, not malformed (core: "Expired is not
        # malformed"; decide() already excludes expired gates). One
        # expired record must not brick every tool call -- that trains
        # users to delete the hook. Warn loudly with the ids so the
        # staleness is visible and re-verification is forced into the
        # open; every other validation error still fails closed.
        errors = sdk.validate(text)
        stale = [e for e in errors if e.startswith("expired ")]
        errors = [e for e in errors if not e.startswith("expired ")]
        if stale:
            print(f"warn: stale records excluded, re-verify: "
                  f"{'; '.join(stale)}", file=sys.stderr)
        if errors:
            print(f"BLOCK: rules file invalid (fail closed): {'; '.join(errors)}",
                  file=sys.stderr)
            return 2
        recs = sdk.parse(text)
    except (OSError, ValueError) as e:
        print(f"BLOCK: cannot load rules (fail closed): {e}", file=sys.stderr)
        return 2
    blocked, blocking, warnings, any_verified = decide(recs, action, approved)
    for g in warnings:
        print(f"warn: gate @{g['id']} ev={g.get('ev')} not blocking: {g['body']}",
              file=sys.stderr)
    if approved:
        print(f"approval applied for gate ids: {','.join(approved)}",
              file=sys.stderr)
    if blocked:
        for g in blocking:
            print(f"BLOCK gate @{g['id']} ev={g.get('ev')}: {g['body']}",
                  file=sys.stderr)
        print("To proceed, get explicit approval for the exact action, then "
              "re-run with CAPRI_GATE_APPROVAL=<gate ids>.", file=sys.stderr)
        return 2
    if not any_verified:
        print("NO_VERIFIED_RULES: no verified/reported record covers this action",
              file=sys.stderr)
    print("allow: no blocking gate covers this action")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
