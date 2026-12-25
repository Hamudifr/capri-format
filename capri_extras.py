"""Optional authoring/audit helpers. Core spec frozen; suggestions never
auto-upgrade evidence, never mutate records."""
import re
from datetime import date, timedelta
import capri_sdk as c

TIME_SENSITIVE = {"t", "d", "f"}  # state, decision, world fact
TEMPORAL = re.compile(r"\b(current|currently|now|today|latest|temporary|until|deadline|version|price|status)\b", re.I)
RULEISH = re.compile(r"\b(never|must|always|only|approval|required)\b", re.I)
DOWN = {"verified": "reported", "reported": "inferred", "inferred": "unverified",
        "unverified": "waived", "waived": "failed", "failed": "failed"}

def _as_date(today):
    if today is None: return date.today()
    if isinstance(today,date): return today
    return date.fromisoformat(str(today))  # raises on garbage, never guesses

def suggest(text, today=None):
    """Lint + suggest: missing src=/exp=, kind/expiry candidates.
    Returns proposals only; evidence is never raised."""
    today = _as_date(today)
    out = []
    for r in c.parse(text):
        if r.get("ev") == "verified" and not r.get("src"):
            out.append({"id": r["id"], "code": "missing-src",
                        "suggest": "add src= pointer or downgrade ev="})
        if "exp" not in r and (r["kind"] in TIME_SENSITIVE or TEMPORAL.search(r["body"])):
            out.append({"id": r["id"], "code": "missing-exp",
                        "suggest": f"consider exp={(today + timedelta(days=90)).isoformat()}"})
        if r["kind"] == "f" and RULEISH.search(r["body"]):
            out.append({"id": r["id"], "code": "kind-candidate",
                        "suggest": "reads like a rule (r) or gate (g), not a fact (f)"})
        if not r.get("triggers"):
            out.append({"id": r["id"], "code": "missing-triggers",
                        "suggest": "add !triggers so task-start audit can surface it"})
    return out

def audit(text, task, today=None, top=5):
    """Task-start audit: gate-first slice, expired/failed report,
    contradiction candidates, explicit abstention. Read-only."""
    today_d = _as_date(today); today = today_d.isoformat()
    recs = c.parse(text)
    hits = c.explain(recs, task, top=top, today=today)
    by_id = {r["id"]: r for r in recs}
    expired = [r["id"] for r in recs
               if r.get("exp") and c._valid_date(r["exp"]) and r["exp"] < today]
    failed = [r["id"] for r in recs if r.get("ev") == "failed"]
    # "verified" means evidence stage, not a confidence number: an inferred
    # or waived record with conf=1.0 must not flip the audit status to OK.
    verified = [h for h in hits
                if by_id.get(h["id"], {}).get("ev") in ("verified", "reported")]
    return {"task": task, "hits": hits, "expired": expired, "failed": failed,
            "contradictions": c.contradictions(recs),
            "suggestions": suggest(text, today=today_d),
            "status": "OK" if verified else "NO_VERIFIED_RULES"}

def regret_downgrade(rec, outcome):
    """Evidence moves down on bad outcome, never up. Returns proposal."""
    if outcome not in ("success", "failure", "regret", "wrong"):
        raise ValueError(f"unknown outcome {outcome!r} (success|failure|regret|wrong)")
    cur = rec.get("ev", "unverified")
    if cur not in DOWN:
        raise ValueError(f"unknown evidence {cur!r}")
    if outcome == "success":
        return {"id": rec["id"], "ev": cur, "change": "none"}
    return {"id": rec["id"], "ev": DOWN.get(cur, "unverified"),
            "change": f"{cur}->{DOWN.get(cur, 'unverified')} (regret: {outcome})"}

if __name__ == "__main__":
    import json, sys
    cmd = sys.argv[1] if len(sys.argv) > 1 else "suggest"
    text = open(sys.argv[2], encoding="utf-8").read()
    print(json.dumps(suggest(text) if cmd == "suggest" else audit(text, " ".join(sys.argv[3:])),
                     indent=1, default=str))
