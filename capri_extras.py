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
    # Same contract as core: None | date | datetime | 'YYYY-MM-DD',
    # anything else raises ValueError (never guesses, never crashes
    # with a type-comparison error downstream).
    return date.fromisoformat(c._today_str(today))

def _errors(text, today_d):
    """Parse+semantic errors, expired excluded (audit/suggest report
    expiry separately; it does not make the file malformed)."""
    return [e for e in c.validate(text, today=today_d)
            if not e.startswith("expired ")]

def _suggest_recs(recs, today):
    out = []
    for r in recs:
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

def suggest(text, today=None):
    """Lint + suggest: missing src=/exp=, kind/expiry candidates.
    Returns proposals only; evidence is never raised. Garbage,
    duplicate-id or otherwise semantically invalid input raises
    ValueError instead of silently suggesting on a misread file."""
    today = _as_date(today)
    errs = _errors(text, today)
    if errs:
        raise ValueError("invalid capri: " + "; ".join(errs))
    return _suggest_recs(c.parse(text), today)

def audit(text, task, today=None, top=5):
    """Task-start audit: gate-first slice, expired/failed report,
    contradiction candidates, explicit abstention. Read-only.
    Invalid input (garbage lines, duplicate ids, bad metadata) gets
    status INVALID with errors listed and no hits: an audit must
    never report OK on a file it misread."""
    if not isinstance(task, str) or not task.strip():
        raise ValueError("task must be a non-empty string")
    c._check_text(task, "task")
    today_d = _as_date(today); today = today_d.isoformat()
    errs = _errors(text, today_d)
    try:
        recs = c.parse(text)
    except ValueError:
        recs = []
    expired = list(dict.fromkeys(
        r["id"] for r in recs
        if r.get("exp") and c._valid_date(r["exp"]) and r["exp"] < today))
    failed = list(dict.fromkeys(r["id"] for r in recs if r.get("ev") == "failed"))
    if errs:
        return {"task": task, "hits": [], "expired": expired, "failed": failed,
                "contradictions": [], "suggestions": [], "errors": errs,
                "status": "INVALID"}
    hits = c.explain(recs, task, top=top, today=today)
    by_id = {r["id"]: r for r in recs}
    # "verified" means evidence stage, not a confidence number: an inferred
    # or waived record with conf=1.0 must not flip the audit status to OK.
    verified = [h for h in hits
                if by_id.get(h["id"], {}).get("ev") in ("verified", "reported")]
    return {"task": task, "hits": hits, "expired": expired, "failed": failed,
            "contradictions": c.contradictions(recs),
            "suggestions": _suggest_recs(recs, today_d), "errors": [],
            "status": "OK" if verified else "NO_VERIFIED_RULES"}

def regret_downgrade(rec, outcome):
    """Evidence moves down on bad outcome, never up. Returns proposal."""
    if not isinstance(rec, dict):
        raise TypeError("rec must be a dict")
    if outcome not in ("success", "failure", "regret", "wrong"):
        raise ValueError(f"unknown outcome {outcome!r} (success|failure|regret|wrong)")
    rid = rec.get("id")
    if rid is None or (isinstance(rid, str) and not rid.strip()):
        raise ValueError("rec id is required")
    cur = rec.get("ev", "unverified")
    if cur not in DOWN:
        raise ValueError(f"unknown evidence {cur!r}")
    if outcome == "success":
        return {"id": rid, "ev": cur, "change": "none"}
    return {"id": rid, "ev": DOWN[cur],
            "change": f"{cur}->{DOWN[cur]} (regret: {outcome})"}

if __name__ == "__main__":
    import json, sys
    cmd = sys.argv[1] if len(sys.argv) > 1 else "suggest"
    text = open(sys.argv[2], encoding="utf-8").read()
    print(json.dumps(suggest(text) if cmd == "suggest" else audit(text, " ".join(sys.argv[3:])),
                     indent=1, default=str))
