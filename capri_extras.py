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
                "delivered": c.delivered([], whole_text=text),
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
            "delivered": c.delivered(
                [by_id[h["id"]] for h in hits if h["id"] in by_id],
                whole_text=text),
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

# ------------------------------------------------------------- authoring
# `capri new` fill: one body in, one valid record line out. The author
# makes ONE decision (accept or edit the draft) instead of five-plus
# (id/kind/ev/exp/src/triggers). Suggest-never-upgrade is structural:
# ev is always unverified, src is never invented, exp is only ever a
# proposal -- raising evidence stays a human act with a real source.
_KIND_CUES = [
    ("q", re.compile(r"(\?\s*$|^(how|what|why|when|where|should we)\b)", re.I)),
    ("g", re.compile(r"\b(never|must not|do not|don't|forbidden|without approval|approval required|blocked unless)\b", re.I)),
    ("d", re.compile(r"\b(decided|decision:|we chose|chosen:|adopted)\b", re.I)),
    ("s", re.compile(r"^(skill|procedure|how to)\b|\bsteps:", re.I)),
    ("p", re.compile(r"^(see\s|pointer\b|docs?:)", re.I)),
    ("t", re.compile(r"\b(current|currently|status|temporary|as of|today|version \d)\b", re.I)),
    ("r", re.compile(r"\b(must|always|only|required|should)\b", re.I)),
]
_STOP = set("the a an and or of to in is are for on with as by at from this that it be "
            "never must always only should will when then than into over under without "
            "current currently today version status decision decided".split())

def _draft_triggers(body):
    out, seen = [], set()
    for w in re.findall(r"[A-Za-z][A-Za-z0-9-]{3,}", body):
        # underscore splits query terms, so capri_sdk can never match as
        # one trigger; _trigger_ok is core's own gate (stopwords incl.)
        k = c._norm(w)
        if k in _STOP or k in seen or not c._trigger_ok(w):
            continue
        seen.add(k); out.append(w.lower())
        if len(out) == 3:
            break
    return out

def draft(body, existing_text=None, today=None):
    """Draft one capri/1 record from a plain sentence. Returns
    {line,id,kind,ev,triggers,proposals,decisions:1}. Kind/triggers are
    lexical suggestions to accept or edit; ev=unverified always."""
    if not isinstance(body, str) or not body.strip():
        raise ValueError("body must be a non-empty string")
    c._check_text(body, "body")
    body = " ".join(body.split())
    today = _as_date(today)
    used, nxt = set(), 1
    if existing_text:
        errs = _errors(existing_text, today)
        if errs:
            raise ValueError("invalid existing capri: " + "; ".join(errs))
        for r in c.parse(existing_text):
            used.add(r["id"])
            if r["id"].isdigit():
                nxt = max(nxt, int(r["id"]) + 1)
    while str(nxt) in used:
        nxt += 1
    kind = next((k for k, pat in _KIND_CUES if pat.search(body)), "f")
    trig = _draft_triggers(body)
    line = f"@{nxt} {kind} ev=unverified" + (f" !{','.join(trig)}" if trig else "") + f" {body}"
    errs = c.validate("#capri/1\n" + line + "\n", today=today)
    parsed = c.parse(line + "\n") if not errs else []
    if errs or not parsed or parsed[0]["body"] != body:
        raise ValueError("body cannot be drafted verbatim (metadata-like or "
                         "secret-bearing text?): " + "; ".join(errs or ["body altered by parse"]))
    proposals = ["ev=unverified: add src= and raise ev= yourself only with a real source"]
    if kind in TIME_SENSITIVE or TEMPORAL.search(body):
        proposals.append(f"consider exp={(today + timedelta(days=90)).isoformat()} (not inserted)")
    if not trig:
        proposals.append("no triggers inferred: add !triggers so audit can surface it")
    return {"line": line, "id": str(nxt), "kind": kind, "ev": "unverified",
            "triggers": trig, "proposals": proposals, "decisions": 1}

# ------------------------------------------------- regret / outcome log
# regret_downgrade() was unreachable: no CLI, no log, no apply path.
# The log is a JSONL sidecar, NOT a capri/1 field (spec frozen).
OUTCOMES = ("success", "failure", "regret", "wrong")

def apply_regret(text, rec_id, outcome, today=None):
    """Pure text transform: downgrade one record's ev= in place.
    Returns (new_text, proposal). Success/floor = text unchanged.
    Refuses invalid input, unknown/duplicate id; verbatim untouched."""
    today = _as_date(today)
    errs = _errors(text, today)
    if errs:
        raise ValueError("invalid capri: " + "; ".join(errs))
    recs = [r for r in c.parse(text) if r["id"] == str(rec_id)]
    if len(recs) != 1:
        raise ValueError(f"record id {rec_id!r}: found {len(recs)}, want exactly 1")
    prop = regret_downgrade(recs[0], outcome)
    if prop["change"] == "none" or prop["ev"] == recs[0].get("ev", "unverified"):
        return text, prop
    lines, in_verb, done = text.splitlines(keepends=True), False, False
    for i, ln in enumerate(lines):
        s = ln.strip()
        if s == "===verbatim===": in_verb = True; continue
        if s == "===end===": in_verb = False; continue
        if in_verb or done:
            continue
        m = re.match(rf"^(@{re.escape(str(rec_id))}\s+[a-z])(\s+.*?)(\r?\n)?$", ln)
        if not m:
            continue
        toks = m.group(2).strip().split(" ")
        j = 0
        while j < len(toks) and (c.META.match(toks[j]) or c.TRIG.match(toks[j])):
            if toks[j].startswith("ev="):
                toks[j] = f"ev={prop['ev']}"; break
            j += 1
        else:
            toks.insert(0, f"ev={prop['ev']}")
        lines[i] = m.group(1) + " " + " ".join(toks) + (m.group(3) or "\n")
        done = True
    if not done:
        raise ValueError(f"record id {rec_id!r} line not found outside verbatim")
    new = "".join(lines)
    errs = _errors(new, today)
    if errs:
        raise ValueError("downgrade would invalidate file: " + "; ".join(errs))
    return new, prop

def log_outcome(path, rec_id, outcome, ev_before, ev_after, applied,
                note="", today=None):
    """Append one outcome to a JSONL sidecar log. Fail-closed on bad
    outcome/note/secret-bearing text; never writes into the .capri."""
    import json, os
    if outcome not in OUTCOMES:
        raise ValueError(f"unknown outcome {outcome!r} ({'|'.join(OUTCOMES)})")
    note = " ".join(str(note).split())
    if len(note) > 500:
        raise ValueError("note too long (max 500 chars)")
    if c._secret_kinds(note):
        raise ValueError("note looks secret-bearing; refusing to log it")
    entry = {"v": 1, "date": _as_date(today).isoformat(), "id": str(rec_id),
             "outcome": outcome, "ev_before": ev_before,
             "ev_after": ev_after, "applied": bool(applied), "note": note}
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return entry

def outcome_summary(path):
    """Counts over a JSONL outcome log; malformed line = hard error
    with line number, never silently skipped."""
    import json
    total, by_outcome, bad_ids = 0, {}, {}
    with open(path, encoding="utf-8") as fh:
        for n, ln in enumerate(fh, 1):
            if not ln.strip():
                continue
            try:
                e = json.loads(ln)
                assert e["outcome"] in OUTCOMES and e["id"]
            except Exception:
                raise ValueError(f"{path}:{n}: malformed outcome log line")
            total += 1
            by_outcome[e["outcome"]] = by_outcome.get(e["outcome"], 0) + 1
            if e["outcome"] != "success":
                bad_ids[e["id"]] = bad_ids.get(e["id"], 0) + 1
    return {"total": total, "by_outcome": by_outcome,
            "records_with_bad_outcomes": bad_ids}

def _atomic_write(path, text):
    import os, tempfile
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(path)),
                               prefix=".capri-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp, path)
    except BaseException:
        try: os.unlink(tmp)
        except OSError: pass
        raise

def main(argv=None):
    import json, os, sys
    args = list(sys.argv[1:] if argv is None else argv)
    usage = ("usage: capri_extras.py new [--file F] [--append] [--json] BODY... | "
             "suggest FILE | audit FILE TASK... | "
             "regret FILE ID OUTCOME [--apply] [--log PATH] [--note TEXT] | outcomes LOG")
    try:
        if not args:
            print(usage, file=sys.stderr); return 2
        cmd, rest = args[0], args[1:]
        if cmd == "new":
            path = rest[rest.index("--file") + 1] if "--file" in rest else None
            words, skip = [], set()
            for i, a in enumerate(rest):
                if a == "--file": skip.add(i + 1); continue
                if i in skip or a in ("--append", "--json"): continue
                words.append(a)
            existing = open(path, encoding="utf-8").read() if path and os.path.exists(path) else None
            d = draft(" ".join(words), existing_text=existing)
            if "--append" in rest:
                if not path:
                    print("error: --append needs --file", file=sys.stderr); return 2
                base = existing if existing is not None else "#capri/1\n"
                _atomic_write(path, base.rstrip("\n") + "\n" + d["line"] + "\n")
            if "--json" in rest:
                print(json.dumps(d, indent=1))
            else:
                print(d["line"])
                for p in d["proposals"]:
                    print(f"# suggest: {p}", file=sys.stderr)
        elif cmd == "suggest":
            print(json.dumps(suggest(open(rest[0], encoding="utf-8").read()), indent=1))
        elif cmd == "audit":
            print(json.dumps(audit(open(rest[0], encoding="utf-8").read(),
                                   " ".join(rest[1:])), indent=1, default=str))
        elif cmd == "regret":
            path, rec_id, outcome = rest[0], rest[1], rest[2]
            text = open(path, encoding="utf-8").read()
            new, prop = apply_regret(text, rec_id, outcome)
            applied = "--apply" in rest and new != text
            if applied:
                _atomic_write(path, new)
            if "--log" in rest:
                before = next(r.get("ev", "unverified") for r in c.parse(text)
                              if r["id"] == str(rec_id))
                note = rest[rest.index("--note") + 1] if "--note" in rest else ""
                log_outcome(rest[rest.index("--log") + 1], rec_id, outcome,
                            before, prop["ev"], applied, note=note)
            print(json.dumps({**prop, "applied": applied}, indent=1))
        elif cmd == "outcomes":
            print(json.dumps(outcome_summary(rest[0]), indent=1))
        else:
            print(usage, file=sys.stderr); return 2
    except (IndexError, ValueError, OSError) as e:
        print(f"error: {e}", file=sys.stderr); return 2
    return 0

if __name__ == "__main__":
    import sys
    sys.exit(main())
