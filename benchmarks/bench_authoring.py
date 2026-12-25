#!/usr/bin/env python3
"""Authoring-friction bench: decisions/record before vs after `capri new`
(capri_extras.draft), plus draft kind-inference accuracy against the
author-labelled kinds already in this repo's .capri corpus.

Before: tooling/capri.py `add` requires --id --kind BODY and leaves
--ev/--exp/--src/--trigger for the author to decide (6 decisions);
the canonical capri_sdk CLI had no authoring command at all.
After: draft(body) -> accept/edit = 1 decision; ev/src/exp are never
auto-raised/invented/inserted. Kind accuracy is a suggestion-quality
measure only -- a wrong kind costs an edit, not correctness, because
ev stays unverified until a human adds a source.
"""
import glob, json, os, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import capri_sdk as c
import capri_extras as x

BEFORE = ["id", "kind", "ev", "exp", "src", "triggers"]

def main():
    recs = []
    for f in sorted(glob.glob("examples/*.capri") + glob.glob("*.capri")):
        try:
            recs += c.parse(open(f, encoding="utf-8").read())
        except Exception:
            pass
    ok = valid = trig = nonf = nonf_ok = 0
    t0 = time.perf_counter()
    for r in recs:
        d = x.draft(r["body"], today="2026-12-25")
        ok += d["kind"] == r["kind"]
        valid += not c.validate("#capri/1\n" + d["line"], today="2026-12-25")
        trig += bool(d["triggers"])
        if r["kind"] != "f":
            nonf += 1
            nonf_ok += d["kind"] == r["kind"]
    ms = (time.perf_counter() - t0) / max(len(recs), 1) * 1000
    print(json.dumps({
        "decisions_before": len(BEFORE), "before_fields": BEFORE,
        "decisions_after": 1, "after": "accept-or-edit draft",
        "corpus_records": len(recs),
        "kind_accuracy": round(ok / len(recs), 3) if recs else None,
        "kind_accuracy_non_fact": round(nonf_ok / nonf, 3) if nonf else None,
        "non_fact_records": nonf,
        "draft_line_valid_rate": round(valid / len(recs), 3) if recs else None,
        "triggers_inferred_rate": round(trig / len(recs), 3) if recs else None,
        "ms_per_draft": round(ms, 3),
        "note": "corpus is author-labelled, f-heavy; suggestion quality, "
                "not correctness (ev never auto-raised)",
    }, indent=1))

if __name__ == "__main__":
    main()
