#!/usr/bin/env python3
"""Real-repo benchmark: convert a real AGENTS.md-style file to .capri and
measure slice size vs whole-file loading on fixed generic queries.
Usage: python3 benchmarks/real_repo.py path/to/AGENTS.md
Prints aggregate numbers only; never prints file content."""
import json, sys, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))
import capri_sdk as sdk
QUERIES = ["merge checks green", "permission approval external", "memory search before",
           "license copy code", "delete archive backup", "test verify evidence"]
def main(path):
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    cap = sdk.from_md(text, Path(path).name)
    recs = sdk.parse(cap)
    rows = []
    for q in QUERIES:
        t0 = time.perf_counter()
        hits = sdk.query(recs, q, top=3)
        ms = (time.perf_counter() - t0) * 1000
        rows.append({"q": q, "hits": len(hits),
                     "slice_chars": sum(len(h["body"]) for h in hits),
                     "ms": round(ms, 3)})
    out = {"source_bytes": len(text.encode()), "records": len(recs),
           "capri_bytes": len(cap.encode()),
           "whole_file_chars_per_query": len(text),
           "mean_slice_chars": round(sum(r["slice_chars"] for r in rows) / len(rows), 1),
           "queries_with_hits": sum(1 for r in rows if r["hits"]),
           "queries": len(rows), "rows": rows}
    print(json.dumps(out, indent=1))
    return out
if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "AGENTS.md")
