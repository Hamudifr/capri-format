"""Reproducible mini-benchmark: build a synthetic knowledge base, query it.

Run: python3 benchmarks/bench.py
Prints recall on labelled queries, slice size and query time.
"""
import os, sys, time, random
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from capri_sdk import parse, query, validate

random.seed(7)
topics = ["email approval", "backup restore", "skill triggers", "stop optimizing",
          "secret handling", "benchmark proof", "memory expiry", "release checklist",
          "query slices", "evidence labels"]
lines, labelled = [], []
for i, t in enumerate(topics * 10):
    lines.append(f"@{i+1} f ev=verified !{t.replace(' ', ',')} Record about {t} number {i}")
for j, t in enumerate(topics):
    labelled.append((f"what about {t}", j + 1))
text = "\n".join(lines) + "\n"
recs = parse(text)
assert validate(text) == [], validate(text)
t0 = time.perf_counter()
hits = sum(1 for q, want in labelled
           if any(int(r["id"]) % 10 == want % 10 for r in query(recs, q, top=3)))
dt = (time.perf_counter() - t0) / len(labelled) * 1000
slice_chars = sum(len(r["body"]) for q, _ in labelled for r in query(recs, q, top=3)) / len(labelled)
print(f"records={len(recs)} queries={len(labelled)} recall@3={hits}/{len(labelled)}")
print(f"avg returned body chars per query={slice_chars:.0f} (file is {len(text)} chars)")
print(f"avg query time={dt:.2f} ms")
