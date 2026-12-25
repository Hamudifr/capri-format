# Performance — measured, local, reproducible (lane G, 2026-12-25)

Synthetic corpus: 5,000 records, query `alpha guidance`, top=5,
median of 20 runs on the staging VM (shared CPU — treat absolute
numbers as order-of-magnitude, ratios as the signal). Reproduce with
the snippet in `tests/test_lane_g.py` style; numbers below are from
an actual run, not estimates.

| Path | Median |
|---|---|
| `query(records, ...)` single-shot scan | 310 ms |
| `query(index(records), ...)` | 9.4 ms |
| `QueryCache` hit (tooling/capri_lane_g.py) | 0.003 ms |

- Index build memory (tracemalloc, 5,000 records): ~4.6 MiB current,
  ~4.7 MiB peak. Budget rule: build an `Index` once per record set
  and reuse it; add `QueryCache(max_entries=N)` only when queries
  repeat — its `stats()` reports the real hit rate, and a cache with
  a low hit rate is memory spent for nothing.
- Char `budget=` is enforced by the core ranker (oversize records are
  skipped, smaller later hits still fill the slice — pinned in
  lane-G tests).
- Converter size, README.md (24,338 chars): core `from_md` 28,821
  chars (1.184x, byte-exact verbatim kept) vs lane-G stripped
  converter 23,211 chars (0.954x, 167 records, lossy: no verbatim,
  link URLs dropped). Smaller is not free; pick per use.
- Not published anywhere: no PyPI/npm release, no public post
  (standing boundary). "Publish" here = these numbers in-tree.
