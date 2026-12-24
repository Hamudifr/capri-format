# .capri — a knowledge format for AI agents

`.capri` stores agent knowledge as typed, evidence-labelled, expiring,
trigger-indexed records that an agent can query in small slices.

```text
@1 g ev=verified !email,send,approval Never send email without explicit approval
@2 r ev=verified !memory,history,recall Search memory before answering history questions
@3 s ev=verified !optimize,stop,ceiling Enough-ceiling: baseline, marginal gain, stop at noise
```

## Capabilities

- One record = one retrievable unit: kind, evidence level, expiry,
  provenance pointer and surfacing triggers are machine-readable.
- Query returns top-k slices (BM25 + triggers), so agents load the few
  records a task needs.
- Schema validation: unique ids, known kind/evidence, expiry format,
  non-empty body. Expired records are flagged for re-verification.
- Verbatim block preserves source text byte-exact for round-trip.
- Single-file, stdlib-only SDK: parse / validate / query / convert
  between common text formats and .capri.
- Measured on a real agent knowledge base: recall 37/40 on a 40-query set,
  26/28 on hard queries (typos, paraphrase, compounds), query 0.26 ms,
  small retrieval slices. See [BENCHMARK.md](BENCHMARK.md).

## Contents

- [CAPABILITIES.md](CAPABILITIES.md) — casual tour, each capability demoed
- [USAGE.md](USAGE.md) — SDK guide and record anatomy
- [SPEC.md](SPEC.md) — record grammar, evidence levels, conformance L1–L3
- [capri_sdk.py](capri_sdk.py) — the SDK
- [BENCHMARK.md](BENCHMARK.md) — measured numbers with denominators
- [benchmarks/](benchmarks/) — reproducible mini-benchmark
- [ADOPTION.md](ADOPTION.md) — how a runtime adopts .capri in layers
- [examples/](examples/) — agent core, skill, memory, rules, project records
- [demos/](demos/) — runnable demos: query, validate, expiry, convert
- [FAQ.md](FAQ.md) — common questions
- [docs/index.html](docs/index.html) — project site

## Quick start

```bash
python3 capri_sdk.py selftest
```

## License

All rights reserved — no license is granted to use, copy, modify, or distribute. See [LICENSE](LICENSE).
