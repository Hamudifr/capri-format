# .capri/1 — core knowledge format for AI agents

Typed, evidence-labelled, expiring, trigger-indexed records an agent can
query in slices. Records can be generated from existing documents or
authored directly by agents.

## Record
`@<id> <kind> [ev=<evidence>] [exp=<YYYY-MM-DD>] [src=<pointer>] [!trig,trig] body`
- kind: r rule · g gate · s skill · t state · p pointer · f fact · d decision · q question
- evidence: verified · reported · inferred · unverified · waived · failed (never upgrade silently)
- exp: after this date the record is stale; validators flag it, agents re-verify
- src: provenance pointer (file:line, URL, message id) — claims without src are unverified
- !triggers: surfacing keywords; task-start audit matches these before work
- body: one claim/rule per record. One record = one retrievable unit.

## Verbatim block
`===verbatim===` … `===end===` preserves source byte-exact for round-trip.

## Conformance
- L1 parse: records + verbatim readable
- L2 validate: unique ids, known kind/evidence, expiry format, non-empty body
- L3 query: BM25/triggers return top-k slices; expired records excluded or flagged

## Capabilities (measured, see BENCHMARK)
Small retrieval slices, fast query, schema validation, and
evidence/expiry/triggers machine-readable.

## Honest limits
Authoring takes care: evidence and expiry labels are authored, not inferred;
network effect — a format is core only when runtimes adopt it; YAML converter
covers flat subset only; evidence labels only as honest as authors.
