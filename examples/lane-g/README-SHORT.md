# .capri — knowledge, in slices an AI can use

Typed, evidence-labelled, expiring, trigger-indexed records an agent
queries in small slices instead of re-reading whole files. MIT,
stdlib-only Python, no dependencies.

> Short-form draft (lane G). The canonical README is `README.md`
> (572 lines, dual-maintained with `README.capri`); this file is a
> proposal for a short front page, not a replacement. Adopting it
> means the long form moves to docs and check_docs is updated in the
> same change — integrator decision.

## Format

```text
@1 g ev=verified src=rules !email,approval Never send email without approval
@2 f ev=reported exp=2027-01-01 !release Tag only after CI is green
```

Kinds: `g` gate, `r` rule, `s` skill, `t` state, `p` pointer,
`f` fact, `d` decision, `q` question. Evidence: `verified`,
`reported`, `inferred`, `unverified`, `waived`, `failed` — an author
assertion, never a security boundary. Expired/failed records are
excluded from query by default; superseded ones hide behind their
replacement.

## Use

```bash
python3 capri_sdk.py validate FILE.capri        # schema check
python3 capri_sdk.py query FILE.capri email approval
python3 capri_sdk.py convert AGENTS.md > agents.capri
python3 mcp_server.py                           # MCP: query/validate/get/propose
python3 tooling/capri_lane_g.py lint FILE.capri # + secrets/duplicates, with why
```

Install from a pinned tag with its release checksum (see
`SECURITY.md`); never pipe mutable `main` into a shell.

## Honest limits

Eval proof so far is synthetic/simulated; a metadata-Markdown arm
ties .capri on accuracy in our own harness — the proven win is the
expiry/supersession/evidence mechanism, not magic retrieval.
Real-model and outside-user proof is still owed. Python is the
supported surface; other language ports are frozen references.
