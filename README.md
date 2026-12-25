<div align="center">

<img src="assets/hero.svg" alt=".capri — knowledge, in slices an AI can use" width="100%">

**A knowledge format for AI agents.** Typed, evidence-labelled, expiring,
trigger-indexed records an agent can query in small slices.

[![MIT License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![CI](https://github.com/Hamudifr/capri-format/actions/workflows/ci.yml/badge.svg)](https://github.com/Hamudifr/capri-format/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Hamudifr/capri-format)](https://github.com/Hamudifr/capri-format/releases)

**Install (one command, no dependencies):**

```bash
curl -fsSL https://raw.githubusercontent.com/Hamudifr/capri-format/v0.1.1/install.sh | sh
# pinned to the v0.1.1 tag (never mutable main); CAPRI_SHA256=<hex> verifies
# or: pip install git+https://github.com/Hamudifr/capri-format@v0.1.1
```

**MCP quickstart** — three tools only (`capri_query`, `capri_validate`,
`capri_propose`); no match abstains instead of guessing:

```bash
python3 mcp_server.py   # stdio JSON-RPC; capri_query takes a workspace-scoped path (preferred) or inline text, returns MCP content blocks
```

Copy-paste client config (replace `/path/to/capri-format` with your clone):

<details>
<summary><b>Claude Desktop</b> — <code>claude_desktop_config.json</code></summary>

```json
{"mcpServers": {"capri": {"command": "python3",
  "args": ["/path/to/capri-format/mcp_server.py"]}}}
```

</details>

<details>
<summary><b>Claude Code</b> — <code>.mcp.json</code> in your project</summary>

```json
{"mcpServers": {"capri": {"command": "python3",
  "args": ["/path/to/capri-format/mcp_server.py"]}}}
```

</details>

<details>
<summary><b>Cursor</b> — <code>.cursor/mcp.json</code> in your project</summary>

```json
{"mcpServers": {"capri": {"command": "python3",
  "args": ["/path/to/capri-format/mcp_server.py"]}}}
```

</details>

<img src="assets/demo.gif" alt="Terminal demo: gate-first query slice, validate catching an expired record, MCP query abstaining on no match" width="100%">


**SDKs:**

| Language | Path | Status |
|---|---|---|
| Python | `capri_sdk.py`, `sdk/python/` | selftest PASS, 17/17 runtime tests |
| TypeScript | `sdk/ts/` | 8/8 tests pass |
| Go | `sdk/go/` | 7 tests declared; compile/test evidence from CI (`go vet` + `go test`) |
| Rust | `sdk/rust/` | 8 tests declared; compile/test evidence from CI (`cargo test`) |

[What it is](#what-it-is) · [Try it](#try-it) · [Anatomy](#anatomy-of-a-record) ·
[Grammar](#grammar) · [Capabilities](#capabilities) · [SDK](#sdk) ·
[Examples & demos](#examples-and-demos) · [Measured](#measured) ·
[Adoption](#adoption) · [FAQ](#faq) · [Limits](#honest-limits) · [License](#license)

</div>

> This is the one explanatory page. Everything else in the repository is
> stored as `.capri` records — including a canonical copy of this readme
> ([README.capri](README.capri)).

## What it is

`.capri` stores agent knowledge as small typed records instead of whole
documents. Each record is one retrievable unit — a rule, a fact, a
decision, a skill fragment — carrying its kind, how well-supported it
is, when it goes stale, where it came from, and the words that should
surface it. An agent asks a question and gets back the few records the
task needs, not the whole knowledge base.

```text
@1 g ev=verified !email,send,approval Never send email without explicit approval
@2 r ev=verified !memory,history,recall Search memory before answering history questions
@3 s ev=verified !optimize,stop,ceiling Enough-ceiling: baseline, marginal gain, stop at noise
```

Records can be generated from existing documents or authored directly
by agents. A verbatim block inside the file preserves source text
byte-exact when round-trip fidelity matters.

## Try it

<details>
<summary><b>▶ Run the selftest</b> (one command, no dependencies)</summary>

```bash
python3 capri_sdk.py selftest
# selftest PASS
```

</details>

<details>
<summary><b>▶ Query a file for a slice</b></summary>

```bash
python3 capri_sdk.py query examples/rules.capri can I send email
```

Returns the matching records only — the rest of the file stays unloaded.

</details>

<details>
<summary><b>▶ Validate a file</b></summary>

```bash
python3 capri_sdk.py validate examples/skill.capri
# valid
```

Planted schema errors (duplicate ids, unknown evidence, bad expiry) are
caught and named line by line.

</details>

<details>
<summary><b>▶ Convert existing notes into records</b></summary>

```bash
python3 capri_sdk.py convert notes.md
```

Common note formats convert into records; records convert back out to
JSON. Demo: `python3 demos/demo_convert.py`.

</details>

> **Live demo:** open [docs/index.html](docs/index.html) — the records
> drift like shards and notice your pointer. Catch a slice with a query,
> time-travel until records expire, tap one to see its anatomy, plant an
> error and watch validation glitch-block it.

<img src="assets/anatomy.svg" alt="Anatomy of a record — id, kind, evidence, expiry, source, triggers and body light up in turn" width="100%">

<img src="assets/lifecycle.svg" alt="A record is born with evidence, surfaces on trigger, then expires instead of going silently stale" width="100%">

## Anatomy of a record

```text
@3 s ev=verified exp=2027-01-23 !optimize,stop,ceiling Enough-ceiling: stop at noise
│  │ │           │               │                        └─ body: the knowledge itself
│  │ │           │               └─ triggers: when this record should surface
│  │ │           └─ expiry: re-verify after this date
│  │ └─ evidence: how well-supported this claim is
│  └─ kind: what sort of knowledge this is
└─ id: stable handle for citation and updates
```

## Grammar

```text
@<id> <kind> [ev=<evidence>] [exp=<YYYY-MM-DD>] [src=<pointer>] [!trig,trig] body
```

| Field | Meaning |
|---|---|
| `id` | Unique inside the file; stable handle for citation and updates |
| `kind` | `r` rule · `g` gate · `s` skill · `t` state · `p` pointer · `f` fact · `d` decision · `q` question |
| `ev=` | Evidence: `verified` · `reported` · `inferred` · `unverified` · `waived` · `failed` — never upgraded silently |
| `exp=` | After this date the record is stale; validators flag it, agents re-verify |
| `src=` | Provenance pointer (file:line, URL, message id) — claims without `src` are unverified |
| `!triggers` | Surfacing keywords; a task-start audit matches these before work begins (`!-` clears inherited triggers, `!email,-spam` suppresses on spam) |
| `conf=` | Optional explicit confidence 0..1 (default: from evidence stage) |
| `scope=` | Optional scope name; unscoped records are global |
| `supersedes=` | Optional id(s) this record retires (authorized superseders only: verified/reported, same-kind for gates/rules) |
| `rev=` | Optional review-by date |
| `tier=` | Optional `hot`/`warm`/`cold` retrieval tier |
| `cost=` | Optional relative retrieval cost |
| `trust=` | Legacy dual alias: numeric → `conf=`, keyword (`system`/`repo`/`user`/`external`) → trust tier; external records cannot retire others |
| `body` | One claim or rule per record. One record = one retrievable unit. A metadata-like first body token is escaped `\ev=...` so body text can never spoof metadata |

Unknown kinds/evidence are validation errors, never silently accepted.
A `#capri/1` header may carry defaults (`ev= exp= src= conf= scope=
tier= cost= rev=`) applied to records that omit them.

**Verbatim block:** `===verbatim===` … `===end===` preserves source
text byte-exact for round-trip.

**Conformance levels:**

- **L1 parse** — records + verbatim block readable
- **L2 validate** — unique ids, known kind/evidence, expiry format, non-empty body
- **L3 query** — BM25/triggers return top-k slices; expired records excluded or flagged

Full spec: [SPEC.capri](SPEC.capri).

## Capabilities

<details>
<summary><b>Ask, get a slice</b></summary>

Knowledge is stored as small typed records. A query returns the few
records a task needs, with kind and evidence level attached.
Demo: `python3 demos/demo_query.py`

</details>

<details>
<summary><b>Records that know how sure they are</b></summary>

Each record carries an evidence label — `verified`, `reported`,
`inferred`, `unverified` — so an agent can tell a checked fact from a
guess at read time, not by vibes.
Example: [examples/memory.capri](examples/memory.capri)

</details>

<details>
<summary><b>Memory that expires on purpose</b></summary>

Records can carry `exp=YYYY-MM-DD`. Past that date validation flags
them for re-verification instead of letting stale facts pose as current.
Demo: `python3 demos/demo_expiry.py`

</details>

<details>
<summary><b>Triggers: the right rule at the right moment</b></summary>

`!email,send,approval` means: surface this record when a task mentions
sending email. Guardrails, skills and preferences all ride the same
mechanism. Example: [examples/rules.capri](examples/rules.capri)

</details>

<details>
<summary><b>Skills as records</b></summary>

A skill is a handful of records: when it applies, its rules, its review
date. An agent audits all skill triggers cheaply, then reads only the
winners in full. Example: [examples/skill.capri](examples/skill.capri)

</details>

<details>
<summary><b>Validation before trust</b></summary>

Unique ids, known kinds, known evidence levels, sane expiry dates,
non-empty bodies — checked mechanically, errors named line by line.
Demo: `python3 demos/demo_validate.py`

</details>

<details>
<summary><b>Bring your notes, keep your notes</b></summary>

The SDK converts common note formats into records and back out to JSON,
and the verbatim block preserves source text byte-exact.
Demo: `python3 demos/demo_convert.py`

</details>

Casual tour with every capability demoed: [CAPABILITIES.capri](CAPABILITIES.capri).

## SDK

`capri_sdk.py` is one stdlib-only Python file. No install step, no
dependencies — copy it anywhere an agent runs.

**Command line:**

```bash
python3 capri_sdk.py selftest                       # sanity check
python3 capri_sdk.py validate examples/rules.capri  # schema check
python3 capri_sdk.py query examples/rules.capri can I send email
python3 capri_sdk.py convert notes.md               # notes -> records
```

**From Python:**

```python
from capri_sdk import parse, query, validate, from_md, to_json

text = open("examples/skill.capri").read()
assert validate(text) == []
recs = parse(text)
for r in query(recs, "when do I stop optimizing", top=2):
    print(r["id"], r["kind"], r["body"])
```

Guide: [USAGE.capri](USAGE.capri).

## Examples and demos

- [examples/agent-core.capri](examples/agent-core.capri) — core rules as records
- [examples/skill.capri](examples/skill.capri) — a skill as records
- [examples/memory.capri](examples/memory.capri) — evidence-labelled memory
- [examples/rules.capri](examples/rules.capri) — trigger-surfaced guardrails
- [examples/project.capri](examples/project.capri) — project state records
- [demos/](demos/) — runnable: query, validate, expiry, convert
  (index: [demos/README.capri](demos/README.capri))
- [benchmarks/](benchmarks/) — reproducible mini-benchmark
  (index: [benchmarks/README.capri](benchmarks/README.capri))

## Measured

On a real agent knowledge base (details and denominators in
[BENCHMARK.capri](BENCHMARK.capri)):

| Metric | Result |
|---|---|
| Recall, 40-query set (20 files) | 37/40 |
| Recall, hard queries (typos, paraphrase, compounds) | 26/28 |
| Query time | 0.26 ms |
| Average retrieval slice | ~410 chars per hit |
| Planted schema errors caught | 5/5 |
| SDK storage vs source text | 1.052× (body stored once) |
| Verbatim round-trip | byte-exact |

Same 50 labelled tasks, retrieval architectures compared head to head
(`benchmarks/bench.py`, synthetic): recall@3 0.60 → 1.00 and MRR
0.413 → 1.000 for the hybrid ranker vs legacy BM25. Note the asymmetry:
the hybrid ranker uses authored triggers/evidence metadata that plain
Markdown lines do not carry — the win is the metadata mechanism, not
the file extension. On the separate 40-question format comparison,
`.capri` top-3 slices averaged 72 body chars at recall@3 1.00
(280-char RAG chunks also reached recall@3 1.00, at 513 chars).
Case-study token cost: 262 with slices vs 880 loading whole files
(author-labelled set, see CASE-STUDY.capri).
Stale-rule catch: expired records are flagged by `validate` and excluded
from queries by default (see `examples/coding-assistant.capri`).
Full before/after: [CASE-STUDY.capri](CASE-STUDY.capri). Synthetic
labelled tasks — real-world changed-outcome proof is still open.

## Adoption

Start in three steps:

1. Drop `capri_sdk.py` next to an existing notes folder (one stdlib file).
2. Convert one real document: `python3 capri_sdk.py convert NOTES.md > notes.capri`
3. Query a slice instead of loading the file:
   `python3 capri_sdk.py query notes.capri email approval`

Authoring help (optional, `capri_extras.py`): `suggest` flags missing
`src=` on verified claims and missing `exp=` on time-sensitive records —
proposals only, evidence never auto-upgrades. `audit` is the task-start
check: gate-first slice, expired/failed report, contradiction candidates,
explicit `NO_VERIFIED_RULES` abstention.

Compact form, measured on this README (2026-12-25): 17,712 chars of
Markdown becomes 20,940 chars of `.capri` (1.182x — storage is *not*
the win; verbatim preservation costs bytes). The win is retrieval:
a 3-record slice for one query is ~205 body chars instead of the
whole file. (The 1.052x SDK-storage figure above is a different
corpus — an agent knowledge base, not this README.)

In layers, each useful on its own:

1. **Generated index** — build `.capri` records from existing documents
   (done at scale: 3,874 files indexed).
2. **SDK vendoring** — one stdlib file; any agent runtime embeds
   parse/validate/query/convert.
3. **Agent-native authoring** — agents write records directly, with
   evidence/expiry labels at birth.
4. **Runtime surfacing** — task-start trigger audit over records, so the
   right rule is present before work begins.
5. **Spec proposal** — publish spec + conformance tests; adoption by
   other runtimes is earned through use.

Detail: [ADOPTION.capri](ADOPTION.capri).

## FAQ

<details>
<summary><b>Who is .capri for?</b></summary>

AI agents and the runtimes around them: anything that stores knowledge
and needs the right slice of it at task time.

</details>

<details>
<summary><b>What goes in a record?</b></summary>

One retrievable unit: a rule, a fact, a decision, a procedure step, a
skill fragment. If two ideas would be retrieved separately, they are
two records.

</details>

<details>
<summary><b>Why evidence labels?</b></summary>

So an agent can weigh a checked fact differently from a guess without
re-reading provenance prose.

</details>

<details>
<summary><b>Why expiry dates?</b></summary>

Knowledge goes stale. An expiry date turns "silently wrong forever"
into "flagged for re-verification on a known day".

</details>

<details>
<summary><b>How does an agent find records?</b></summary>

Triggers plus BM25 over bodies. Query returns top-k slices; the agent
loads those, not the whole base.

</details>

<details>
<summary><b>Is there a license to use this?</b></summary>

Yes — MIT License, copyright Hamudifr. Use, copy, modify and distribute under its terms; see [LICENSE](LICENSE).

</details>

More: [FAQ.capri](FAQ.capri).

## Honest limits

- Authoring takes care: evidence and expiry labels are authored, not inferred.
- Evidence labels are only as honest as their authors; converters never
  auto-label prose as verified.
- Canonical fields across every SDK: `supersedes=`, `conf=0..1`,
  `tier=hot|warm|cold`. Aliases `sup=`, `tier=L1..L4`, and legacy
  `trust=` (numeric `trust=0..1` -> `conf`; keyword
  `trust=system|repo|user|external` -> trust tier — do not author it)
  are accepted and normalized; unknown leading `field=` tokens are
  validation errors, never silently folded into the body. Gates rank
  first by default. Shared fixture: `sdk/conformance.capri`.
- A format becomes core only when runtimes adopt it — that is earned
  through use, not declared.
- The YAML converter covers a flat subset only.
- Two profiles share the extension: canonical **capri/1** (this SDK;
  `g` gate, `s` skill, `t` state, `p` pointer) and the legacy **capri/3**
  generated-index profile parsed by `tooling/` (`g` guidance, `s` state,
  `t` task, `p` procedure). Same letters, different meanings — the SDK
  rejects `#capri/3` headers instead of misreading them, and
  `python3 tooling/capri.py migrate <file>` converts legacy records to
  canonical capri/1 by meaning.

## Repository contents

| Path | What |
|---|---|
| [README.capri](README.capri) | This page, canonical records |
| [SPEC.capri](SPEC.capri) | Record grammar, evidence levels, conformance L1–L3 |
| [CAPABILITIES.capri](CAPABILITIES.capri) | Casual capability tour |
| [USAGE.capri](USAGE.capri) | SDK guide and record anatomy |
| [BENCHMARK.capri](BENCHMARK.capri) | Measured numbers with denominators |
| [ADOPTION.capri](ADOPTION.capri) | Layered adoption path |
| [FAQ.capri](FAQ.capri) | Common questions |
| [capri_sdk.py](capri_sdk.py) | Single-file stdlib SDK |
| [examples/](examples/) | Agent core, skill, memory, rules, project |
| [demos/](demos/) | Runnable demos |
| [benchmarks/](benchmarks/) | Reproducible mini-benchmark |
| [docs/index.html](docs/index.html) | Interactive project site |
| [assets/hero.svg](assets/hero.svg) | Animated front-page hero |
| [assets/anatomy.svg](assets/anatomy.svg) | Animated record anatomy |
| [assets/lifecycle.svg](assets/lifecycle.svg) | Animated record lifecycle |
| [LICENSE.capri](LICENSE.capri) | License, canonical records |

## License

MIT License — copyright (c) 2026 Hamudifr. Permission is granted to use, copy, modify, merge, publish, distribute, sublicense and sell copies, subject to including the copyright and permission notices. See [LICENSE](LICENSE).

## Repository format

Every document in this repository is stored as `.capri` records —
including this readme ([README.capri](README.capri)) and the license
([LICENSE.capri](LICENSE.capri)). Two plain-text files remain only
because the hosting platform requires those exact names to render
the front page and detect the license: `README.md` and `LICENSE`.
The `.capri` files are canonical, and this `README.md` is the single
explanatory page.

## More inside
- `sdk/` Python runtime plus TypeScript, Go and Rust micro-SDKs
- `intelligence/` EXPERIMENTAL prototypes (sufficiency, regret, counterfactual, simulation, diagnostics, calibration) — not used by the SDK or MCP server, no production guarantee
- `security/` EXPERIMENTAL prototypes (poisoning, revocation, permission-aware retrieval, federation, transfer) — not used by the SDK or MCP server, no production guarantee
- `tooling/` CLI, benchmark, schemas, editor, LSP, merge driver, pre-commit and CI examples
- `DISPOSITION.capri` every roadmap item: done, prototype, or exact blocker
- [CONTRIBUTING.capri](CONTRIBUTING.capri) — starter tasks, conformance fixtures
- [CHANGELOG.capri](CHANGELOG.capri) — release notes
