<div align="center">

<img src="assets/hero.svg" alt=".capri — knowledge, in slices an AI can use" width="100%">

**A knowledge format for AI agents.** Typed, evidence-labelled, expiring,
trigger-indexed records an agent can query in small slices.

[![MIT License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![CI](https://github.com/Hamudifr/capri-format/actions/workflows/ci.yml/badge.svg)](https://github.com/Hamudifr/capri-format/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Hamudifr/capri-format)](https://github.com/Hamudifr/capri-format/releases)

**Install (one command, no dependencies):**

```bash
curl -fsSL https://raw.githubusercontent.com/Hamudifr/capri-format/v0.1.2/install.sh | CAPRI_SHA256=<release-sha256> sh
# pinned to the v0.1.2 tag (never mutable main). This installs only
# capri_sdk.py + a `capri` wrapper. CAPRI_SHA256 is mandatory: set it
# to the release checksum from a trusted source, e.g.
# curl -fsSL .../v0.1.2/install.sh | CAPRI_SHA256=<hex> sh
# or: pip install git+https://github.com/Hamudifr/capri-format@v0.1.2
# (pip installs capri_sdk + mcp_server + capri_extras modules and the `capri` script;
#  the MCP server itself is run from a clone, below)
```

**MCP quickstart** (from a clone; not installed by `install.sh`) —
exactly four read-only tools: `capri_query` (required `q`, plus workspace-scoped
`path` preferred or inline `text`; no match returns `abstain: true`,
hits with no verified/reported record return `NO_VERIFIED_RULES`),
`capri_validate` (`path` or `text` → `errors` + `warnings` lists),
`capri_get` (`path`/`text` + `id` → one record or `NOT_FOUND`), and
`capri_propose` (`kind` + `body` → an `ev=unverified` proposal,
`written: false`, never writes). Results return as MCP text content
plus `structuredContent`:

```bash
python3 mcp_server.py   # stdio JSON-RPC; paths must stay under CAPRI_MCP_ROOT (default: cwd)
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
| Python | `capri_sdk.py`, `sdk/python/` | 29 runtime tests declared (`sdk/python/test_runtime.py`) |
| TypeScript | `sdk/ts/` | 113 tests declared (`sdk/ts/test.ts`) |
| Go | `sdk/go/` | 12 tests declared; CI is configured to run `go vet` + `go test` — not locally compile-verified |
| Rust | `sdk/rust/` | 13 tests declared; CI is configured to run `cargo test` — not locally compile-verified |

Counts are declared tests in-tree, not a claim that every suite passed
on this machine; Go/Rust compile evidence comes only from a green CI run.

[What it is](#what-it-is) · [Try it](#try-it) · [Anatomy](#anatomy-of-a-record) ·
[Grammar](#grammar) · [Capabilities](#capabilities) · [SDK](#sdk) ·
[Examples & demos](#examples-and-demos) · [Measured](#measured) ·
[Adoption](#adoption) · [FAQ](#faq) · [Limits](#honest-limits) · [License](#license)

</div>

> This is the one explanatory page. Most prose documents in the
> repository are also stored as `.capri` records — including a canonical
> copy of this readme ([README.capri](README.capri)). Code, config, the
> HTML site, assets, and platform-required files are not `.capri`.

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
# examples/skill.capri: valid
```

Planted schema errors (duplicate ids, unknown evidence, bad expiry) are
caught and named line by line.

</details>

<details>
<summary><b>▶ Convert existing notes into records</b></summary>

```bash
python3 capri_sdk.py convert notes.md
```

Markdown (`.md`), JSON (`.json`), and a flat YAML subset convert into
records via the CLI; the Python API also converts back out to JSON/JSONL
and Markdown. Converted records default to `ev=unverified` — prose
keywords never auto-upgrade evidence. Demo: `python3 demos/demo_convert.py`.

</details>

> **Interactive demo:** open [docs/index.html](docs/index.html) from a
> clone (a self-contained page; no hosted URL is claimed here) — the records
> drift like shards and notice your pointer. Catch a slice with a query,
> time-travel until records expire, tap one to see its anatomy, plant an
> error and watch validation glitch-block it.

<img src="assets/anatomy.svg" alt="Anatomy of a record — id, kind, evidence, expiry, source, triggers and body light up in turn" width="100%">

<img src="assets/lifecycle.svg" alt="A record is born with evidence, surfaces on trigger, then expires instead of going silently stale" width="100%">

## Anatomy of a record

```text
@3 s ev=verified exp=2028-01-23 !optimize,stop,ceiling Enough-ceiling: stop at noise
│  │ │           │               │                        └─ body: the knowledge itself
│  │ │           │               └─ triggers: when this record should surface
│  │ │           └─ expiry: re-verify after this date
│  │ └─ evidence: how well-supported this claim is
│  └─ kind: what sort of knowledge this is
└─ id: stable handle for citation and updates
```

## Grammar

```text
@<id> <kind> [ev=<evidence>] [exp=<YYYY-MM-DD>] [src=<pointer>]
             [conf=0..1] [scope=<name>] [supersedes=<id,...>] [rev=<date>]
             [tier=hot|warm|cold] [cost=<int>] [!trig,trig] body
```

Metadata is recognised only as leading tokens before the body, in any
order, at most once each. All metadata is optional: a bare
`@1 r body` parses, with confidence defaulting as if `unverified`
(the label itself is not invented).

| Field | Meaning |
|---|---|
| `id` | Unique inside the file; stable handle for citation and updates |
| `kind` | `r` rule · `g` gate · `s` skill · `t` state · `p` pointer · `f` fact · `d` decision · `q` question |
| `ev=` | Optional evidence: `verified` · `reported` · `inferred` · `unverified` · `waived` · `failed` — never upgraded silently; converters default to `unverified` |
| `exp=` | Expiry date: once today is past it, `validate` flags `expired` and query excludes the record by default |
| `src=` | Optional provenance pointer (file:line, URL, message id). Plain `validate` does not require it; `--strict` requires it for `verified`/`reported` records |
| `!triggers` | Surfacing keywords. Inheritance (`!-` clears) applies only in compact/header form; in headerless files triggers do not carry to the next record. `!email,-spam` suppresses on spam |
| `conf=` | Optional explicit confidence 0..1 (default: from evidence stage) |
| `scope=` | Optional scope name; unscoped records are global |
| `supersedes=` | Optional id(s) this record retires. Only authorized superseders retire: `verified`/`reported`, at least as strong as the target, same kind for gates/rules, never `trust=external`, no cross-scope retirement |
| `rev=` | Optional review-by date |
| `tier=` | Optional `hot`/`warm`/`cold` retrieval tier |
| `cost=` | Optional relative retrieval cost |
| `trust=` | Legacy dual alias: numeric → `conf=`, keyword (`system`/`repo`/`user`/`external`) → trust tier; external records cannot retire others |
| `body` | One claim or rule per record. One record = one retrievable unit. A metadata-like first body token is escaped `\ev=...` so body text can never spoof metadata; ordinary `field=value` body text (e.g. `timeout=30`) stays body |

Unknown kinds/evidence are validation errors, never silently accepted.
Metadata-like unknown fields (`confidence=`, `expires=`, …) are errors;
other leading `field=value` text is body, not metadata. A `#capri/1`
header may carry defaults (`exp= src= conf= scope= tier= cost= rev=`)
applied to records that omit them, plus compact-form `eol=`/`sha=`
(verbatim drift check). `ev=`/`trust=` are per-record only — a header
cannot stamp evidence or trust onto every record it carries.
Compact form: body `^<n>` references verbatim line `n` instead of
duplicating it, and triggers inherit until changed.

**Verbatim block:** `===verbatim===` … `===end===` preserves source
text byte-exact for round-trip.

**Conformance levels:**

- **L1 parse** — records + verbatim block readable, header defaults and
  compact `^<n>` refs resolved
- **L2 validate** — unique ids, known kind/evidence, valid expiry/review
  dates, non-empty body, authorized supersedes, no supersedes cycles
  (`--strict` adds evidence/triggers/provenance/unique-body requirements)
- **L3 query** — hybrid BM25 + trigger boost, gates first by default;
  failed, expired/invalid-expiry, and superseded records excluded by
  default; empty query returns no hits

Shared fixture `sdk/conformance.capri` (+ `sdk/conformance.json`
expectations) is asserted by the Python, TypeScript, Go, and Rust test
suites as declared in-tree; Go/Rust execution evidence is CI-only.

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

Each record can carry an evidence label — `verified`, `reported`,
`inferred`, `unverified`, `waived`, `failed` — so an agent can tell a checked fact from a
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

The SDK converts Markdown, JSON, and a flat YAML subset into records
(and back out to JSON/JSONL/Markdown from Python), and the verbatim
block preserves source text byte-exact.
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
- [examples/rules.capri](examples/rules.capri) — trigger-surfaced gates and rules
- [examples/project.capri](examples/project.capri) — project state records
- [examples/coding-assistant.capri](examples/coding-assistant.capri) — working
  knowledge, including one intentionally expired record (`validate` must flag it)
- [examples/skill-rich.capri](examples/skill-rich.capri) — skill with
  conditions, failure modes, outcomes, and review cadence
- [demos/](demos/) — runnable: query, validate, expiry, convert
  (index: [demos/README.capri](demos/README.capri))
- [benchmarks/](benchmarks/) — reproducible synthetic benchmarks plus
  reported real-file dogfood (index: [benchmarks/README.capri](benchmarks/README.capri),
  [benchmarks/REAL-REPO.capri](benchmarks/REAL-REPO.capri),
  [benchmarks/evals/README.capri](benchmarks/evals/README.capri))

## Measured

Separate sets, separate claims — do not add them together. All are
synthetic/author-labelled unless marked reported; real-world
changed-outcome proof is still open.

**Reproducible in this repo** (`python3 benchmarks/bench.py`):

| Set | Result |
|---|---|
| Architecture comparison, 50 labelled tasks (20 adversarial + 10 plain + 20 stale) | hybrid recall@3 1.00, MRR 1.000 vs legacy BM25 recall@3 0.60, MRR 0.413 |
| Format comparison, same 40 adversarial+stale questions | `.capri` hybrid recall@3 1.00, avg top-3 **body** chars 72; 280-char RAG chunks also recall@3 1.00, avg top-3 chunk chars 513 |
| Typo questions, 20 adversarial topics | default recall@3 0.00; optional `fuzzy=True` recall@3 0.80 |

Asymmetry in the format comparison, stated plainly: the Markdown/JSON/
YAML baselines embed kind/evidence/triggers in their chunk text and are
charged full chunk chars, while `.capri` is charged body chars only and
ranks with authored trigger/evidence metadata. The win shown is the
metadata mechanism plus slice accounting, not the file extension alone.

**Reproducible eval harness** (`benchmarks/evals/`, 40 frozen tasks,
simulated salience agent — not an LLM): `capri_slice` and
`markdown_meta_rag` with the same evidence/expiry/supersedes metadata
tie at 35/40 pass@1, stale violations 0/10 each. Token accounting,
stated like-for-like (chars/4 estimates): the harness charges `.capri`
46.2 tokens/task for returned **bodies only** vs 64.8 for the
markdown-meta chunks (heading + body) — not the same delivered
format. Charging `.capri` its delivered record lines
(id/kind/evidence/expiry/triggers + body) gives 80.7 tokens/task,
which flips the comparison: metadata-carrying Markdown is cheaper
delivered. Through MCP it is larger still: ~157 tokens/task for the
query result object alone, ~366 on the wire (the result is sent
twice, as text content plus `structuredContent`), plus a one-time
~637-token `tools/list`. So no token win is claimed against
metadata-carrying Markdown; the win is the expiry/supersession
mechanism, not format magic.

**Different synthetic corpus** (`tooling/benchmark.py`, seed 42, 12 files,
336 records, 59 queries): 262 vs 880 estimated tokens/task (top-10
context, chars/4) for `.capri` slices vs whole-file loading. This is
*not* the 50-task set above and its recall@5 is 0.290 by construction
(many gold records per topic) — see [CASE-STUDY.capri](CASE-STUDY.capri).

**Reported, not reproducible from this repo alone:** real-file dogfood
via `benchmarks/real_repo.py` on files that are not shipped here
(AGENTS-style file: mean slice 401 vs 3180 whole-file chars, hits 5/6;
larger memory file: 1703 vs 15813, hits 6/6) — see
[benchmarks/REAL-REPO.capri](benchmarks/REAL-REPO.capri). Older
knowledge-base numbers (37/40 recall, 0.26 ms, 1.052x storage, …) had
no shipped corpus or script, so they are demoted to a historical note
in [BENCHMARK.capri](BENCHMARK.capri), not headline claims.

Stale-rule catch is mechanical, not a benchmark: expired records are
flagged by `validate` and excluded from queries by default (see
`examples/coding-assistant.capri`).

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

Compact form is *not* a storage win: [README.capri](README.capri)
carries this page verbatim plus a record index, so it is larger than
`README.md` (exact sizes change with every edit — compare the two
files, don't quote a frozen ratio). The win is retrieval: one query
against `examples/rules.capri` (646 chars) returns a 60-char gate body
(the delivered record line is somewhat longer) instead of the whole file.

In layers, each useful on its own:

1. **Generated index** — build `.capri` records from existing documents
   (the converter is the shipped tool; no at-scale file count is claimed here).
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
  are accepted and normalized; metadata-like unknown fields
  (`confidence=`, `expires=`, …) are validation errors, while ordinary
  `field=value` body text (`timeout=30`) remains body. Gates rank
  first by default. Shared fixture: `sdk/conformance.capri`.
- A format becomes core only when runtimes adopt it — that is earned
  through use, not declared.
- The YAML converter covers a flat subset only.
- Profiles share the extension: canonical **capri/1** (this SDK;
  `g` gate, `s` skill, `t` state, `p` pointer), the legacy **capri/3**
  generated-index profile parsed by `tooling/` (`g` guidance, `s` state,
  `t` task, `p` procedure), and a `#capri/2` disposition/report profile
  used by some lane reports in this repo. Same letters can mean
  different things across profiles — the SDK rejects `#capri/2` and
  `#capri/3` headers instead of misreading them, and
  `python3 tooling/capri.py migrate <file>` converts legacy capri/3
  records to canonical capri/1 by meaning.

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
| [examples/](examples/) | Agent core, skill, skill-rich, memory, rules, project, coding assistant |
| [demos/](demos/) | Runnable demos |
| [benchmarks/](benchmarks/) | Synthetic benchmarks, eval harness, reported real-file dogfood |
| [docs/index.html](docs/index.html) | Interactive project site |
| [assets/hero.svg](assets/hero.svg) | Animated front-page hero |
| [assets/anatomy.svg](assets/anatomy.svg) | Animated record anatomy |
| [assets/lifecycle.svg](assets/lifecycle.svg) | Animated record lifecycle |
| [LICENSE.capri](LICENSE.capri) | License, canonical records |

## License

MIT License — copyright (c) 2026 Hamudifr. Permission is granted to use, copy, modify, merge, publish, distribute, sublicense and sell copies, subject to including the copyright and permission notices. See [LICENSE](LICENSE).

## Repository format

Most prose documents in this repository are stored as `.capri`
records — including this readme ([README.capri](README.capri)) and the
license ([LICENSE.capri](LICENSE.capri)), whose verbatim blocks must
byte-match `README.md` and `LICENSE` (guarded by
`tooling/check_docs.py`). Not everything is `.capri`: code, tests,
config, CI, `docs/index.html`, assets, JSON fixtures, and the two
platform-required plain-text files `README.md` and `LICENSE` keep
their native formats. Where a `.capri` copy exists, it is canonical;
this `README.md` is the single explanatory page.

## More inside
- `sdk/` Python runtime (29 tests declared) plus TypeScript (18), Go (7)
  and Rust (8) micro-SDKs; Go/Rust execution is CI-configured, not
  locally compile-verified
- `mcp_server.py` 4-tool read-only MCP server (query, validate, get, propose); `capri_extras.py` suggest/audit helpers
- `intelligence/` EXPERIMENTAL prototypes (sufficiency, regret, counterfactual, simulation, diagnostics, calibration) — not used by the SDK or MCP server, no production guarantee
- `security/` EXPERIMENTAL prototypes (poisoning, revocation, permission-aware retrieval, federation, transfer) — not used by the SDK or MCP server, no production guarantee
- `tooling/` CLI, benchmark, schemas, editor, LSP, merge driver, pre-commit and CI examples
- `docs/DISPOSITION.capri` every roadmap item: done, prototype, or exact blocker
- [CONTRIBUTING.capri](CONTRIBUTING.capri) — starter tasks, conformance fixtures
- [CHANGELOG.capri](CHANGELOG.capri) — release notes
