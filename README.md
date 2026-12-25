<div align="center">

<h1>.capri</h1>

<img src="assets/hero.svg" alt=".capri — knowledge, in slices an AI can use" width="100%">

**Agent memory as small typed records** — each with an evidence label,
an expiry date, and the words that should surface it. Your agent queries
for the few records a task needs, instead of loading the whole file.

[![MIT License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![CI](https://github.com/Hamudifr/capri-format/actions/workflows/ci.yml/badge.svg)](https://github.com/Hamudifr/capri-format/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Hamudifr/capri-format)](https://github.com/Hamudifr/capri-format/releases)

[▶ Interactive demo](https://hamudifr.github.io/capri-format/) ·
[Spec](SPEC.capri) · [Usage](USAGE.capri) · [Examples](examples/) ·
[Benchmarks](BENCHMARK.capri) · [FAQ](FAQ.capri)

</div>

## The idea in three lines

```text
@1 g ev=verified !email,send,approval  Never send email without explicit approval
@2 r ev=reported exp=2027-06-01 !memory,recall  Search memory before answering history questions
@3 s ev=verified !optimize,stop  Enough-ceiling: baseline, marginal gain, stop at noise
```

One record = one retrievable unit: a rule, fact, decision, or skill
fragment. `g/r/s` is its kind, `ev=` how well-supported it is, `exp=`
when it goes stale, `!…` the triggers that surface it. Expired records
flag themselves instead of posing as current. Evidence is authored,
never inferred — converters default to `ev=unverified`, and nothing
silently upgrades it.

**Use it when** rules change, need provenance, must expire, or should be enforced fail-closed by a hook. **Skip it when** plain notes are enough, or you need a
hosted multi-user memory service — this is a portable record format,
not a service.

## Try it

No install, no dependencies — one stdlib Python file:

```bash
git clone https://github.com/Hamudifr/capri-format && cd capri-format
python3 capri_sdk.py query examples/rules.capri can I send email
python3 capri_sdk.py validate examples/skill.capri   # valid, or errors named line by line
python3 capri_sdk.py selftest                        # selftest PASS
python3 capri_sdk.py convert notes.md > notes.capri  # your notes, as records
```

<details>
<summary><b>Windows (PowerShell)</b> — use the <code>py</code> launcher</summary>

On Windows, `python3` is often just a Microsoft Store stub. Use `py -3`:

```powershell
py -3 capri_sdk.py selftest
py -3 capri_sdk.py query examples\rules.capri can I send email
py -3 -m pip install git+https://github.com/Hamudifr/capri-format@v0.1.3
```

The checksum-gated install below has a PowerShell twin, `install.ps1`
(same pinned ref, mandatory checksum, HTTPS-only download, rollback);
`install.sh` itself is POSIX `sh` for WSL/Git Bash. For MCP on Windows,
the client command is `py` with args
`["-3", "C:\\path\\to\\capri-format\\mcp_server.py"]`.

</details>

<details>
<summary><b>▶ Terminal demo</b> (gate-first slice, expiry catch, MCP abstention)</summary>

<img src="assets/demo.gif" alt="Terminal demo: gate-first query slice, validate catching an expired record, MCP query abstaining on no match" width="100%">

</details>

## Anatomy

<img src="assets/anatomy.svg" alt="Anatomy of a record — id, kind, evidence, expiry, source, triggers and body light up in turn" width="100%">

| Field | Meaning |
|---|---|
| kind | `g` gate · `r` rule · `s` skill · `f` fact · `d` decision · `t` state · `p` pointer · `q` question |
| `ev=` | `verified` · `reported` · `inferred` · `unverified` · `waived` · `failed` — never upgraded silently |
| `exp=` | Past this date, `validate` flags it and queries exclude it |
| `!triggers` | Words that surface the record; gates rank first |

Optional `src=` (provenance), `scope=`, `supersedes=` (only authorized
records retire others — an unverified note can't switch off a gate),
`conf=`, `rev=`, `tier=`, `cost=` are in the [spec](SPEC.capri).
A verbatim block preserves source text byte-exact when round-trip
fidelity matters.

## For agents: MCP server

Four read-only tools over stdio. The point is the abstention: no match
returns `abstain: true` instead of a guess, and `capri_propose` drafts
an `ev=unverified` record but never writes — a human decides what
enters memory.

```bash
python3 mcp_server.py   # paths stay under CAPRI_MCP_ROOT (default: cwd)
```

- `capri_query` — the matching slice, gates first
- `capri_validate` — errors + warnings, line by line
- `capri_get` — one record by id
- `capri_propose` — draft only, `written: false`

<details>
<summary><b>Client config</b> — Claude Desktop / Claude Code / Cursor</summary>

```json
{"mcpServers": {"capri": {"command": "python3",
  "args": ["/path/to/capri-format/mcp_server.py"]}}}
```

Same mcpServers shape in the three configs shown; verify against your client version for all three: `claude_desktop_config.json`, `.mcp.json`,
or `.cursor/mcp.json` in your project.

</details>

## Editor: VS Code + LSP

`tooling/editor/` is a VS Code extension (syntax highlighting plus a
language client); on opening a `.capri` file it starts the stdlib-only
LSP server in `tooling/lsp/capri_lsp.py` over stdio — diagnostics,
hover, document symbols, and completion, no dependencies. Run it from
a clone: `code --extensionDevelopmentPath=$PWD/tooling/editor`
(after `npm install` in `tooling/editor/`), or point any LSP client at
`python3 tooling/lsp/capri_lsp.py`. Settings: `capri.server.pythonPath`
and `capri.server.path` if your Python or server lives elsewhere.

## Install

```bash
pip install git+https://github.com/Hamudifr/capri-format@v0.1.3
```

Or just copy `capri_sdk.py` — it has no dependencies. Python is the
supported SDK; TypeScript, Go, and Rust ports are in [`sdk/`](sdk/)
with a shared conformance fixture.

<details>
<summary><b>Checksum-gated install</b> (checksum required)</summary>

```bash
curl -fsSL https://raw.githubusercontent.com/Hamudifr/capri-format/v0.1.3/install.sh | CAPRI_SHA256=<sha256 of capri_sdk.py from the release page> sh
```

```powershell
$env:CAPRI_SHA256 = '<sha256 of capri_sdk.py from the release page>'
irm https://raw.githubusercontent.com/Hamudifr/capri-format/v0.1.3/install.ps1 | iex
```

Pinned to the `v0.1.3` tag, never mutable `main`. The checksum is
mandatory and checked before anything is installed; a failed check
leaves your previous install untouched.

</details>

## What we know, and what we don't

The measured advantage appears to come from the mechanism — evidence labels, expiry, triggers,
abstention — not the file extension. In our simulated eval (40 frozen
tasks, a salience agent, not an LLM), Markdown carrying the same
metadata tied `.capri` at 35/40, stale violations 0/10 each; delivered
through MCP, `.capri` replies are larger, so no token win is claimed.
Real-LLM, changed-outcome evidence is not in yet — that's the next
gate, pre-registered in
[docs/REAL-MODEL-EVAL-GATE.capri](docs/REAL-MODEL-EVAL-GATE.capri),
and the harness is in [`benchmarks/`](benchmarks/) if you want to run
it yourself. Numbers with denominators: [BENCHMARK.capri](BENCHMARK.capri).

Honest limits: labels are only as honest as their authors; authoring
takes care; the YAML converter covers a flat subset; `security/` and
`intelligence/` are experimental prototypes the SDK doesn't use.
Threat model: [docs/THREAT-MODEL.capri](docs/THREAT-MODEL.capri) ·
[SECURITY.md](SECURITY.md).

## Explore

[Examples](examples/) — rules, memory, skill, project, coding assistant ·
[Demos](demos/) — query, validate, expiry, convert ·
[Capabilities](CAPABILITIES.capri) · [Adoption](ADOPTION.capri) ·
[Contributing](CONTRIBUTING.capri) · [Changelog](CHANGELOG.capri)

The README, spec, usage and FAQ are also stored as `.capri` records — including this
page ([README.capri](README.capri)), whose verbatim block byte-matches
this file. Spec `capri/1` is frozen until real-user evidence justifies
a v0.2.

MIT — see [LICENSE](LICENSE).
