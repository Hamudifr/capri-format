# Pitch draft — enforced rules, docs that don't go stale (lane J, 2026-12-25)

Status: draft only. Not posted, not for posting without the maintainer's
explicit go-ahead for the exact text and venue. Every claim below is
labelled proven / mechanism / unproven; the pitch must keep those labels
whenever it is shortened.

## Headline options (pick one, keep the qualifier in the subhead)

1. **Agent rules, enforced at the tool call. Knowledge with an expiry date.**
2. **Your AGENTS.md is a suggestion. Make the important rules a gate.**
3. **Docs don't have to go stale quietly.**

Subhead (required, do not drop): `.capri` stores agent knowledge as small
typed records — gate, rule, fact, decision — each carrying an evidence
label, an expiry date, a source pointer and trigger words. A hook blocks
tool calls a verified gate covers; validation and CI flag records the day
they go stale instead of letting them rot in prose.

## The 30-second pitch

Every coding agent starts by loading a rulebook: AGENTS.md, CLAUDE.md,
memory files. Two things go wrong. The model may simply not follow a rule
that was in context — nothing enforces it. And the rulebook rots: last
quarter's decision sits next to this quarter's, undated, and the agent
follows the stale one with total confidence.

.capri attacks both, mechanically, not by asking the model to try harder:

- **Enforced, not suggested.** Gate records (`g`) are checked by a hook in
  front of the tool call (`examples/hooks/enforce_gates.py`). A verified
  gate covering the action blocks it — exit 2, gate text on stderr — until
  a human approves that exact gate id. Approval for one gate never clears
  another. An unreadable or invalid rules file fails closed.
- **Stale is loud, not silent.** Records carry `exp=` expiry and
  `supersedes=` pointers. Expired and superseded records never surface in
  a query slice; the hook warns by id when it excludes a stale record;
  `validate`, the markdown-expiry lint and the drift hash check turn
  "this doc quietly rotted" into a CI failure with a line number.
- **Slices, not the whole rulebook.** Trigger-indexed query returns the
  few records a task needs, gates first, and abstains (`abstain: true` /
  `NO_VERIFIED_RULES`) instead of guessing when nothing verified covers
  the task.

One stdlib Python file, no dependencies, MIT. An MCP server exposes
query/validate/get/propose read-only.

## First example (lead with this, not with tokens)

```bash
python3 examples/hooks/enforce_gates.py \
    --file examples/rules.capri send email to the team
# BLOCK gate @1 ev=verified: Never send email without explicit
# approval of the exact text        -> exit 2

CAPRI_GATE_APPROVAL=1 python3 examples/hooks/enforce_gates.py \
    --file examples/rules.capri send email to the team
# approval applied for gate ids: 1
# allow: no blocking gate covers this action   -> exit 0
```

Full walkthrough, including the failure modes: `GATE-HOOK-FIRST.md` in
this directory. Self-verifying demo: `demo_gate_hook.py`.

## What is proven, what is not (say this in the pitch, it is the pitch)

- **Proven locally, reproducible:** the hook blocks/allows/approves
  exactly as above (test suite + lane-J verification); expired,
  superseded and failed records are excluded from slices; validation
  catches duplicate ids, bad evidence, bad expiry; drift check catches
  a source file that changed after copying. On labelled synthetic tasks
  the expiry/supersession/slicing mechanisms work, and a
  metadata-markdown arm given the same metadata **ties** .capri
  (35/40, stale violations 0/10 each) — the mechanism is the win so
  far, not the file format alone.
- **Unproven, stated plainly:** that a real model does better work, or
  violates fewer rules, with .capri than with well-kept
  metadata-markdown. No real-model, real-repo claim exists yet.
- **The commitment that makes the pitch credible:** a pre-registered
  fair test on real repos, two model families, staged 10 → 100 → 500
  repos, primary bar = **half the rule violations** of the fair
  metadata-markdown baseline, analysis frozen before any paid run, and
  a tie or null gets published with denominators, not rerun until it
  wins. Design: `PREREGISTRATION.md` + `benchmarks/lane_j_harness.py`.
  It has not been executed; execution needs maintainer approval for
  model spend.

## Honest limits (keep in every version)

- The hook enforces coverage, not understanding. It matches query hits
  plus gate trigger words: "write a poem about email" blocks (false
  positive), "mail the team the report" can slip past an `!email,send`
  gate (false negative). Triggers are a reviewed word list, not a
  semantic guarantee. Pitch wording must never say "can't violate" —
  say "blocked when a verified gate covers the action".
- `ev=verified` is an author assertion, not a signature or a security
  boundary. Anyone who can write the rules file can label anything
  verified. Review gate changes like code.
- Enforcement exists only where the hook/CI is actually wired in. The
  format alone enforces nothing; an unwired .capri file is just tidy
  records. Same for staleness: expiry helps only if validate/CI runs.
- One expired record no longer bricks the hook (lane J): it is excluded
  and warned by id. Stale stays visible; it does not become a denial
  of service that trains users to delete the hook.

## Who it is for / not for

For: teams and solo builders whose agent rulebook has grown past the
point where "load it all and hope" works, and who want the handful of
must-never rules enforced by code. Not for: anyone wanting a hosted
memory service, a vector database, or a guarantee a model will behave —
this is a file format plus small local tools, and the guarantee on
offer is narrower and checkable: covered actions block, stale records
surface as warnings and CI failures, uncovered actions say so.

## Call to action (private-trial shape, no public post)

"Convert your agent rules file, wire the gate hook in front of one tool
for a week, and tell me what broke: what converted wrong, what query
missed, what label lied." Fifteen minutes of feedback beats a star.
Public posting, registry publishing and outreach stay maintainer calls.
