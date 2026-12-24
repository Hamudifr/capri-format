# What .capri can do

A casual tour. Every capability below has a runnable demo or example in
this repo.

## Ask, get a slice

Knowledge is stored as small typed records. A query returns the few
records a task needs, with their kind and evidence level attached.
Demo: `python3 demos/demo_query.py`

## Records that know how sure they are

Each record carries an evidence label — `verified`, `reported`,
`inferred`, `unknown` — so an agent can tell a checked fact from a
guess at read time, not by vibes.
Example: [examples/memory.capri](examples/memory.capri)

## Memory that expires on purpose

Records can carry `exp=YYYY-MM-DD`. Past that date validation flags
them for re-verification instead of letting stale facts pose as current.
Demo: `python3 demos/demo_expiry.py`

## Triggers: the right rule at the right moment

`!email,send,approval` means: surface this record when a task mentions
sending email. Guardrails, skills and preferences all ride the same
mechanism. Example: [examples/rules.capri](examples/rules.capri)

## Skills as records

A skill is a handful of records: when it applies, its rules, its review
date. An agent audits all skill triggers cheaply, then reads only the
winners in full. Example: [examples/skill.capri](examples/skill.capri)

## Validation before trust

Unique ids, known kinds, known evidence levels, sane expiry dates,
non-empty bodies — checked mechanically, errors named line by line.
Demo: `python3 demos/demo_validate.py`

## Bring your notes, keep your notes

The SDK converts common note formats into records and back out to JSON,
and a verbatim block preserves source text byte-exact when round-trip
fidelity matters. Demo: `python3 demos/demo_convert.py`

## One file, no dependencies

The whole SDK is a single stdlib-only Python file: parse, validate,
query, convert. Copy it anywhere an agent runs.
See [USAGE.md](USAGE.md) and [SPEC.md](SPEC.md).
