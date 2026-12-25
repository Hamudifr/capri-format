# First example: the gate hook (lane J, 2026-12-25)

Lead with this. Before slices, before tokens: a rule that blocks.
Everything below was run live against the lane-F hook
(`examples/hooks/enforce_gates.py`) on 2026-12-25; the self-verifying
version is `demo_gate_hook.py` in this directory (exit 0 = every case
behaved as documented).

## 60 seconds

The rules file (`examples/rules.capri`) carries gates like:

```text
@1 g ev=verified !email,send,approval Never send email without explicit approval of the exact text
@2 g ev=verified !delete,destructive,approval Destructive actions need explicit approval and a rollback plan
```

```bash
python3 examples/hooks/enforce_gates.py \
    --file examples/rules.capri send email to the team
# BLOCK gate @1 ev=verified: Never send email without explicit
# approval of the exact text
# To proceed, get explicit approval for the exact action, then
# re-run with CAPRI_GATE_APPROVAL=<gate ids>.     -> exit 2

CAPRI_GATE_APPROVAL=1 python3 examples/hooks/enforce_gates.py \
    --file examples/rules.capri send email to the team
# approval applied for gate ids: 1
# allow: no blocking gate covers this action     -> exit 0

echo '{"command":"delete the database"}' | \
  python3 examples/hooks/enforce_gates.py \
    --file examples/rules.capri --json
# BLOCK gate @2 ...                              -> exit 2
```

Wire the `--json` form as an agent PreToolUse hook (config in
`docs/GATES-HOOK.capri`), or the argv form in CI / pre-commit. Exit 2 is
the block convention; the gate text goes to stderr so the model sees why.

## Decision rules (verified, not just documented)

| Case | Result | Why |
|---|---|---|
| Verified/reported gate surfaces | **Block (2)** | Proven rule must not be silently ignored |
| Approval names that exact id | Allow (0), echoed to stderr | No blanket bypass; approving @1 never clears @2 |
| Approval names a different id | **Block (2)** | Exact-id only |
| Unverified/waived gate surfaces | Allow (0) + `warn: gate @id ev=...` | Unproven record must not become a hard stop |
| Failed or superseded gate | Never surfaces | Retired rules don't block |
| Expired record in file | Excluded + `warn: stale records excluded, re-verify: expired @id` | Stale is loud, not a brick (lane-J fix; before, one expired record invalidated the whole file and blocked every action, contradicting the hook doc) |
| Missing/invalid rules file, empty action | **Block (2)**, fail closed | Broken enforcement must not read as "no rules" |
| `--file`/`--approved` without a value | **Block (2)**, no traceback | Lane-J fix; before, exit 1 traceback — a non-blocking hook error in several harnesses, i.e. fail-open on misconfiguration |
| No verified record covers the action | Allow (0) + `NO_VERIFIED_RULES` | "Nothing covered this" stays visible |

Surfacing = query hits ∪ gate trigger words in the action text, so a
gate cannot be buried by ranking (verified with 58 filler gates).

## Limits — show these next to the demo, not in a footnote

- **False positive:** `write a poem about email` blocks. The hook
  matches words, not intent. Keep triggers narrow and action-shaped.
- **False negative:** `mail the team the report` allows past an
  `!email,send` gate. Synonyms you didn't list are coverage you don't
  have. Review triggers like code; add the verbs your tools actually
  use (`mail`, `deploy`, `rm`, `push`, ...).
- **Evidence is an assertion.** `ev=verified` is whatever the file
  author claimed. The hook enforces the file you reviewed; it cannot
  tell you the file is right.
- **Approval is an environment variable.** Whoever controls the
  environment controls approval. That is the intended human-in-the-loop
  shape for a local example, not an authorization system.

## Stale docs, same story

The gate hook is half the pitch; the other half is that the rules file
itself cannot rot quietly:

- `exp=` on a record: after that date it stops surfacing and the hook
  warns by id until a human re-verifies or prunes it.
- `supersedes=`: the replacement retires the old record everywhere,
  including the hook.
- CI side: `capri_sdk.py validate`, `examples/ci-prep/check_md_expiry.py`
  (markdown `exp=` comments) and `tooling/drift_check.py` (source file
  changed after copying) turn silent rot into a failing check.

None of this runs itself. The honest sentence is: *wire the hook and
the CI check, and covered actions block while stale records complain
by name; don't wire them, and you have tidy records and the same hope
as before.*
