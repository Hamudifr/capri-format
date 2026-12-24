# Demos

All runnable with the stdlib-only SDK, no install:

```bash
python3 demos/demo_query.py     # ask, get small slices back
python3 demos/demo_validate.py  # schema errors, named
python3 demos/demo_expiry.py    # stale records get flagged
python3 demos/demo_convert.py   # notes in, records out
```

Sample output from `demo_query.py`:

```text
Q: can I send this email  (from examples/rules.capri, 584 chars total)
  @1 [g] Never send email without explicit approval of the exact text
  -> returned 60 chars of body
```
