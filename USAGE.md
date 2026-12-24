# Using the .capri SDK

`capri_sdk.py` is one stdlib-only file. No install step.

## Command line

```bash
python3 capri_sdk.py selftest                      # sanity check
python3 capri_sdk.py validate examples/rules.capri # schema check
python3 capri_sdk.py query examples/rules.capri can I send email
python3 capri_sdk.py convert notes.md              # notes -> records
```

## From Python

```python
from capri_sdk import parse, query, validate, from_md, to_json

text = open("examples/skill.capri").read()
assert validate(text) == []
recs = parse(text)
for r in query(recs, "when do I stop optimizing", top=2):
    print(r["id"], r["kind"], r["body"])
```

## Record anatomy

```text
@1 g ev=verified exp=2027-06-01 !email,send,approval Never send without approval
│  │ │           │               │                     └ body: the knowledge
│  │ │           │               └ triggers: surface on these words
│  │ │           └ expiry: re-verify after this date
│  │ └ evidence: verified / reported / inferred / unknown
│  └ kind: g guardrail, r rule, s skill, f fact, d decision, p procedure, n note
└ id: unique inside the file
```

Full grammar and conformance levels: [SPEC.md](SPEC.md).
Runnable demos: [demos/](demos/). Examples: [examples/](examples/).
