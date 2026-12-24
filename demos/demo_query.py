"""Demo: ask a knowledge base, get back only the slices that matter."""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from capri_sdk import parse, query

here = os.path.dirname(__file__)
for name, q in [("rules.capri", "can I send this email"),
                ("skill.capri", "when do I stop optimizing"),
                ("memory.capri", "how should reports be written")]:
    text = open(os.path.join(here, "..", "examples", name)).read()
    hits = query(parse(text), q, top=2)
    print(f"Q: {q}  (from examples/{name}, {len(text)} chars total)")
    for r in hits:
        print(f"  @{r['id']} [{r['kind']}] {r['body']}")
    print(f"  -> returned {sum(len(r['body']) for r in hits)} chars of body")
