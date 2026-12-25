"""Demo: ask a knowledge base, get back only the slices that matter."""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from capri_sdk import parse, query, delivered

here = os.path.dirname(__file__)
for name, q in [("rules.capri", "can I send this email"),
                ("skill.capri", "when do I stop optimizing"),
                ("memory.capri", "how should reports be written")]:
    text = open(os.path.join(here, "..", "examples", name)).read()
    hits = query(parse(text), q, top=2)
    print(f"Q: {q}  (from examples/{name}, {len(text)} chars total)")
    for r in hits:
        print(f"  @{r['id']} [{r['kind']}] {r['body']}")
    d = delivered(hits, whole_text=text)
    print(f"  -> delivered {d['line_chars']} record-line chars "
          f"({d['body_chars']} body, ~{d['est_tokens']} est. tokens, "
          f"{d['line_ratio']:.0%} of whole file)")
