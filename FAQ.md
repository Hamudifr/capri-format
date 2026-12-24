# FAQ

**Who is .capri for?**
AI agents and the runtimes around them: anything that stores knowledge
and needs the right slice of it at task time.

**What goes in a record?**
One retrievable unit: a rule, a fact, a decision, a procedure step, a
skill fragment. If two ideas would be retrieved separately, they are
two records.

**Why evidence labels?**
So an agent can weigh a checked fact differently from a guess without
re-reading provenance prose. `verified`, `reported`, `inferred`,
`unknown`.

**Why expiry dates?**
Knowledge goes stale. An expiry date turns "silently wrong forever"
into "flagged for re-verification on a known day".

**How does an agent find records?**
Triggers plus BM25 over bodies. Query returns top-k slices; the agent
loads those, not the whole base.

**What does adoption look like?**
In layers: annotate, generate an index beside existing notes, then let
records become canonical where it pays. See [ADOPTION.md](ADOPTION.md).

**Is there a license to use this?**
No. All rights reserved; see [LICENSE](LICENSE).
