# Benchmark — .capri capabilities, measured

Index form (20 files, 40-query set): recall 37/40, query 0.26 ms,
retrieval slices average ~410 chars per hit.
Hard queries (typos, paraphrase, compounds): recall 26/28 full corpus.
SDK form: storage 1.052x of source text (body stored once, header
defaults), verbatim round-trip byte-exact.
Validation: planted schema errors caught 5/5.
