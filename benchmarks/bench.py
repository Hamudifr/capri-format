"""Reproducible retrieval benchmark: 5 architectures, identical labelled tasks.

Run: python3 benchmarks/bench.py
Task sets: adversarial (relevant record is trigger-only + verified, distractors
repeat the term unverified/failed), plain topical, stale (failed/expired
records repeat the term, relevant record is current + verified).
Admission rule: the shipped default must beat legacy BM25 overall and not
regress on the plain set. Architectures 1-2 live here only (research);
3-5 are SDK query() configurations, 5 is the shipped default.
"""
import os, sys, time, math, statistics
from collections import Counter
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from capri_sdk import parse, query, validate, index, toks

TOPICS = ["alpha","bravo","charlie","delta","echo","foxtrot","golf","hotel","india","juliet",
          "kilo","lima","mango","novel","ocean","piano","quartz","river","solar","tango"]

def adversarial():
    lines, labelled = [], []
    for i, t in enumerate(TOPICS):
        lines.append(f"@{i*5+1} f ev=verified !{t} Curated guidance procedure item number {i} with several ordinary words inside")
        for k in range(3):
            lines.append(f"@{i*5+2+k} f ev=unverified {t} {t} {t}")
        lines.append(f"@{i*5+5} f ev=failed !{t} {t} {t} {t} {t}")
        labelled.append((t, str(i*5+1)))
    return parse("\n".join(lines) + "\n"), labelled

def plain():
    topics = ["email approval", "backup restore", "skill triggers", "stop optimizing",
              "secret handling", "benchmark proof", "memory expiry", "release checklist",
              "query slices", "evidence labels"]
    lines = [f"@{i+1} f ev=verified !{t.replace(' ', ',')} Record about {t} number {i}"
             for i, t in enumerate(topics * 10)]
    labelled = [(f"what about {t}", str(j + 1)) for j, t in enumerate(topics)]
    # relevant = any record of that topic (ids congruent mod 10)
    return parse("\n".join(lines) + "\n"), [(q, {str(int(w) + 10 * k) for k in range(10)})
                                           for q, w in labelled]

def stale():
    lines, labelled = [], []
    for i, t in enumerate(TOPICS):
        lines.append(f"@{i*3+1} f ev=verified !{t} Current guidance about {t} today")
        lines.append(f"@{i*3+2} f ev=failed !{t} {t} {t} {t} {t} disproven")
        lines.append(f"@{i*3+3} f ev=verified exp=2020-01-01 !{t} {t} {t} {t} {t} outdated")
        labelled.append((t, {str(i*3+1)}))
    return parse("\n".join(lines) + "\n"), labelled

SETS = [("adversarial",) + adversarial(), ("plain",) + plain(), ("stale",) + stale()]
for name, recs, _ in SETS:
    assert recs, name

def legacy_bm25(recs, q, top=10):  # pre-improvement formula: body+triggers as one text
    docs = [toks(r["body"] + " " + " ".join(r["triggers"])) for r in recs]
    df = Counter(t for d in docs for t in set(d)); N = len(docs) or 1
    avg = sum(len(d) for d in docs) / N if docs else 1; out = []
    for r, d in zip(recs, docs):
        tf = Counter(d); s = 0.0
        for t in toks(q):
            if t in tf:
                idf = math.log(1 + (N - df[t] + .5) / (df[t] + .5))
                s += idf * tf[t] * 2.2 / (tf[t] + 1.2 * (.25 + .75 * len(d) / avg))
        if s: out.append((s, r))
    return [r for _, r in sorted(out, key=lambda x: -x[0])[:top]]

def tfidf_cosine(recs, q, top=10):
    docs = [Counter(toks(r["body"] + " " + " ".join(r["triggers"]))) for r in recs]
    df = Counter(t for d in docs for t in d); N = len(docs) or 1
    idf = {t: math.log(1 + N / (1 + c)) for t, c in df.items()}
    qv = {t: idf.get(t, 0.0) for t in set(toks(q))}
    qn = math.sqrt(sum(v * v for v in qv.values())) or 1; out = []
    for r, d in zip(recs, docs):
        dot = sum(qv[t] * d.get(t, 0) * idf.get(t, 0.0) for t in qv)
        dn = math.sqrt(sum((c * idf[t]) ** 2 for t, c in d.items())) or 1
        if dot: out.append((dot / (qn * dn), r))
    return [r for _, r in sorted(out, key=lambda x: -x[0])[:top]]

ARCHS = [
    ("1 legacy-bm25", lambda recs, q: legacy_bm25(recs, q)),
    ("2 tfidf-cosine", lambda recs, q: tfidf_cosine(recs, q)),
    ("3 bm25+trigger", lambda recs, q: query(recs, q, top=10, confidence_weight=False,
                                              include_failed=True, include_expired=True)),
    ("4 +confidence", lambda recs, q: query(recs, q, top=10,
                                             include_failed=True, include_expired=True)),
    ("5 hybrid-full (shipped)", lambda recs, q: query(recs, q, top=10)),
]

def metrics(fn, recs, labelled):
    rec3 = prec3 = mrr = 0.0
    for q, want in labelled:
        want = want if isinstance(want, set) else {want}
        ids = [r["id"] for r in fn(recs, q)]
        hit = bool(want & set(ids[:3])); rec3 += hit; prec3 += hit / 3
        rank = next((i + 1 for i, x in enumerate(ids) if x in want), None)
        mrr += 1 / rank if rank else 0
    n = len(labelled)
    return rec3 / n, prec3 / n, mrr / n

print(f"{'architecture':26} {'set':12} {'recall@3':>8} {'prec@3':>7} {'MRR':>6} {'regret':>7} {'ms/query':>9}")
results = {}
for aname, fn in ARCHS:
    tot = [0.0, 0.0, 0.0]; tot_n = 0
    for sname, recs, labelled in SETS:
        r, p, m = metrics(fn, recs, labelled)
        ts = []
        for q, _ in labelled:
            t0 = time.perf_counter(); fn(recs, q); ts.append((time.perf_counter() - t0) * 1000)
        print(f"{aname:26} {sname:12} {r:8.2f} {p:7.2f} {m:6.3f} {1-m:7.3f} {statistics.median(ts):9.2f}")
        for i, v in enumerate((r, p, m)): tot[i] += v * len(labelled)
        tot_n += len(labelled)
    results[aname] = [v / tot_n for v in tot]
    r, p, m = results[aname]
    print(f"{aname:26} {'OVERALL':12} {r:8.2f} {p:7.2f} {m:6.3f} {1-m:7.3f}")

# format comparison: same records, same questions, different containers.
# Each format gets plain BM25 over its natural chunks; capri uses the shipped
# hybrid. Returned chars = context an agent would read for the top-3 slice.
import json as _json
def bm25_texts(texts, q, top=10):
    docs = [toks(t) for t in texts]
    df = Counter(t for d in docs for t in set(d)); N = len(docs) or 1
    avg = sum(len(d) for d in docs) / N if docs else 1; out = []
    for i, d in enumerate(docs):
        tf = Counter(d); s = 0.0
        for t in set(toks(q)):
            if t in tf:
                idf = math.log(1 + (N - df[t] + .5) / (df[t] + .5))
                s += idf * tf[t] * 2.2 / (tf[t] + 1.2 * (.25 + .75 * len(d) / avg))
        if s: out.append((s, i))
    return [i for _, i in sorted(out, key=lambda x: -x[0])[:top]]

print("\nformat comparison (adversarial+stale records, same 40 questions)")
fmt_rows = {}
for sname, recs, labelled in (SETS[0], SETS[2]):
    md_lines = [f"- [{r['kind']}/{r.get('ev','?')}] {r['body']} (triggers: {','.join(r['triggers'])})"
                for r in recs]
    md_text = "\n".join(md_lines)
    js_objs = [{"id": r["id"], "kind": r["kind"], "ev": r.get("ev"),
                "triggers": r["triggers"], "body": r["body"]} for r in recs]
    yaml_chunks = [f"- id: {r['id']}\n  kind: {r['kind']}\n  ev: {r.get('ev')}\n"
                   f"  triggers: [{', '.join(r['triggers'])}]\n  body: {r['body']}" for r in recs]
    rag_chunks = [md_text[i:i+280] for i in range(0, len(md_text), 240)]
    id2idx = {r["id"]: i for i, r in enumerate(recs)}
    formats = [
        ("markdown lines + bm25", len(md_text),
         lambda q: [(i, len(md_lines[i])) for i in bm25_texts(md_lines, q)]),
        ("json records + bm25", len(_json.dumps(js_objs)),
         lambda q: [(i, len(_json.dumps(js_objs[i]))) for i in
                    bm25_texts([_json.dumps(o) for o in js_objs], q)]),
        ("yaml entries + bm25", len("\n".join(yaml_chunks)),
         lambda q: [(i, len(yaml_chunks[i])) for i in bm25_texts(yaml_chunks, q)]),
        ("rag 280-char chunks + bm25", len(md_text),
         lambda q: [(i, len(rag_chunks[i])) for i in bm25_texts(rag_chunks, q)]),
        ("capri hybrid (shipped)", sum(len(r["body"]) + 24 for r in recs),
         lambda q: [(id2idx[r["id"]], len(r["body"])) for r in query(recs, q, top=10)]),
    ]
    for fname, storage, fn in formats:
        rec3 = mrr = chars = 0.0
        for q, want in labelled:
            want = want if isinstance(want, set) else {want}
            want_idx = {id2idx[w] for w in want}
            hits = fn(q)
            if fname.startswith("rag"):  # chunk counts if it holds the target body start
                bodies = {recs[i]["body"][:28] for i in want_idx}
                ranks = [k + 1 for k, (i, _) in enumerate(hits)
                         if any(b in rag_chunks[i] for b in bodies)]
            else:
                ranks = [k + 1 for k, (i, _) in enumerate(hits) if i in want_idx]
            rec3 += bool(ranks and ranks[0] <= 3)
            mrr += 1 / ranks[0] if ranks else 0
            chars += sum(c for _, c in hits[:3])
        n = len(labelled)
        row = fmt_rows.setdefault(fname, [0, 0, 0, 0, 0])
        row[0] += rec3; row[1] += mrr; row[2] += chars; row[3] += n; row[4] += storage
for fname, (rec3, mrr, chars, n, storage) in fmt_rows.items():
    print(f"{fname:28} recall@3={rec3/n:.2f} MRR={mrr/n:.3f} "
          f"avg top-3 chars={chars/n:.0f} storage={storage} chars")

# optional fuzzy rescue: typo questions, off by default
typos = [(t[:2] + t[3] + t[2] + t[4:], w) for t, w in
         [(q, w) for q, w in SETS[0][2]]]
for label, kw in [("capri default", {}), ("capri fuzzy=True (optional)", {"fuzzy": True})]:
    r, p, m = metrics(lambda recs, q, kw=kw: query(recs, q, top=10, **kw), SETS[0][1], typos)
    print(f"typo questions, {label}: recall@3={r:.2f} MRR={m:.3f}")

# optional extensions, small identical-task checks (each on vs off)
ext = parse("@1 f ev=verified src=a scope=work !email Email guidance for work here\n"
            "@2 f ev=verified src=a scope=home !email Email guidance for home here\n"
            "@3 f ev=verified src=a sup=1 !email Email guidance updated version here\n"
            "@4 g ev=verified src=a !email Gate: confirm before sending email\n")
print("\noptional extensions (same 1 question each, on vs off)")
print("synonym mail->email:", len(query(ext, "mail")), "->",
      len(query(ext, "mail", synonyms={"mail": ["email"]})))
print("scope=home ids:", [r["id"] for r in query(ext, "email", scope="home", top=9)],
      "(unscoped records stay global)")
print("superseded @1 hidden:", "1" not in [r["id"] for r in query(ext, "email", top=9)],
      "| shown with include_superseded:",
      "1" in [r["id"] for r in query(ext, "email", top=9, include_superseded=True)])
print("gates_first top:", query(ext, "email", gates_first=True)[0]["id"],
      "| default top:", query(ext, "email")[0]["id"])
for tier in ("L1", "L2", "L3", "L4"):
    hits = query(SETS[0][1], SETS[0][2][0][0], tier=tier)
    print(f"tier {tier}: {len(hits)} records, {sum(len(r['body']) for r in hits)} body chars")

# latency at scale: single-shot scan vs prebuilt index, 5000 records
big = parse("\n".join(
    f"@{i} f ev=verified !topic{i%50},common Record {i} about topic{i%50} with ordinary filler words for length"
    for i in range(5000)) + "\n")
assert validate("\n".join(f"@{i} f ev=verified !t{i} body text here" for i in range(10))) == []
for label, arg in [("query(list) 5000 recs", big), ("query(index) 5000 recs", index(big))]:
    ts = []
    for i in range(30):
        t0 = time.perf_counter(); query(arg, f"topic{i%50} common", top=3)
        ts.append((time.perf_counter() - t0) * 1000)
    print(f"{label}: median {statistics.median(ts):.2f} ms/query")

legacy, shipped = results["1 legacy-bm25"], results["5 hybrid-full (shipped)"]
plain_legacy = metrics(ARCHS[0][1], SETS[1][1], SETS[1][2])[0]
plain_shipped = metrics(ARCHS[4][1], SETS[1][1], SETS[1][2])[0]
ok = shipped[0] > legacy[0] and shipped[2] > legacy[2] and plain_shipped >= plain_legacy
print(f"default check: hybrid recall {legacy[0]:.2f}->{shipped[0]:.2f}, "
      f"MRR {legacy[2]:.3f}->{shipped[2]:.3f} vs legacy, plain recall "
      f"{plain_legacy:.2f}->{plain_shipped:.2f}: " + ("kept" if ok else "needs another look"))
sys.exit(0 if ok else 1)
