#!/usr/bin/env python3
"""Reproducible retrieval benchmark: capri records vs whole-file / grep / BM25 /
JSON / YAML / RAG-chunk, on a seeded synthetic corpus with gold labels.

Honesty box: synthetic corpus => this measures the *harness + format overheads*
(token cost of returned context, attribution, stale handling), not real-world
superiority. Same underlying facts in every system; only rendering/retrieval
unit differs. Latency on a tiny corpus is noise-dominated; reported anyway.
Deterministic: seed fixed, no wall-clock in corpus, sorted iteration.
"""
import argparse, collections, json, math, os, random, statistics, time
import capri as C

TOPICS = [
 ("merge gate","squash merge requires green checks clean main expected head guard"),
 ("claim lease","acquire claim before shared work lease expiry owner release duplicate"),
 ("token budget","tokens per successful task cost budget swarm agents declare"),
 ("license cleanroom","gpl license copy adapt reject provenance notice distribution"),
 ("discord style","discord direct messages no reply ping server style stop clocked"),
 ("media pilot","image pilot references verdict budget generate one defect iteration"),
 ("chess fairplay","chess engine never against humans bots only fair play"),
 ("notion frozen","notion frozen local markdown canonical never write mirror"),
 ("backup manifest","backup manifest detects drift not a backup off vm copy restore"),
 ("voice pilot","kokoro voice stock clone permission identical energy"),
 ("trading demo","xauusd pine demo historical only never live recommendation journal"),
 ("exam study","exam tap only drills topics separated fast study typing"),
]
DISTRACT = "general notes meeting summary update status miscellaneous archive overview"

def gen_corpus(seed=42, files=12, per_file=25):
    """Records with gold topic; plus stale twins, contradictions, keyword-stuffed
    distractors, identifier records. Returns (docs_as_record_lists, queries)."""
    rng=random.Random(seed); docs=[]; queries=[]
    rid=0
    for fi in range(files):
        recs=[]
        for j in range(per_file):
            topic,words=TOPICS[(fi*per_file+j)%len(TOPICS)]
            kind=rng.choice("nrgs tp".replace(" ",""))
            variant=rng.choice(["alpha","bravo","charlie","delta","echo"])
            text=f"{topic} {variant}: {words} detail{fi}-{j} marker{fi}x{j}"
            recs.append(C.Record(rid,kind,0,j+1,[],text,f"synth{fi}.capri",j+3)); rid+=1
        # stale twin + contradiction + stuffed distractor per file
        topic,words=TOPICS[fi%len(TOPICS)]
        recs.append(C.Record(rid,"n",0,900,["superseded"],
            f"{topic} old rule superseded historical: {words} obsolete",f"synth{fi}.capri",99)); rid+=1
        recs.append(C.Record(rid,"r",0,901,[],
            f"never {topic}: forbidden banned opposite of current {words}",f"synth{fi}.capri",100)); rid+=1
        recs.append(C.Record(rid,"n",0,902,[],
            (" ".join(words.split()*4))+f" {DISTRACT} stuffed",f"synth{fi}.capri",101)); rid+=1
        docs.append(recs)
    allr=[r for d in docs for r in d]
    # queries: gold = non-stale, non-contradiction, non-stuffed records of topic
    for ti,(topic,words) in enumerate(TOPICS):
        gold=[r.key for r in allr if r.text.startswith(topic+" ") and "superseded" not in r.text and "obsolete" not in r.text]
        queries.append({"q":topic+" "+words.split()[0],"gold":gold,"type":"normal"})
        queries.append({"q":words,"gold":gold,"type":"keyword"})
        queries.append({"q":f"what is current {topic} rule not superseded","gold":gold,"type":"adversarial-stale"})
        queries.append({"q":f"never {topic} forbidden","gold":gold,"type":"adversarial-negation"})
    # identifier queries
    for r in allr[::37]:
        queries.append({"q":f"@{r.id} marker","gold":[r.key],"type":"identifier"})
    queries.append({"q":"zzzqqq nonexistent topic","gold":[],"type":"no-answer"})
    return docs,queries

# ---- renderings / systems: each returns [(unit_key, source_keys, context_text, attribution_ok)]
def render_capri(rec): return f"@{rec.id} {rec.kind} {rec.file_idx}:{rec.src_line} {' '.join(rec.flags)} {rec.text}"
def render_json(rec): return json.dumps({"id":rec.id,"kind":rec.kind,"source":{"file":rec.path,
    "line":rec.src_line},"flags":rec.flags,"text":rec.text,"stale":rec.stale})
def render_yaml(rec): return (f"- id: {rec.id}\n  kind: {rec.kind}\n  source:\n    file: {rec.path}\n"
    f"    line: {rec.src_line}\n  flags: {rec.flags}\n  text: {rec.text}\n  stale: {str(rec.stale).lower()}")

class BM25Units:
    def __init__(self,units):  # units: (key, [source_keys], text, attribution_ok, stale)
        self.units=units
        fake=[C.Record(i,"n",0,0,[],u[2],u[0],0) for i,u in enumerate(units)]
        self.idx=C.Index(fake)
    def search(self,q,k=10,**kw):
        qt=C.tokens(q); scored=[]
        for i,u in enumerate(self.units):
            s,_=self.idx.score(i,qt,**kw)
            if s>0: scored.append((s,i))
        scored.sort(key=lambda x:(-x[0],x[1]))
        return [self.units[i] for _,i in scored[:k]]

def build_systems(docs):
    allr=[r for d in docs for r in d]
    systems={}
    # capri: BM25 over records, stale demoted (in capri.Index), exact @id boost
    capri_idx=C.Index(allr)
    def capri_search(q,k=10,**kw):
        return [(h["record"]["path"]+f"@{h['record']['id']}",
                 [h["record"]["path"]+f"@{h['record']['id']}"],
                 render_capri(allr[[r.key for r in allr].index(h["record"]["path"]+f"@{h['record']['id']}")]),
                 True, C.Record(**h["record"]).stale)
                for h in capri_idx.search(q,k=k,**kw)]
    systems["capri"]=capri_search
    # plain BM25 over bare text (no kind/flags/id/attribution in unit)
    bm=BM25Units([(r.key,[r.key],r.text,False,r.stale) for r in allr])
    systems["bm25"]=lambda q,k=10,**kw: bm.search(q,k,**kw)
    # grep: substring term count, file order tie-break, line units
    def grep(q,k=10,**kw):
        qt=[t for t in C.tokens(q)]; scored=[]
        for r in allr:
            s=sum(r.text.lower().count(t) for t in qt)
            if s: scored.append((-s,r.key,r))
        scored.sort(key=lambda x:(x[0],x[1]))
        return [(r.key,[r.key],r.text,False,r.stale) for _,_,r in scored[:k]]
    systems["grep"]=grep
    # whole-file: rank files by TF, return whole top files until k records covered
    def whole(q,k=10,**kw):
        qt=C.tokens(q); scored=[]
        for d in docs:
            text="\n".join(render_capri(r) for r in d)
            s=sum(text.lower().count(t) for t in qt)
            if s: scored.append((-s,d[0].path,d,text))
        scored.sort(key=lambda x:(x[0],x[1])); out=[]; covered=0
        for _,path,d,text in scored:
            out.append((path,[r.key for r in d],text,False,False)); covered+=len(d)
            if covered>=k: break
        return out
    systems["whole-file"]=whole
    for name,render in (("json",render_json),("yaml",render_yaml)):
        u=BM25Units([(r.key,[r.key],render(r),True,r.stale) for r in allr])
        systems[name]=(lambda u: lambda q,k=10,**kw: u.search(q,k,**kw))(u)
    # RAG chunk: 400-char windows, 100 overlap, over concatenated file text
    chunks=[]
    for d in docs:
        text="\n".join(render_capri(r) for r in d); pos=0; ci=0
        while pos<len(text):
            seg=text[pos:pos+400]
            src=[r.key for r in d if render_capri(r)[:40] in seg or r.text[:40] in seg]
            chunks.append((f"{d[0].path}#chunk{ci}",src,seg,False,False))
            pos+=300; ci+=1
    rag=BM25Units(chunks)
    systems["rag-chunk"]=lambda q,k=10,**kw: rag.search(q,k,**kw)
    return systems,allr

def metrics_for(search,queries,allr,reps=5):
    by_key={r.key:r for r in allr}
    agg=collections.defaultdict(list); lat=[]
    for q in queries:
        gold=set(q["gold"]); t0=time.perf_counter()
        for _ in range(reps): hits=search(q["q"],k=10)
        lat.append((time.perf_counter()-t0)*1000/reps)
        # flatten source keys in rank order, dedup
        ranked=[]; seen=set()
        for unit in hits:
            for sk in unit[1]:
                if sk not in seen: seen.add(sk); ranked.append(sk)
        if gold:
            for k in (1,3,5,10):
                agg[f"recall@{k}"].append(len(gold&set(ranked[:k]))/min(len(gold),k) if False else
                                          len(gold&set(ranked[:k]))/len(gold))
                agg[f"precision@{k}"].append(len(gold&set(ranked[:k]))/k)
            rr=next((1/(i+1) for i,sk in enumerate(ranked) if sk in gold),0.0)
            agg["mrr"].append(rr)
            if q["type"].startswith("adversarial"):
                agg["adversarial_recall@5"].append(len(gold&set(ranked[:5]))/len(gold))
        top10=ranked[:10]
        agg["false_positive_rate"].append(
            (len([s for s in top10 if s not in gold])/max(1,len(top10))) if top10 else 0.0)
        agg["stale_hit@3"].append(1.0 if any(by_key[s].stale for s in ranked[:3] if s in by_key) else 0.0)
        agg["contradiction_hit@3"].append(1.0 if any(
            by_key[s].text.startswith("never ") for s in ranked[:3] if s in by_key) else 0.0)
        agg["tokens_per_task"].append(sum(C.est_tokens(u[2]) for u in hits))
        agg["attribution_accuracy"].append(
            (sum(1 for u in hits if u[3])/len(hits)) if hits else 0.0)
    lat.sort()
    pct=lambda p: round(lat[min(len(lat)-1,int(p*len(lat)))],3)
    out={k:round(statistics.mean(v),4) for k,v in sorted(agg.items())}
    out.update({"latency_ms_p50":pct(.50),"latency_ms_p95":pct(.95),"latency_ms_p99":pct(.99),
                "queries":len(queries)})
    return out

def run(seed=42):
    docs,queries=gen_corpus(seed)
    systems,allr=build_systems(docs)
    results={name:metrics_for(fn,queries,allr) for name,fn in systems.items()}
    # ablations on capri
    capri=systems["capri"]
    abl={}
    abl["capri_full"]=results["capri"]
    abl["capri_no_stale_penalty"]=metrics_for(lambda q,k=10: capri(q,k=k,stale_penalty=1.0),queries,allr)
    abl["capri_exclude_stale"]=metrics_for(lambda q,k=10: capri(q,k=k,include_stale=False),queries,allr)
    abl["capri_no_idf"]=metrics_for(lambda q,k=10: capri(q,k=k,use_idf=False),queries,allr)
    abl["capri_no_len_norm"]=metrics_for(lambda q,k=10: capri(q,k=k,use_len=False),queries,allr)
    return {"seed":seed,"corpus":{"files":len(docs),"records":len(allr),"queries":len(queries),
            "query_types":dict(collections.Counter(q["type"] for q in queries))},
            "systems":results,"ablation":abl,
            "notes":["synthetic corpus: measures harness + format overhead, not real-world superiority",
                     "recall@k denominator = all gold (many per topic) so values are small by construction; compare across systems, not absolute",
                     "tokens/task = est. tokens of returned top-10 context (chars/4)",
                     "latency: mean of 5 reps/query, tiny corpus, noise-dominated",
                     "whole-file MRR is inflated: flattening a whole file puts some gold early; its tokens/task and precision tell the real story",
                     "identifier queries favour formats carrying @id in-unit (capri/json/yaml) over bare text (bm25/grep/rag)"]}

def to_md(res):
    cols=["recall@1","recall@3","recall@5","recall@10","precision@5","mrr",
          "false_positive_rate","stale_hit@3","contradiction_hit@3","attribution_accuracy",
          "adversarial_recall@5","tokens_per_task","latency_ms_p50","latency_ms_p95","latency_ms_p99"]
    lines=[f"# Benchmark (seed {res['seed']}, {res['corpus']})","",
           "| system | "+" | ".join(cols)+" |","|---|"+"|".join("---" for _ in cols)+"|"]
    for name,m in res["systems"].items():
        lines.append(f"| {name} | "+" | ".join(str(m.get(c,"-")) for c in cols)+" |")
    lines+=["","## Ablation (capri)","","| variant | recall@5 | mrr | stale_hit@3 | tokens/task |",
            "|---|---|---|---|---|"]
    for name,m in res["ablation"].items():
        lines.append(f"| {name} | {m['recall@5']} | {m['mrr']} | {m['stale_hit@3']} | {m['tokens_per_task']} |")
    lines+=["","## Notes"]+[f"- {n}" for n in res["notes"]]
    return "\n".join(lines)+"\n"

if __name__=="__main__":
    ap=argparse.ArgumentParser(); ap.add_argument("--seed",type=int,default=42)
    ap.add_argument("--out",default=os.path.join(os.path.dirname(__file__),"results"))
    a=ap.parse_args(); res=run(a.seed); os.makedirs(a.out,exist_ok=True)
    json.dump(res,open(os.path.join(a.out,"benchmark.json"),"w"),indent=2)
    open(os.path.join(a.out,"benchmark.md"),"w").write(to_md(res))
    print(to_md(res))
