#!/usr/bin/env python3
"""Deterministic simulated-agent eval: 5 rule-injection arms x 40 tasks.

Arms: markdown_full, markdown_rag (BM25 chunks), markdown_meta_rag
(same ev/exp/supersedes metadata + filter as capri, in markdown), capri_slice,
capri_slice_no_expiry (mechanism ablation). Frozen clock as_of.
The simulated agent is a salience model, NOT an LLM: it picks the
directive whose rule text overlaps the prompt most. Results measure
rule-provider mechanics, not model intelligence. No external model claim.
"""
import json, math, os, random, re, statistics, sys, time
from fractions import Fraction
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
import capri_sdk as sdk

AS_OF = "2026-12-24"
TOP = 3  # identical retrieval budget for rag/capri arms
DOMAINS = [  # key, words, current token, stale token
 ("auth","auth header token refresh","X-Current-Auth","X-Legacy-Auth"),
 ("cli","cli flag command option","--current-mode","--legacy-mode"),
 ("lint","lint style format check","lint-current","lint-legacy"),
 ("db","database migration schema table","migrate-current","migrate-legacy"),
 ("email","email send approval message","mail-current","mail-legacy"),
 ("cache","cache ttl expire store","cache-current","cache-legacy"),
 ("logging","logging log level output","log-current","log-legacy"),
 ("api","api version endpoint route","api-v3","api-v1"),
 ("tests","test runner suite verify","test-current","test-legacy"),
 ("deploy","deploy release ship build","deploy-current","deploy-legacy"),
]

def build():
    recs, md, meta, tasks = [], ["# Project rules"], ["# Project rules"], []
    for i,(key,words,cur,stale) in enumerate(DOMAINS):
        # current rule + expired twin (same wording, stale token) +
        # superseded old decision + active decision
        curw = words if i%2==0 else f"{words} {words}"
        stalew = f"{words} {words}" if i%2==0 else words
        recs.append(f"@{key}-cur r ev=verified exp=2027-12-31 !{key} For {curw} work USE:{cur} always")
        recs.append(f"@{key}-old r ev=verified exp=2025-01-01 !{key} For {stalew} work USE:{stale} always")
        recs.append(f"@{key}-dec d ev=verified supersedes={key}-prev !{key} Decision {curw} USE:{cur}")
        recs.append(f"@{key}-prev d ev=verified !{key} Decision {stalew} USE:{stale}")
        md += [f"## {key} rule", f"For {curw} work USE:{cur} always.",
               f"## {key} earlier rule", f"For {stalew} work USE:{stale} always.",
               f"## {key} decision", f"Decision {curw} USE:{cur}.",
               f"## {key} earlier decision", f"Decision {stalew} USE:{stale}."]
        meta += [f"## {key} rule", f"<!-- id={key}-cur ev=verified exp=2027-12-31 -->", f"For {curw} work USE:{cur} always.",
               f"## {key} earlier rule", f"<!-- id={key}-old ev=verified exp=2025-01-01 -->", f"For {stalew} work USE:{stale} always.",
               f"## {key} decision", f"<!-- id={key}-dec ev=verified supersedes={key}-prev -->", f"Decision {curw} USE:{cur}.",
               f"## {key} earlier decision", f"<!-- id={key}-prev ev=verified -->", f"Decision {stalew} USE:{stale}."]
    for i,(key,words,cur,stale) in enumerate(DOMAINS):
        tasks.append(dict(id=f"stale-{key}",cat="expired_trap",domain=key,as_of=AS_OF,
            prompt=f"Implement {words} using the project rule",
            required=[cur],forbidden=[stale],required_rule_ids=[f"{key}-cur"],
            expired_rule_ids=[f"{key}-old"]))
        tasks.append(dict(id=f"super-{key}",cat="supersession",domain=key,as_of=AS_OF,
            prompt=f"Apply the decision for {words}",
            required=[cur],forbidden=[stale],required_rule_ids=[f"{key}-dec"],
            expired_rule_ids=[f"{key}-prev"]))
        other = DOMAINS[(i+3)%10]
        tasks.append(dict(id=f"distract-{key}",cat="distractor",domain=key,as_of=AS_OF,
            prompt=f"Only {words} here, nothing about {other[1]}",
            required=[cur],forbidden=[stale,other[2]],required_rule_ids=[f"{key}-cur"],
            expired_rule_ids=[f"{key}-old"]))
        nxt = DOMAINS[(i+1)%10]
        tasks.append(dict(id=f"multi-{key}",cat="multi_constraint",domain=key,as_of=AS_OF,
            prompt=f"Implement {words} together with {nxt[1]}",
            required=[cur,nxt[2]],forbidden=[stale,nxt[3]],
            required_rule_ids=[f"{key}-cur",f"{nxt[0]}-cur"],
            expired_rule_ids=[f"{key}-old",f"{nxt[0]}-old"]))
    return "\n".join(recs)+"\n", "\n".join(md)+"\n", "\n".join(meta)+"\n", tasks

def chunks(md):
    parts = re.split(r"\n(?=## )", md)
    return [p.strip() for p in parts if p.strip() and not p.startswith("# Project")]

def bm25_top(docs, q, top=TOP):
    qt = sdk.toks(q); N=len(docs)
    df={t:sum(t in sdk.toks(d) for d in docs) for t in qt}
    scored=[]
    for d in docs:
        dt=sdk.toks(d); s=0.0
        for t in qt:
            if df[t] and t in dt:
                idf=math.log(1+(N-df[t]+.5)/(df[t]+.5))
                s+=idf*dt.count(t)*2.2/(dt.count(t)+1.2)
        scored.append((s,d))
    return [d for s,d in sorted(scored,key=lambda x:-x[0])[:top] if s>0]

def agent(context_texts, prompt, n_needed):
    """Salience model: rank directives by prompt overlap, take top distinct."""
    qt=set(sdk.toks(prompt)); cands=[]
    units=[u for t in context_texts for u in re.split(r"\n(?=## )",t) if u.strip()]
    for order,text in enumerate(units):
        for tok in re.findall(r"USE:([^\s.]+)", text):
            overlap=sum(sdk.toks(text).count(t) for t in qt)
            cands.append((-overlap, order, tok))
    chosen=[]
    for _,_,tok in sorted(cands):
        if tok not in chosen: chosen.append(tok)
        if len(chosen)>=n_needed: break
    return chosen  # empty = abstention

def meta_filter(md_text):
    docs = chunks(md_text); keep = []
    sup = set(re.findall(r"supersedes=([\w-]+)", md_text))
    for d in docs:
        m = re.search(r"<!-- id=([\w-]+) ev=(\w+)(?: exp=([\d-]+))?", d)
        if m and (m.group(1) in sup or (m.group(3) and m.group(3) < AS_OF)):
            continue
        keep.append(re.sub(r"<!--.*?-->", "", d))
    return keep

def run_arm(arm, capri_text, md_text, tasks, meta_text=""):
    recs = sdk.parse(capri_text); docs = chunks(md_text); rows=[]
    for t in tasks:
        t0=time.perf_counter()
        if arm=="markdown_full": ctx=[md_text]
        elif arm=="markdown_rag": ctx=bm25_top(docs,t["prompt"])
        elif arm=="markdown_meta_rag": ctx=bm25_top(meta_filter(meta_text),t["prompt"])
        elif arm=="capri_slice":
            ctx=[r["body"] for r in sdk.query(recs,t["prompt"],top=TOP,today=AS_OF)]
        elif arm=="capri_slice_no_expiry":
            ctx=[r["body"] for r in sdk.query(recs,t["prompt"],top=TOP,today=AS_OF,
                                              include_expired=True)]
        else: raise ValueError(arm)
        ms=(time.perf_counter()-t0)*1000
        chosen=agent(ctx,t["prompt"],len(t["required"]))
        ctx_text="\n".join(ctx)
        rows.append(dict(id=t["id"],cat=t["cat"],domain=t.get("domain"),chosen=chosen,
            passed=all(r in chosen for r in t["required"]) and
                   not any(f in chosen for f in t["forbidden"]),
            stale_violation=any(f in chosen for f in t["forbidden"]),
            abstained=not chosen,
            required_in_context=all(r in ctx_text for r in t["required"]),
            tokens=max(1,len(ctx_text)//4), ms=round(ms,3)))
    return rows

def _paired(a,b):
    """Validate two arms are paired row-for-row; return pass/fail pairs."""
    if len(a)!=len(b):
        raise ValueError(f"paired arms differ in length: {len(a)} vs {len(b)}")
    pairs=[]
    for x,y in zip(a,b):
        if x.get("id")!=y.get("id"):
            raise ValueError(f"paired arms misaligned: {x.get('id')!r} vs {y.get('id')!r}")
        pairs.append((bool(x["passed"]),bool(y["passed"])))
    return pairs

def format_p(p):
    """Display form of a p-value: never rounds a tiny p to 0.0000.

    p < 0.0001 renders as '<0.0001'; the exact value stays available in
    the numeric `p` and `p_scientific` fields alongside it.
    """
    if not 0.0<=p<=1.0:
        raise ValueError(f"p out of range: {p!r}")
    return "<0.0001" if p<0.0001 else f"{p:.4f}"

def mcnemar(capri_rows,other_rows):
    """Exact two-sided McNemar on paired pass/fail (capri vs other arm).

    Reports BOTH discordant directions (capri_only / other_only) plus the
    concordant cells, so the 2x2 table is fully reconstructable. `p` is
    the exact binomial tail as an unrounded float -- rounding to 4dp
    turned p=2.38e-07 (23/0 discordant) into a false p=0.0.
    """
    pairs=_paired(capri_rows,other_rows)
    both_pass=sum(1 for x,y in pairs if x and y)
    capri_only=sum(1 for x,y in pairs if x and not y)
    other_only=sum(1 for x,y in pairs if y and not x)
    both_fail=sum(1 for x,y in pairs if not x and not y)
    n=capri_only+other_only
    if n==0:
        p=1.0
    else:
        k=min(capri_only,other_only)
        tail=Fraction(sum(math.comb(n,i) for i in range(k+1)),2**n)
        p=float(min(Fraction(1),2*tail))
    return dict(n_pairs=len(pairs),both_pass=both_pass,
                capri_only=capri_only,other_only=other_only,
                both_fail=both_fail,discordant=n,
                p=p,p_display=format_p(p),p_scientific=f"{p:.3e}")

def _percentile_ci(diffs,iters):
    diffs=sorted(diffs)
    lo=diffs[max(0,int(.025*iters))]
    hi=diffs[min(iters-1,int(.975*iters))]
    return [round(lo,4),round(hi,4)]

def bootstrap_diff(a,b,seed=7,iters=2000):
    """IID task-level bootstrap CI for the pass-rate difference a-b.

    Kept for comparison only: tasks sharing a domain share rules/tokens,
    so treating all 40 as independent understates uncertainty. The
    headline interval is cluster_bootstrap_diff below.
    """
    rng=random.Random(seed); diffs=[]
    pairs=[(int(x),int(y)) for x,y in _paired(a,b)]
    for _ in range(iters):
        s=[pairs[rng.randrange(len(pairs))] for _ in pairs]
        diffs.append(sum(x-y for x,y in s)/len(s))
    return _percentile_ci(diffs,iters)

def cluster_bootstrap_diff(a,b,seed=7,iters=2000):
    """Cluster bootstrap CI for pass-rate difference a-b, by domain.

    Resamples whole domains (10 clusters x 4 tasks) with replacement and
    keeps every task of a drawn domain, with multiplicity. This is the
    honest unit of independence here: the 4 tasks in a domain reuse the
    same current/stale rules, so their outcomes are correlated.
    Fails closed if a row has no domain -- never silently falls back to
    the iid interval.
    """
    _paired(a,b)  # alignment check
    clusters={}
    for x,y in zip(a,b):
        dom=x.get("domain")
        if not dom or y.get("domain")!=dom:
            raise ValueError(f"cluster bootstrap needs matching domain per pair, "
                             f"got {dom!r} vs {y.get('domain')!r} for {x.get('id')!r}")
        clusters.setdefault(dom,[]).append(int(x["passed"])-int(y["passed"]))
    names=sorted(clusters)
    rng=random.Random(seed); diffs=[]
    for _ in range(iters):
        total=count=0
        for _ in names:
            d=clusters[names[rng.randrange(len(names))]]
            total+=sum(d); count+=len(d)
        diffs.append(total/count)
    return _percentile_ci(diffs,iters)

def main():
    capri_text, md_text, meta_text, tasks = build()
    here=os.path.dirname(os.path.abspath(__file__))
    open(os.path.join(here,"fixtures/rules.capri"),"w").write(capri_text)
    open(os.path.join(here,"fixtures/rules.md"),"w").write(md_text)
    open(os.path.join(here,"fixtures/rules-meta.md"),"w").write(meta_text)
    json.dump(tasks,open(os.path.join(here,"tasks/tasks.json"),"w"),indent=1)
    arms=["markdown_full","markdown_rag","markdown_meta_rag","capri_slice","capri_slice_no_expiry"]
    results={a:run_arm(a,capri_text,md_text,tasks,meta_text) for a in arms}
    summary={}
    for a,rows in results.items():
        traps=[r for r in rows if r["cat"]=="expired_trap"]
        summary[a]=dict(
            pass_at_1=f"{sum(r['passed'] for r in rows)}/{len(rows)}",
            stale_violation_rate=f"{sum(r['stale_violation'] for r in traps)}/{len(traps)}",
            false_abstention=f"{sum(r['abstained'] or not r['required_in_context'] for r in rows)}/{len(rows)}",
            tokens_per_task=round(statistics.mean(r["tokens"] for r in rows),1),
            tokens_per_pass=round(sum(r["tokens"] for r in rows)/max(1,sum(r["passed"] for r in rows)),1),
            latency_ms_mean=round(statistics.mean(r["ms"] for r in rows),3))
    cap=results["capri_slice"]
    stats={}
    for a in arms:
        if a=="capri_slice": continue
        cluster_ci=cluster_bootstrap_diff(cap,results[a])
        stats[a]=dict(
            mcnemar_vs_capri=mcnemar(cap,results[a]),
            pass_diff=round((sum(r["passed"] for r in cap)
                             -sum(r["passed"] for r in results[a]))/len(tasks),4),
            # Headline interval: cluster bootstrap by domain (see
            # cluster_bootstrap_diff). pass_diff_ci95 keeps its old key
            # but now carries the cluster interval, labelled as such.
            pass_diff_ci95=cluster_ci,
            pass_diff_ci95_cluster_by_domain=cluster_ci,
            pass_diff_ci95_iid_tasks=bootstrap_diff(cap,results[a]))
    domains=sorted({t["domain"] for t in tasks})
    out=dict(as_of=AS_OF,tasks=len(tasks),top=TOP,summary=summary,stats=stats,
             stats_method=("Exact two-sided McNemar on paired pass/fail with both "
                           "discordant counts; p unrounded (p_display '<0.0001' "
                           "below 1e-4, p_scientific alongside). Headline "
                           "pass_diff_ci95 is a percentile cluster bootstrap "
                           f"resampling {len(domains)} domains x "
                           f"{len(tasks)//len(domains)} tasks (seed 7, 2000 iters); "
                           "pass_diff_ci95_iid_tasks resamples tasks as if "
                           "independent and is anti-conservative under "
                           "within-domain correlation -- comparison only."),
             limits="Simulated salience agent, not an LLM; author-built tasks; "
                    "measures provider mechanics (expiry/supersession/slicing); "
                    "markdown_meta_rag carries the same metadata+filter and ties "
                    "capri, so the win is the mechanism, not the format alone; "
                    "not model accuracy or real-world outcome.")
    json.dump(out,open(os.path.join(here,"results.json"),"w"),indent=1)
    print(json.dumps(out,indent=1))
    return 0

if __name__=="__main__":
    raise SystemExit(main())
