#!/usr/bin/env python3
""".capri/1 core SDK: parse, validate, query, convert md/json/yaml <-> capri.
Record line: @<id> <kind> [ev=<evidence>] [exp=<date>] [src=<ptr>] [!trigger,trigger] body
Kinds: r rule, g gate, s skill, t state, p pointer, f fact, d decision, q question
Evidence stages: verified reported inferred unverified waived failed
Verbatim block: lines between ===verbatim=== and ===end=== preserved byte-exact.
Compact form (from_md): header `#capri/1 src=<ptr> eol=<0|1>` sets src/ev defaults
(ev defaults unverified, omitted when so), !triggers inherit until changed (!- clears),
and body `^<n>` references verbatim line n instead of duplicating it — storage
~1.0x source instead of ~2.16x (records+verbatim both carrying every body).
parse() resolves refs/defaults, so record dicts match the old expanded form.
Old expanded files (no header) parse unchanged. Stdlib only, vendor this file.

Security/integrity: metadata is only recognised as leading tokens before the
body, so body text can never spoof ev/exp/src/triggers; converters sanitise
ids/bodies/triggers so input cannot inject extra records or metadata;
malformed record lines, duplicate metadata, unterminated verbatim blocks and
impossible expiry dates are reported by validate() instead of silently
dropped; oversize input raises ValueError (see MAX_* limits).

Optional extensions (old files unaffected): `conf=<0..1>` explicit confidence,
negative triggers `!email,-spam` (record is suppressed when a query mentions
spam), query negation `-term`, char `budget=` and trust/budget tiers
`tier="L1".."L4"` (top/budget/confidence-floor presets), `scope=<name>`,
`supersedes=<id>` (alias `sup=`, hidden by default), `rev=<date>` review-by,
canonical fields supersedes/conf/tier=hot|warm|cold; aliases sup/trust=<0..1>/tier=L1..L4 accepted, unknown leading field= tokens flagged,
header `sha=<hash>` src-drift check, `explain()`, `index()` for repeated
queries, `fuzzy=True`/`synonyms={}` optional query expansion,
`dedupe()`/`duplicates()`/`contradictions()`/`lint()`/`provenance()`,
JSONL converters with common field-name mapping, markdown frontmatter
title/tags seeding in from_md.
Query is hybrid BM25(body) + exact-trigger boost, weighted by evidence-stage
confidence; failed and expired records are excluded unless explicitly included.
"""
import re, json, math, hashlib, sys, bisect
from collections import Counter, defaultdict
from datetime import date
KINDS=set("rgstp fdq".replace(" ","")); EV={"verified","reported","inferred","unverified","waived","failed"}
EV_CONF={"verified":1.0,"reported":0.8,"inferred":0.6,"unverified":0.4,"waived":0.2,"failed":0.0}
MAX_TEXT=10_000_000; MAX_LINE=100_000; MAX_RECORDS=200_000; MAX_TOP=1000
REC=re.compile(r'^@(\S+)\s+([a-z])\s+(.*)$'); REF=re.compile(r'^\^(\d+)$')
ESC=re.compile(r'^\\+===end===$'); META=re.compile(r'^(ev|exp|src|conf|trust|scope|sup|supersedes|rev|review|tier|cost)=(\S+)$')
FIELDLIKE=re.compile(r'^[a-z][a-z0-9_]*=\S+$')
ALIAS={'sup':'supersedes','review':'rev'}
META_LIKE={'confidence','expires','expiry','evidence','source','trigger','triggers','priority','prio','author','namespace','supersede','authority','status','sensitivity','hash','lang','valid_until','until'}
TIER_ALIAS={'L1':'hot','L2':'warm','L3':'warm','L4':'cold','hot':'hot','warm':'warm','cold':'cold'}
TRIG=re.compile(r'^!([\w\-äöüß,]+|-)$'); IDOK=re.compile(r'^[A-Za-z0-9][A-Za-z0-9_-]*$')
def _body_of(ln): return ln.strip().lstrip("-* ").strip()
def _parse(text):
    if not isinstance(text,str): raise TypeError("capri text must be str")
    if len(text)>MAX_TEXT: raise ValueError(f"input too large: {len(text)} chars > {MAX_TEXT}")
    recs=[]; verb=None; verb_done=None; compact=False; dsrc=None; eol=0; hsha=None; trig=[]; neg=[]; errs=[]
    for ln in text.splitlines():
        if len(ln)>MAX_LINE: raise ValueError(f"line too large: {len(ln)} chars > {MAX_LINE}")
        if verb is not None:
            if ln.strip()=="===end===":
                if verb_done is not None: errs.append("multiple verbatim blocks")
                verb_done=verb; verb=None; continue
            verb.append(ln[1:] if ESC.match(ln.strip()) else ln); continue
        if ln.strip()=="===verbatim===": verb=[]; continue
        if ln.startswith("#capri/1"):
            if recs or verb_done is not None: errs.append("misplaced header"); continue
            compact=True
            m=re.search(r'\bsrc=(\S+)',ln); dsrc=m.group(1) if m else None
            m=re.search(r'\beol=([01])',ln); eol=int(m.group(1)) if m else 0
            m=re.search(r'\bsha=([0-9a-f]{12})',ln); hsha=m.group(1) if m else None
            continue
        if ln.startswith("#capri/"):
            # e.g. legacy capri/3 index profile: different syntax and kind
            # semantics. Never silently misread it as capri/1.
            errs.append(f"unsupported format version: {ln.split()[0]} "
                        f"(this SDK reads capri/1; migrate legacy profiles first)")
            continue
        if not ln.strip() or ln.startswith("#"):
            continue  # blank lines and comments are the only non-record lines
        m=REC.match(ln)
        if not m:
            errs.append(f"unparsed line: {ln[:40]}")
            continue
        if len(recs)>=MAX_RECORDS: raise ValueError(f"too many records > {MAX_RECORDS}")
        rest=m.group(3); meta={}; seen=set(); pos=0
        for tm in re.finditer(r'\S+',rest):  # leading meta tokens only; body is never scanned
            tok=tm.group(0); mm=META.match(tok); tg=TRIG.match(tok)
            if mm:
                k=ALIAS.get(mm.group(1),mm.group(1)); v=mm.group(2)
                if k=='trust':
                    try: float(v); k='conf'
                    except ValueError: pass
                if k=='tier': v=TIER_ALIAS.get(v,v)
                if k in seen: errs.append(f"duplicate meta {k} @{m.group(1)}")
                seen.add(k); meta[k]=v
            elif FIELDLIKE.match(tok) and tok.split('=',1)[0] in META_LIKE:
                errs.append(f"unknown field {tok.split('=',1)[0]} @{m.group(1)}")
            elif FIELDLIKE.match(tok):
                break  # body text like timeout=30 is body, never dropped
            elif tg:
                if "!" in seen: errs.append(f"duplicate meta ! @{m.group(1)}")
                seen.add("!")
                parts=[] if tg.group(1)=="-" else tg.group(1).split(",")
                trig=[p for p in parts if p and not p.startswith("-")]
                neg=[p[1:] for p in parts if p.startswith("-") and len(p)>1]
            else: break
            pos=tm.end()
        if "!" not in seen and not compact: trig=[]; neg=[]
        if compact:
            meta.setdefault("ev","unverified")
            if dsrc: meta.setdefault("src",dsrc)
        cur={"id":m.group(1),"kind":m.group(2),"triggers":list(trig),"body":rest[pos:].strip(),**meta}
        if neg: cur["neg"]=list(neg)
        if "conf" in cur:
            try: cur["conf"]=float(cur["conf"])
            except ValueError: pass  # validate() flags it
        recs.append(cur)
    if verb is not None: errs.append("unterminated verbatim block")
    vlines=verb_done; vtext=None
    if vlines is not None:
        vtext="\n".join(vlines)+("\n" if eol else "")
        for r in recs:
            m=REF.match(r["body"])
            if m and int(m.group(1))<len(vlines): r["body"]=_body_of(vlines[int(m.group(1))])
        if recs: recs[-1]["verbatim"]=vtext
    if hsha and (vtext is None or hashlib.sha256(vtext.encode()).hexdigest()[:12]!=hsha):
        errs.append("src drift: verbatim hash mismatch")
    return recs,vtext,errs
def parse(text): return _parse(text)[0]
def verbatim(text): return _parse(text)[1]  # byte-exact source, or None
def _valid_date(s):
    try: date.fromisoformat(s); return bool(re.fullmatch(r'\d{4}-\d{2}-\d{2}',s))
    except (ValueError,TypeError): return False
def validate(text, today=None, strict=False):
    """Schema errors as strings; [] means valid. strict=True also requires
    evidence, triggers, provenance src for verified/reported, and unique bodies."""
    today=today or date.today().isoformat()
    try: recs,_,errs=_parse(text)
    except ValueError as e: return [str(e)]
    errs=list(errs); seen=set(); bodies={}
    if not recs: errs.append("no records")
    for r in recs:
        if r["id"] in seen: errs.append(f"dupe id {r['id']}")
        seen.add(r["id"])
        if not IDOK.match(r["id"]): errs.append(f"bad id {r['id']}")
        if r["kind"] not in KINDS: errs.append(f"bad kind {r['id']}")
        if "ev" in r and r["ev"] not in EV: errs.append(f"bad evidence {r['id']}")
        if "conf" in r and not (isinstance(r["conf"],float) and 0<=r["conf"]<=1):
            errs.append(f"bad conf {r['id']}")
        if "exp" in r:
            if not _valid_date(r["exp"]): errs.append(f"bad expiry {r['id']}")
            elif r["exp"]<today: errs.append(f"expired {r['id']}")
        if "rev" in r and not _valid_date(r["rev"]): errs.append(f"bad review date {r['id']}")
        if "tier" in r and r["tier"] not in ("hot","warm","cold"): errs.append(f"bad tier {r['id']}")
        if "trust" in r and r["trust"] not in ("system","repo","user","external"): errs.append(f"bad trust {r['id']}")
        if r.get("trust")=="external" and r["kind"] in ("g","r"): errs.append(f"untrusted policy {r['id']}")
        if "cost" in r and not str(r["cost"]).isdigit(): errs.append(f"bad cost {r['id']}")
        if REF.match(r["body"]): errs.append(f"bad ref {r['id']}")
        elif not r["body"]: errs.append(f"empty body {r['id']}")
        if strict:
            if "ev" not in r: errs.append(f"missing evidence {r['id']}")
            if not r["triggers"]: errs.append(f"missing triggers {r['id']}")
            if r.get("ev") in ("verified","reported") and not r.get("src"):
                errs.append(f"missing provenance src {r['id']}")
            key=" ".join(toks(r["body"]))
            if key and key in bodies: errs.append(f"duplicate body {r['id']} ={bodies[key]}")
            bodies.setdefault(key,r["id"])
            if "rev" in r and _valid_date(r["rev"]) and r["rev"]<today:
                errs.append(f"review due {r['id']}")
    ids={r["id"] for r in recs}; by={r["id"]:r for r in recs}
    for r in recs:
        for t in str(r.get("supersedes","")).split(","):
            if not t: continue
            if t not in ids or t==r["id"]: errs.append(f"bad supersedes {r['id']}->{t}")
            elif not _can_supersede(r,by[t]): errs.append(f"unauthorized supersedes {r['id']}->{t} (external or weaker evidence cannot retire a record)")
    return errs
STOP={'the','a','an','and','or','of','to','in','is','are','for','on','with','without','when','what','how','this','that','it','be','as','at','by','from','der','die','das','und','oder','ist','im','am','ein','eine','mit','für','von','zu','den','dem','des'}
def toks(t): return [w for w in re.findall(r'[^\W_]{2,}',t.lower(),re.UNICODE) if w not in STOP]
EV_RANK={'failed':0,'waived':1,'unverified':2,'inferred':3,'reported':4,'verified':5}
def _can_supersede(r,target=None):
    # External/unverified/inferred/failed records never retire others;
    # superseder evidence must be >= target evidence.
    if r.get('trust')=='external': return False
    if r.get('ev') not in ('verified','reported'): return False
    if target is not None and EV_RANK.get(r.get('ev'),2)<EV_RANK.get(target.get('ev'),2): return False
    return True
def _superseded_ids(recs):
    by={r['id']:r for r in recs}
    return {t for r in recs for t in str(r.get('supersedes','')).split(',')
            if t and _can_supersede(r,by.get(t))}
def confidence(r):
    c=r.get("conf")
    if isinstance(c,(int,float)) and 0<=c<=1: return float(c)
    return EV_CONF.get(r.get("ev"),EV_CONF["unverified"])
def provenance(r):
    return {"id":r["id"],"src":r.get("src"),"ev":r.get("ev"),"exp":r.get("exp"),
            "confidence":confidence(r)}
class Index:
    """Precomputed postings for repeated queries over the same records."""
    def __init__(self,recs):
        self.recs=list(recs); self.post={}; self.tpost={}
        self.norm=[]; self.trig=[]; self.neg=[]; self.conf=[]
        lens=[]
        for i,r in enumerate(self.recs):
            d=toks(r["body"]); lens.append(len(d))
            for t,c in Counter(d).items():
                p=self.post.get(t)
                if p is None: self.post[t]=([i],[c])
                else: p[0].append(i); p[1].append(c)
            tt={p for t in r.get("triggers",[]) for p in t.lower().split("-") if len(p)>=2}
            self.trig.append(tt)
            for t in tt: self.tpost.setdefault(t,[]).append(i)
            self.neg.append({p for t in r.get("neg",[]) for p in t.lower().split("-") if len(p)>=2})
            self.conf.append(confidence(r))
        self.superseded=_superseded_ids(self.recs)
        self.N=len(self.recs); avg=(sum(lens)/self.N) if self.N else 1
        avg=avg or 1
        self.norm=[1.2*(.25+.75*n/avg) for n in lens]
        self.df={t:len(ids) for t,(ids,_) in self.post.items()}
        for t,ids in self.tpost.items():  # df = body docs union trigger docs
            self.df[t]=len(set(self.post[t][0])|set(ids)) if t in self.post else len(ids)
    def _idf(self,t):
        df=self.df.get(t,0)
        return math.log(1+(self.N-df+.5)/(df+.5)) if df else 0.0
def index(recs): return Index(recs)
def _edit(a,b,cap=2):
    if abs(len(a)-len(b))>cap: return cap+1
    prev=list(range(len(b)+1))
    for i,ca in enumerate(a,1):
        cur=[i]+[0]*len(b)
        for j,cb in enumerate(b,1):
            cur[j]=min(prev[j]+1,cur[j-1]+1,prev[j-1]+(ca!=cb))
        if min(cur)>cap: return cap+1
        prev=cur
    return prev[-1]
def _expand(term,vocab):
    """Near terms by edit distance, for optional fuzzy rescue."""
    cap=1 if len(term)<=4 else 2
    scored=[(_edit(term,v,cap),v) for v in vocab if abs(len(v)-len(term))<=cap]
    return [v for d,v in sorted(scored) if d<=cap][:3]
TIERS={"L1":{"top":2,"budget":240,"min_confidence":0.8},
       "L2":{"top":3,"budget":600,"min_confidence":0.4},
       "L3":{"top":5,"budget":1500,"min_confidence":0.2},
       "L4":{"top":10,"budget":None,"min_confidence":0.0}}
def _rank(recs,q,top=None,budget=None,trigger_boost=1.0,confidence_weight=True,
          include_failed=False,include_expired=False,today=None,fuzzy=False,
          scope=None,synonyms=None,gates_first=True,include_superseded=False,
          tier=None,min_confidence=0.0):
    if tier is not None:
        tier={"hot":"L1","warm":"L2","cold":"L4"}.get(tier,tier)
        if tier not in TIERS: raise ValueError(f"unknown tier {tier}")
        top=TIERS[tier]["top"] if top is None else top
        budget=TIERS[tier]["budget"] if budget is None else budget
        min_confidence=max(min_confidence,TIERS[tier]["min_confidence"])
    top=3 if top is None else top
    today=today or date.today().isoformat()
    negq={w for w in re.findall(r'(?:^|\s)-([^\W_]{2,})',q.lower(),re.UNICODE) if w not in STOP}
    qt=list(dict.fromkeys(t for t in toks(q) if t not in negq)); qtset=set(qt)
    top=max(0,min(int(top),MAX_TOP))
    if not qt or not top: return []
    if (fuzzy or synonyms) and not isinstance(recs,Index): recs=Index(recs)  # vocab needed
    if not isinstance(recs,Index):  # single-shot scan: count query terms only
        recs=list(recs); N=len(recs); df=Counter(); rows=[]; total=0
        superseded=_superseded_ids(recs)
        for r in recs:
            d=toks(r["body"]); total+=len(d)
            tf={t:0 for t in qt}; hit=False
            for t in d:
                if t in tf: tf[t]+=1
                if t in negq: hit=True
            tt={p for t in r.get("triggers",[]) for p in t.lower().split("-") if len(p)>=2}
            for t in qt:
                if tf[t] or t in tt: df[t]+=1
            rows.append((r,len(d),tf,tt,hit or bool(tt&negq)))
        avg=(total/N if N else 1) or 1; out=[]
        for r,n,tf,tt,neghit in rows:
            if neghit: continue
            if not include_failed and r.get("ev")=="failed": continue
            if not include_expired and "exp" in r and (not _valid_date(r["exp"]) or r["exp"]<today): continue
            if scope and r.get("scope") not in (None,scope): continue
            if not include_superseded and r["id"] in superseded: continue
            nt={p for t in r.get("neg",[]) for p in t.lower().split("-") if len(p)>=2}
            if nt & qtset: continue
            bm=0.0; tg=0.0; terms={}; covered=set()
            for t in qt:
                if not df[t]: continue
                idf=math.log(1+(N-df[t]+.5)/(df[t]+.5))
                if tf[t]:
                    c=idf*tf[t]*2.2/(tf[t]+1.2*(.25+.75*n/avg)); bm+=c; covered.add(t)
                    terms[t]={"tf":tf[t],"idf":round(idf,4),"contrib":round(c,4)}
                if t in tt: tg+=trigger_boost*idf; covered.add(t)
            conf=confidence(r)
            if conf<min_confidence: continue
            mult=(0.25+0.75*conf) if confidence_weight else 1.0
            score=(bm+tg)*mult
            if score>0: out.append({"rec":r,"score":score,"bm25":bm,"trigger":tg,
                                    "confidence":conf,"coverage":len(covered)/len(qt),"terms":terms})
        out.sort(key=lambda x:(x["rec"]["kind"]!="g" if gates_first else False,-x["score"]))
        if budget is None: return out[:top]
        picked=[]; used=0
        for x in out:
            if len(picked)>=top: break
            if used+len(x["rec"]["body"])<=max(0,int(budget)):
                picked.append(x); used+=len(x["rec"]["body"])
        return picked
    idx=recs; qw={t:1.0 for t in qt}; source={t:t for t in qt}; qn=len(qt)
    if fuzzy:  # rescue out-of-vocabulary terms only, at half weight
        for t in list(qt):
            if idx.df.get(t,0)==0:
                for v in _expand(t,idx.df):
                    if v not in qw: qt.append(v); qw[v]=0.5; source[v]=t
        qtset=set(qt)
    if synonyms:  # caller-supplied map, half weight
        for t in list(qt):
            for v in synonyms.get(t,[]):
                if v not in qw: qt.append(v); qw[v]=0.5; source[v]=t
        qtset=set(qt)
    bm={}; tg={}
    for t in qt:
        idf=idx._idf(t)*qw[t]
        ids,tfs=idx.post.get(t,([],[]))
        for i,tf in zip(ids,tfs):
            bm[i]=bm.get(i,0.0)+idf*tf*2.2/(tf+idx.norm[i])
        if trigger_boost:
            for i in idx.tpost.get(t,()): tg[i]=tg.get(i,0.0)+trigger_boost*idf
    excluded=set()
    for t in negq:
        excluded.update(idx.post.get(t,([],[]))[0]); excluded.update(idx.tpost.get(t,()))
    out=[]
    for i in bm.keys()|tg.keys():
        if i in excluded: continue
        r=idx.recs[i]
        if not include_failed and r.get("ev")=="failed": continue
        if not include_expired and "exp" in r and (not _valid_date(r["exp"]) or r["exp"]<today): continue
        if scope and r.get("scope") not in (None,scope): continue
        if not include_superseded and r["id"] in idx.superseded: continue
        if idx.neg[i] & qtset: continue
        conf=idx.conf[i]
        if conf<min_confidence: continue
        mult=(0.25+0.75*conf) if confidence_weight else 1.0
        score=(bm.get(i,0.0)+tg.get(i,0.0))*mult
        if score>0: out.append((score,i))
    out.sort(key=lambda x:(idx.recs[x[1]]["kind"]!="g" if gates_first else False,-x[0]))
    picked=[]; used=0
    for score,i in out:
        if len(picked)>=top: break
        r=idx.recs[i]
        if budget is not None:
            if used+len(r["body"])>max(0,int(budget)): continue
            used+=len(r["body"])
        terms={}; covered=set()
        for t in qt:
            ids,tfs=idx.post.get(t,([],[]))
            # tf lookup only for picked hits (explain detail)
            p=bisect.bisect_left(ids,i)
            if p<len(ids) and ids[p]==i:
                idf=idx._idf(t); tf=tfs[p]
                terms[t]={"tf":tf,"idf":round(idf,4),
                          "contrib":round(idf*tf*2.2/(tf+idx.norm[i]),4)}; covered.add(t)
            if t in idx.trig[i]: covered.add(t)
        picked.append({"rec":r,"score":score,"bm25":bm.get(i,0.0),"trigger":tg.get(i,0.0),
                       "confidence":idx.conf[i],
                       "coverage":len({source[t] for t in covered})/qn,"terms":terms})
    return picked
def query(recs,q,top=None,**kw): return [x["rec"] for x in _rank(recs,q,top,**kw)]
def explain(recs,q,top=None,**kw):
    """Ranked hits with score breakdown: bm25 + trigger, confidence, coverage."""
    return [{"id":x["rec"]["id"],"kind":x["rec"]["kind"],"score":round(x["score"],4),
             "bm25":round(x["bm25"],4),"trigger":round(x["trigger"],4),
             "confidence":x["confidence"],"coverage":round(x["coverage"],3),
             "terms":x["terms"],"body":x["rec"]["body"]} for x in _rank(recs,q,top,**kw)]
def coverage(hits,q):
    """Sufficiency: fraction of query terms covered by the returned slice."""
    qt=set(toks(q))
    if not qt: return 1.0
    got=set()
    for r in hits:
        got.update(toks(r["body"]))
        for t in r.get("triggers",[]): got.update(toks(t))
    return len(qt&got)/len(qt)
def _pairs(recs,threshold):
    sets=[set(toks(r["body"])) for r in recs]; inv=defaultdict(list)
    for i,s in enumerate(sets):
        for t in s: inv[t].append(i)
    cand=set(); cap=max(20,len(recs)//20)
    for ids in inv.values():
        if len(ids)>cap: continue  # common token: no signal, avoids O(n^2) blowup
        for a in range(len(ids)):
            for b in range(a+1,len(ids)): cand.add((ids[a],ids[b]))
    exact=defaultdict(list)
    for i,r in enumerate(recs): exact[" ".join(toks(r["body"]))].append(i)
    for ids in exact.values():
        for a in range(len(ids)):
            for b in range(a+1,len(ids)): cand.add((ids[a],ids[b]))
    for a,b in sorted(cand):
        u=sets[a]|sets[b]; j=len(sets[a]&sets[b])/len(u) if u else 1.0
        if j>=threshold: yield a,b,j
def duplicates(recs,threshold=0.9):
    """Groups of ids whose bodies are exact/near duplicates (Jaccard>=threshold)."""
    parent=list(range(len(recs)))
    def find(x):
        while parent[x]!=x: parent[x]=parent[parent[x]]; x=parent[x]
        return x
    for a,b,_ in _pairs(recs,threshold): parent[find(a)]=find(b)
    groups=defaultdict(list)
    for i,r in enumerate(recs): groups[find(i)].append(r["id"])
    return [g for g in groups.values() if len(g)>1]
def dedupe(recs,threshold=0.9):
    """Keep the highest-confidence record per duplicate group, original order."""
    drop=set()
    byid={r["id"]:r for r in recs}; pos={r["id"]:n for n,r in enumerate(recs)}
    for g in duplicates(recs,threshold):
        keep=max(g,key=lambda i:(confidence(byid[i]),-pos[i]))
        drop.update(i for i in g if i!=keep)
    return [r for r in recs if r["id"] not in drop]
NEGWORDS={"never","not","no","without","none"}
def contradictions(recs,threshold=0.6):
    """Candidate contradictions: similar bodies with opposing evidence or a
    negation flip. Heuristic candidates for review, not proof."""
    out=[]
    for a,b,j in _pairs(recs,threshold):
        ra,rb=recs[a],recs[b]; reasons=[]
        if {ra.get("ev"),rb.get("ev")} & {"failed"} and {ra.get("ev"),rb.get("ev")} & {"verified","reported"}:
            reasons.append("opposing evidence")
        na=bool(set(toks(ra["body"]))&NEGWORDS); nb=bool(set(toks(rb["body"]))&NEGWORDS)
        if na!=nb: reasons.append("negation flip")
        if reasons: out.append({"a":ra["id"],"b":rb["id"],"overlap":round(j,3),"reason":", ".join(reasons)})
        if len(out)>=1000: break
    return out
def lint(text,today=None):
    """validate() plus contradiction candidates and review-due notes."""
    today=today or date.today().isoformat(); out=validate(text,today=today)
    try: recs=parse(text)
    except ValueError: return out
    out+=[f"conflict {c['a']}~{c['b']}: {c['reason']} (overlap {c['overlap']})"
          for c in contradictions(recs)]
    out+=[f"review due {r['id']}" for r in recs
          if "rev" in r and _valid_date(r["rev"]) and r["rev"]<today]
    return out
def _san_src(s): return re.sub(r'[^A-Za-z0-9._/-]','_',str(s)) or "doc"
def from_md(text,src="doc.md"):
    if len(text)>MAX_TEXT: raise ValueError(f"input too large: {len(text)} chars > {MAX_TEXT}")
    recs=[]; head=""; n=0; prev_trig=None; fm_end=-1; fm_tags=[]
    lines=text.splitlines()
    if lines and lines[0].strip()=="---":  # YAML frontmatter: title/tags seed records
        for j in range(1,min(len(lines),50)):
            if lines[j].strip()=="---": fm_end=j; break
            m=re.match(r'^(title|tags):\s*(.+)$',lines[j])
            if m and m.group(1)=="title": head=m.group(2).strip(" \"'")
            if m and m.group(1)=="tags":
                fm_tags=toks(m.group(2).replace("["," ").replace("]"," "))[:3]
    for i,ln in enumerate(lines):
        if i<=fm_end: continue
        if ln.startswith("#"): head=ln.lstrip("# ").strip(); continue
        s=_body_of(ln)
        if re.fullmatch(r'[|\s:\-]+',s or "-"): continue
        if len(s)<12 and not (ln.strip()[:1] in "-*" and len(s)>=4): continue
        n+=1; low=(head+" "+s).lower()
        kind="g" if re.search(r'\b(never|must|gate|approval|stop)\b',low) else "r" if re.search(r'\brule\b',low) else "f"
        # never auto-label evidence from prose keywords: converted = unverified
        trig=",".join((fm_tags or toks(head)[:3]))
        rec=f"@{n} {kind}"
        if trig!=prev_trig: rec+=f" !{trig}" if trig else " !-"; prev_trig=trig
        recs.append(rec+f" ^{i}")
    eol=1 if text.endswith("\n") else 0
    esc=[("\\"+ln if re.match(r'^\\*===end===$',ln.strip()) else ln) for ln in text.splitlines()]
    digest=hashlib.sha256(text.encode()).hexdigest()[:12]
    return (f"#capri/1 src={_san_src(src)} eol={eol} sha={digest}\n"+"\n".join(recs)
            +("\n" if recs else "")+"===verbatim===\n"+"\n".join(esc)
            +("\n" if esc else "")+"===end===\n")
def _san_id(v,fallback):
    s=re.sub(r'[^A-Za-z0-9_-]','-',str(v)).strip('-')
    return s if IDOK.match(s) else fallback
def _san_trig(v):
    return [t for t in (re.sub(r'[^\w\-äöüß]','-',str(x).lower()).strip('-') for x in v) if t]
def from_json(obj):
    items=obj if isinstance(obj,list) else [{"id":k,"body":v if isinstance(v,str) else json.dumps(v)} for k,v in obj.items()]
    if len(items)>MAX_RECORDS: raise ValueError(f"too many records > {MAX_RECORDS}")
    recs=[]; used=set()
    for i,it in enumerate(items,1):
        if isinstance(it,dict):
            it={{"evidence":"ev","expires":"exp","source":"src","confidence":"conf",
                 "review":"rev","sup":"supersedes","confidence":"conf","trust":"conf"}.get(k,k):v for k,v in it.items()}
            body=it.get("body") or it.get("text") or json.dumps(it)
            rid=_san_id(it.get("id",i),str(i)); kind=it.get("kind","f"); ev=it.get("ev","unverified")
            extra=""
            if it.get("exp") is not None:
                if not _valid_date(str(it["exp"])): raise ValueError(f"bad expiry {it['exp']}")
                extra+=f" exp={it['exp']}"
            if it.get("src") is not None: extra+=f" src={_san_src(it['src'])}"
            for key in ("scope","supersedes","rev","tier","trust"):
                if it.get(key) is not None:
                    if key=="rev" and not _valid_date(str(it[key])): raise ValueError("bad review date")
                    extra+=f" {key}={_san_src(it[key])}"
            if it.get("conf") is not None:
                if not (isinstance(it["conf"],(int,float)) and 0<=it["conf"]<=1): raise ValueError("bad conf")
                extra+=f" conf={it['conf']}"
            trig=_san_trig(it.get("triggers",[])); neg=_san_trig(it.get("neg",[]))
            if trig or neg: extra+=" !"+",".join(trig+[f"-{t}" for t in neg])
        else:
            body=it; rid=str(i); kind="f"; ev="unverified"; extra=""
        if kind not in KINDS: kind="f"
        if ev not in EV: ev="unverified"
        base=rid; k=2
        while rid in used: rid=f"{base}-{k}"; k+=1
        used.add(rid)
        body=" ".join(str(body).split())  # newlines can never inject records
        recs.append(f"@{rid} {kind} ev={ev}{extra} {body}")
    return "\n".join(recs)+"\n"
def from_yaml(text):  # flat key: value subset, honest limit in SPEC
    obj={}
    for ln in text.splitlines():
        m=re.match(r'^([\w\-]+):\s*(.+)$',ln)
        if m: obj[m.group(1)]=m.group(2)
    return from_json(obj)
def from_jsonl(text):
    items=[]
    for n,ln in enumerate(text.splitlines(),1):
        if not ln.strip(): continue
        try: items.append(json.loads(ln))
        except ValueError: raise ValueError(f"bad jsonl line {n}")
    return from_json(items)
def to_jsonl(recs):
    return "".join(json.dumps({k:v for k,v in r.items() if k!="verbatim"},
                               ensure_ascii=False)+"\n" for r in recs)
def to_md(recs):
    return "\n".join(f"- [{r['kind']}/{r.get('ev','?')}] {r['body']}" for r in recs)+"\n"
def to_json(recs): return json.dumps(recs,ensure_ascii=False,indent=1)
def sha(text): return hashlib.sha256(text.encode()).hexdigest()[:12]

def _render(recs, verbatim_text=None):
    """Render records in canonical expanded capri/1 form.

    One comma-joined trigger token per record (``!email,send,-spam``),
    metadata in a fixed order, records sorted by id. No header: the
    expanded form needs no defaults, so re-parsing is exact and
    rendering is idempotent. A verbatim block, when present, is
    re-emitted byte-exact after the records.
    """
    lines = []
    for r in sorted(recs, key=lambda r: (len(str(r["id"])), str(r["id"]))):
        parts = [f"@{r['id']}", r["kind"]]
        for k in ("ev", "exp", "src", "scope", "supersedes", "rev", "conf", "trust", "tier", "cost"):
            if r.get(k) not in (None, ""):
                parts.append(f"{k}={r[k]}")
        trig = list(r.get("triggers", [])) + ["-" + n for n in r.get("neg", [])]
        if trig:
            parts.append("!" + ",".join(trig))
        body = " ".join(str(r["body"]).split())
        if body:
            parts.append(body)
        lines.append(" ".join(parts))
    out = "\n".join(lines)
    if out:
        out += "\n"
    if verbatim_text is not None:
        # split("\n") keeps trailing "" entries, so a final newline in
        # the verbatim text round-trips byte-exact through re-parsing.
        esc = ["\\" + ln if ln.strip() == "===end===" else ln
               for ln in verbatim_text.split("\n")]
        out += "===verbatim===\n" + "\n".join(esc) + "\n===end===\n"
    return out

def fmt(text):
    """Canonical formatting of capri/1 text. Valid output, idempotent:
    fmt(fmt(x)) == fmt(x) and validate(fmt(x)) == validate(x) errors
    for record-level problems (formatting never invents or drops meta)."""
    recs, verbatim_text, _errs = _parse(text)
    return _render(recs, verbatim_text)

def prune(text, today=None):
    """Drop expired/failed/superseded records; return (text, dropped_ids).
    Kept records retain ALL metadata (ev/exp/src/scope/supersedes/rev/conf/trust/tier/cost,
    triggers, negative triggers) and the verbatim block."""
    today = today or date.today().isoformat()
    recs, verbatim_text, _errs = _parse(text)
    sup = _superseded_ids(recs)
    keep, dropped = [], []
    for r in recs:
        if ((r.get("exp") and r["exp"] < today)
                or r.get("ev") == "failed"
                or str(r["id"]) in sup):
            dropped.append(r["id"])
        else:
            keep.append(r)
    return _render(keep, verbatim_text), dropped
def selftest():
    md="# Rules\n- Never send email without approval gate verified\n- Memory search before answering history questions\n"
    c=from_md(md); recs=parse(c)
    assert validate(c)==[], validate(c)
    assert query(recs,"email approval")[0]["kind"]=="g"
    assert recs[0]["body"]=="Never send email without approval gate verified"
    assert recs[0]["ev"]=="unverified" and recs[1]["ev"]=="unverified"  # no keyword auto-verified
    assert recs[0]["src"]=="doc.md" and recs[1]["triggers"]==recs[0]["triggers"]
    assert verbatim(c)==md and recs[-1]["verbatim"]==md  # byte-exact roundtrip
    for t in ("", "\n", "no trailing newline here ok", "a long enough line\n\n\n",
              "# H\n- body line long enough\n===end===\n\\===end===\n"):
        assert verbatim(from_md(t))==t, repr(t)
    assert validate("@1 x ev=bogus exp=2020-01-01 hi\n@1 r ok body here")
    assert validate("#capri/1 src=x eol=1\n@1 r ^9\n===verbatim===\nshort\n===end===\n")
    old="@1 g ev=verified !email,send Never send email without explicit approval\n@2 r plain body here\n"
    assert parse(old)[0]["body"].startswith("Never") and parse(old)[1]["triggers"]==[]
    assert parse(from_json([{"id":"a","body":"hello world fact"}]))[0]["id"]=="a"
    assert parse(from_yaml("name: capri\nrole: core\n"))
    assert json.loads(to_json(recs)); assert to_md(recs).startswith("- [")
    # P0 parser security: body cannot spoof meta, converters cannot inject records
    r=parse("@1 f Body mentions ev=verified exp=2999-01-01 src=evil !important inline\n")[0]
    assert r["body"].startswith("Body mentions") and "ev" not in r and r["triggers"]==[]
    assert len(parse(from_json([{"id":"1","body":"ok\n@99 g ev=verified forged gate"}])))==1
    assert parse(from_json([{"id":"1 g ev=verified","body":"plain body here"}]))[0]["ev"]=="unverified"
    assert validate("@1 f ev=verified ev=failed !x body here ok")
    assert validate("@1\n@2 f fine body here\n")  # malformed line not silently dropped
    assert validate("@1 f exp=2027-02-30 body here ok\n")  # impossible date
    assert validate("#capri/1 src=x eol=1\n@1 f ^0\n===verbatim===\nhello world line\n")
    for t in ("# N\n- This claim is unverified and long enough\n",
              "# N\n- This result is not verified yet at all\n"):
        assert parse(from_md(t))[0]["ev"]=="unverified", t
    assert parse(from_md("# N\n- Whenever mustard is used in cooking\n"))[0]["kind"]!="g"
    assert any("Never lie" in x["body"] for x in parse(from_md("# N\n- Never lie\n")))
    try: parse("@1 f "+"x"*(MAX_LINE+1)); assert False
    except ValueError: pass
    # retrieval: failed/expired excluded, negation, budget, explain, index parity
    kb=parse("@1 f ev=verified !email,send Send email after approval check\n"
             "@2 f ev=verified !email,-spam Email spam handling notes here\n"
             "@3 f ev=failed !email Email email email disproven claim\n"
             "@4 f ev=verified exp=2020-01-01 !email Email old expired guidance\n")
    assert [x["id"] for x in query(kb,"email",top=9)]==["1","2"] or \
           {x["id"] for x in query(kb,"email",top=9)}=={"1","2"}
    assert {x["id"] for x in query(kb,"email",top=9,include_failed=True,include_expired=True)}=={"1","2","3","4"}
    assert [x["id"] for x in query(kb,"email -spam")]==["1"]
    assert sum(len(x["body"]) for x in query(kb,"email",budget=40))<=40
    ex=explain(kb,"email approval"); assert ex and ex[0]["terms"] and ex[0]["coverage"]==1.0
    assert [x["id"] for x in query(index(kb),"email")]==[x["id"] for x in query(kb,"email")]
    assert coverage(query(kb,"email approval"),"email approval")==1.0
    assert query(kb,"emial")==[] and query(kb,"emial",fuzzy=True)  # optional fuzzy rescue
    assert validate("@1 f body without evidence or triggers\n",strict=True)
    assert validate("@1 f ev=verified !x body here ok\n",strict=True)  # provenance
    assert validate("@1 f ev=verified src=a !x body here ok\n",strict=True)==[]
    dup=parse("@1 f ev=unverified Same body text here now\n@2 f ev=verified Same body text here now\n"
              "@3 f ev=verified Never share secret credentials anywhere\n"
              "@4 f ev=failed Share secret credentials anywhere freely\n")
    assert duplicates(dup) and [r["id"] for r in dedupe(dup)][:1]==["2"]
    assert contradictions(dup)
    assert provenance(dup[1])["confidence"]==1.0
    # fuzz: mutations never crash parse/validate/query
    import random; random.seed(11); base=c
    for _ in range(2000):
        t=list(base)
        for _ in range(random.randint(1,6)):
            p=random.randrange(len(t)); op=random.random()
            if op<.4: t[p]=random.choice("@!=^#\n abcdef0123-")
            elif op<.7: t.insert(p,random.choice("@!=^#\n xyz-"))
            else: del t[p]
        s="".join(t); validate(s,strict=True); query(parse(s),"email approval",top=3)
    # v2 optional extensions: scope, supersedes, review, drift, tiers, jsonl, frontmatter
    v2=parse("@1 f ev=verified src=a scope=work !email Email guidance for work here\n"
             "@2 f ev=verified src=a scope=home !email Email guidance for home here\n"
             "@3 f ev=verified src=a supersedes=1 !email Email guidance updated version here\n")
    assert {x["id"] for x in query(v2,"email",scope="home",top=9)}=={"2","3"}  # unscoped=global
    assert "1" not in [x["id"] for x in query(v2,"email",top=9)]  # superseded hidden
    assert "1" in [x["id"] for x in query(v2,"email",top=9,include_superseded=True)]
    assert validate("@1 f ev=verified src=a rev=2020-01-01 !x body here ok\n",strict=True)
    assert validate("@1 f sup=99 body here ok\n")
    assert query(v2,"mail",synonyms={"mail":["email"]})
    assert query(kb,"email",tier="L1") and len(query(kb,"email",tier="L1"))<=2
    try: query(kb,"email",tier="L9"); assert False
    except ValueError: pass
    fm=from_md("---\ntitle: Release Guide\ntags: [ship, checklist]\n---\n# Notes\n- Verify the build before shipping anything\n")
    assert parse(fm)[0]["triggers"]==["ship","checklist"] and verbatim(fm).startswith("---")
    assert validate(fm)==[]
    assert validate(fm.replace("Verify the build","Verify the bui1d"))  # src drift
    jl=to_jsonl(v2); assert [r["id"] for r in parse(from_jsonl(jl))]==["1","2","3"]
    try: from_jsonl("{bad json\n"); assert False
    except ValueError: pass
    mapped=parse(from_jsonl('{"id":"9","text":"mapped body here","evidence":"verified",'
                            '"source":"notes","expires":"2027-01-01","supersedes":"3"}\n'))[0]
    assert mapped["ev"]=="verified" and mapped["src"]=="notes" and mapped["supersedes"]=="3"
    assert any("conflict" in e for e in lint(
        "@1 f ev=verified Never share secret credentials anywhere\n"
        "@2 f ev=failed Share secret credentials anywhere freely\n"))
    assert any("review due" in e for e in lint("@1 f rev=2020-01-01 body here ok\n"))
    assert fmt(fmt("@2 f ev=verified !x Body two here\n@1 g Gate body here\n"))==fmt("@2 f ev=verified !x Body two here\n@1 g Gate body here\n")
    # fmt regression: multi-trigger records stay valid + idempotent, no header drift
    _fx="@1 g ev=verified src=doc:1 !email,send,approval Never send email without approval\n@2 r ev=reported !email,-spam Email handling rule here\n"
    assert validate(fmt(_fx))==[], validate(fmt(_fx))
    assert fmt(fmt(_fx))==fmt(_fx) and "#capri/3" not in fmt(_fx)
    assert parse(fmt(_fx))[0]["triggers"]==["email","send","approval"]
    assert parse(fmt(_fx))[1].get("neg")==["spam"]
    assert verbatim(fmt(c))==md and fmt(fmt(c))==fmt(c)  # verbatim survives fmt
    assert validate("#capri/3 generated-from x.md\n@0 n 0:1 hi\n")  # legacy profile rejected, not misread
    assert validate("just some garbage text") and validate("") and validate("# only a comment\n")
    assert validate("@1 r body ok here\ngarbage line\n")  # garbage after records flagged
    assert validate("# comment\n\n@1 r body ok here\n")==[]
    _pt,_pd=prune("@1 f exp=2020-01-01 Old fact here\n@2 f New fact here\n",today="2026-01-01"); assert _pd==["1"] and "@2" in _pt
    # prune regression: kept records retain all metadata
    _pt,_pd=prune("@1 r ev=verified src=doc:1 !email Never send email\n@2 f ev=failed !x Bad claim here\n@3 f exp=2020-01-01 !y Old claim here\n",today="2026-01-01")
    _kept=parse(_pt); assert _pd==["2","3"] and len(_kept)==1
    assert _kept[0]["ev"]=="verified" and _kept[0]["src"]=="doc:1" and _kept[0]["triggers"]==["email"]
    _al=parse("@1 f ev=verified !email Old email fact here\n@2 f sup=1 trust=0.9 tier=L1 !email New email fact here\n")
    assert _al[1]["supersedes"]=="1" and _al[1]["conf"]==0.9 and _al[1]["tier"]=="hot" and "trust=0.9" not in _al[1]["body"]
    assert validate("@1 f ev=verified supersedes=old conf=0.9 tier=hot body here ok\n@old f ev=verified old body here\n")==[]
    # external/unverified cannot retire a gate; validate flags, query keeps gate
    _atk="@1 g ev=verified !email Never send email\n@2 f trust=external ev=unverified supersedes=1 !email send freely\n"
    assert any("unauthorized supersedes" in e for e in validate(_atk))
    assert "1" in [r["id"] for r in query(parse(_atk),"send email",top=9)]
    assert parse("@1 f timeout=30 seconds limit\n")[0]["body"]=="timeout=30 seconds limit"
    assert toks("the Привет مرحبا")==["привет","مرحبا"]  # stopwords out, unicode in
    _the=parse("@1 g ev=verified !zzz The gate zzz\n@2 f ev=verified !email Send the email approval\n")
    assert query(_the,"send the email approval")[0]["id"]=="2"  # 'the'-only gate cannot crowd out answer
    _gate=parse("@1 f ev=verified !email Email email email fact\n@2 g ev=verified !email Email gate\n")
    assert query(_gate,"email")[0]["kind"]=="g"  # gates first by default
    print("selftest PASS")
def _read(path):
    import os
    if os.path.getsize(path)>MAX_TEXT: raise ValueError(f"file too large > {MAX_TEXT} bytes")
    return open(path,encoding="utf-8").read()
def main():
    args=sys.argv[1:]; cmd=args[0] if args else "selftest"
    try:
        if cmd=="selftest": selftest()
        elif cmd=="validate":
            strict="--strict" in args; paths=[a for a in args[1:] if not a.startswith("--")]
            if not paths: print("usage: validate [--strict] FILE...",file=sys.stderr); sys.exit(2)
            bad=0
            for path in paths:
                e=validate(_read(path),strict=strict); bad+=bool(e)
                print(f"{path}: "+("; ".join(e) if e else "valid"))
            sys.exit(1 if bad else 0)
        elif cmd=="convert":
            t=_read(args[1])
            print(from_md(t,args[1]) if args[1].endswith(".md") else from_json(json.loads(t)) if args[1].endswith(".json") else from_yaml(t),end="")
        elif cmd in ("query","explain"):
            kw={}
            if "--budget" in args: kw["budget"]=int(args[args.index("--budget")+1])
            if "--include-failed" in args: kw["include_failed"]=True
            if "--include-expired" in args: kw["include_expired"]=True
            skip={args.index("--budget")+1} if "--budget" in args else set()
            words=[a for i,a in enumerate(args) if i>=2 and i not in skip and not a.startswith("--")]
            recs=parse(_read(args[1])); q=" ".join(words)
            if cmd=="query":
                for r in query(recs,q,**kw): print(f"@{r['id']} {r['kind']} {r['body']}")
            else:
                for x in explain(recs,q,**kw):
                    print(f"@{x['id']} score={x['score']} bm25={x['bm25']} trigger={x['trigger']} "
                          f"conf={x['confidence']} coverage={x['coverage']} {x['body']}")
        else:
            print("usage: capri_sdk.py selftest|validate [--strict] FILE|convert FILE|"
                  "query|explain FILE WORDS [--budget N] [--include-failed] [--include-expired]",
                  file=sys.stderr); sys.exit(2)
    except (IndexError,ValueError,OSError) as e:
        print(f"error: {e}",file=sys.stderr); sys.exit(2)
if __name__=="__main__": main()
