#!/usr/bin/env python3
"""capri — search/validate/explain/diff/doctor/review/fmt/prune for .capri files.

Stdlib only. Format observed in the local corpus (2026-12-24):
  #capri/3 generated-from <path> do-not-edit-md-canonical
  F0 <source-name> <8-hex>
  @<id> <kind> <file-idx>:<src-line> [flags...] <text>
  | continuation / table lines
Kinds seen: n note, r rule, g goal/guidance, s state, t task/truth, p procedure,
f fact, d decision, q question. Unknown kinds are warnings, not hard errors:
the corpus is messy and the tool must degrade, not refuse.

Canonical capri/1 is the format (g gate, s skill, t state, p pointer,
ev=/exp=/src=/!triggers); this tool reads it via capri_sdk. Legacy
capri/3 generated-index is DEPRECATED: rename such files to .capri3,
or run `migrate` to convert to canonical capri/1. Same letters,
different meanings — profiles are never mixed silently.
"""
import argparse, collections, hashlib, json, math, os, re, sys
from dataclasses import dataclass, field, asdict

KINDS1 = {"r":"rule","g":"gate","s":"skill","t":"state","p":"procedure" if False else "pointer","f":"fact","d":"decision","q":"question"}
KINDS = {"n":"note","r":"rule","g":"guidance","s":"state","t":"task","p":"procedure",
         "f":"fact","d":"decision","q":"question"}
REC = re.compile(r"^@(\d+)\s+([A-Za-z])\s+(\d+):(\d+)(?:\s+(\S+))?\s*(.*)$")
# Flags are explicit: [verified,stale] right after <file-idx>:<src-line>.
# Bare legacy flag words are honoured ONLY when the following text does not
# start lowercase (generated indexes emit "verified Merge only..."), so prose
# starting with a flag word ("verified rollout plan", "closed loop analysis")
# is never stolen from the text. Common topic words (open/closed/current/
# blocked) are never flags. x<YYYY-MM-DD> is an unambiguous expiry flag.
FLAGS = {"veri","verified","stale","hist","historical","superseded",
         "waived","inferred","reported","unverified","failed"}
TOKEN = re.compile(r"[a-z0-9]+(?:[._/-][a-z0-9]+)*")
STOP = set("the a an and or of to in is are for on with as by at from this that it be".split())
# bare "frozen/closed/stale" are topics too often (e.g. "Notion frozen" is a
# current rule) — only unambiguous markers count as stale in free text.
STALE_WORDS = ("superseded","historical","deprecated","do not use","no longer valid")
SECRET = re.compile(r"(?i)(api[_-]?key|password|secret|token)\s*[:=]\s*\S{8,}")

def tokens(text, stop=True):
    out=[]
    for t in TOKEN.findall(text.lower().replace("ß","ss")):
        parts=re.split(r"[._/-]",t)
        out.append(t)
        if len(parts)>1: out+=parts
    return [t for t in out if not (stop and t in STOP)]

def est_tokens(text): return max(1, round(len(text)/4))

@dataclass
class Record:
    id:int; kind:str; file_idx:int; src_line:int; flags:list; text:str
    path:str=""; line_no:int=0
    sid:str=""          # original capri/1 id (may be nonnumeric)
    exp:str=""          # capri/1 expiry, for search filtering
    @property
    def uid(self): return self.sid or str(self.id)
    continuations:list=field(default_factory=list)
    @property
    def key(self): return f"{self.path}@{self.uid}"
    @property
    def stale(self):
        low=self.text.lower()
        return bool(set(self.flags)&{"stale","hist","historical","superseded","closed"}) or \
               any(w in low for w in STALE_WORDS)

@dataclass
class Doc:
    path:str; header:str=""; version:str=""; generated_from:str=""
    sources:list=field(default_factory=list); records:list=field(default_factory=list)
    other_lines:list=field(default_factory=list); raw:str=""

def _is_capri1(text):
    if re.match(r"#capri/3(\s|$)",text):
        return False
    if re.match(r"#capri/1(\s|$)",text):
        return True
    if re.match(r"#capri/",text):
        return False  # capri/2, capri/10, ... are not capri/1
    # Headerless: scan outside any verbatim block (its content is source
    # text, never records) for the capri/3 source table / record shape.
    capri1=capri3=0; in_verb=False
    for line in text.splitlines():
        if line.strip()=="===verbatim===": in_verb=True; continue
        if line.strip()=="===end===": in_verb=False; continue
        if in_verb: continue
        if re.match(r"^F\d+ \S+ \S+$",line): return False
        m=re.match(r"^@\S+ ([rgstpfdq]) (\S+)",line)
        if not m: continue
        if re.fullmatch(r"\d+:\d+",m.group(2)): capri3+=1
        else: capri1+=1
    return capri1>0 and capri3==0

def parse(path, text=None):
    if text is None:
        with open(path, encoding="utf-8", errors="replace") as fh: text=fh.read()
    doc=Doc(path=path, raw=text)
    if _is_capri1(text):
        sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
        import capri_sdk as sdk
        doc.version="1"
        doc.header=text.splitlines()[0] if text.startswith("#capri/1") else ""
        m=re.search(r"src=(\S+)",doc.header); doc.generated_from=m.group(1) if m else ""
        line_of={}
        for i,line in enumerate(text.splitlines(),1):
            mm=re.match(r"@(\S+)\s",line)
            if mm: line_of.setdefault(mm.group(1),i)
        for n,r in enumerate(sdk.parse(text)):
            src_line=0
            mm=re.search(r":(\d+)$",str(r.get("src","")))
            if mm: src_line=int(mm.group(1))
            rid=int(r["id"]) if str(r["id"]).isdigit() else n
            flags=[r["ev"]] if r.get("ev") else []
            doc.records.append(Record(rid,r["kind"],0,src_line,flags,r["body"],path,
                                      line_of.get(str(r["id"]),0),
                                      sid=str(r["id"]),exp=str(r.get("exp",""))))
        return doc
    for i,line in enumerate(text.splitlines(),1):
        if i==1 and line.startswith("#capri/"):
            doc.header=line; doc.version=line.split()[0].split("/",1)[1]
            m=re.search(r"(?:generated-from\s+|source=)(\S+)",line)
            if m: doc.generated_from=m.group(1)
            continue
        m=re.match(r"^F(\d+)\s+(\S+)\s+(\S+)\s*$",line)
        if m:
            doc.sources.append({"idx":int(m.group(1)),"name":m.group(2),"hash":m.group(3)}); continue
        m=REC.match(line)
        if m:
            rest=m.group(6) or ""; flags=[]
            first=m.group(5)
            if first and re.fullmatch(r"\[[a-z0-9,\-]+\]",first):
                flags=[f for f in first[1:-1].split(",") if f]
            elif first and re.fullmatch(r"x\d{4}-\d{2}-\d{2}",first):
                flags.append(first)
            elif first and first in FLAGS and rest and not rest[0].islower():
                flags.append(first)
                # peel further bare flags only before non-lowercase text
                while True:
                    w=rest.split(None,1)
                    if len(w)==2 and w[0] in FLAGS and not w[1][0].islower():
                        flags.append(w[0]); rest=w[1]
                    else: break
            elif first:
                rest=(first+" "+rest).strip()
            doc.records.append(Record(int(m.group(1)),m.group(2),int(m.group(3)),
                                      int(m.group(4)),flags,rest.strip(),path,i))
            continue
        if line.startswith("|") and doc.records:
            doc.records[-1].continuations.append(line.rstrip()); continue
        if line.strip(): doc.other_lines.append((i,line))
    return doc

def collect(paths):
    files=[]
    for p in paths:
        if os.path.isdir(p):
            for root,dirs,names in os.walk(p):
                dirs[:]=sorted(d for d in dirs if d not in {".git","__pycache__"})
                files += [os.path.join(root,n) for n in sorted(names) if n.endswith((".capri",".capri3"))]
        elif os.path.isfile(p): files.append(p)
        else: print(f"warning: no such path: {p}",file=sys.stderr)
    return files

# ---------------- validation / doctor / review ----------------
def validate(doc, strict=False):
    """Return list of {level,code,line,message}. level: error|warning."""
    out=[]; add=lambda lv,code,ln,msg: out.append({"level":lv,"code":code,"line":ln,"message":msg,"path":doc.path})
    if doc.version=="1":
        sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
        import capri_sdk as sdk
        for e in sdk.validate(doc.raw, strict=strict): add("error","capri1",0,e)
        return out
    if doc.version=="3":
        add("warning","deprecated-profile",1,"capri/3 deprecated: rename to .capri3 or migrate to capri/1")
    lines=doc.raw.splitlines()
    if not lines: add("error","empty-file",0,"file is empty"); return out
    if not doc.header: add("warning","missing-header",1,"no #capri/<ver> header")
    elif doc.version not in {"1","2","3"}: add("warning","unknown-version",1,f"version {doc.version!r}")
    if doc.header and not doc.generated_from: add("warning","no-generated-from",1,"header lacks generated-from provenance")
    if not doc.sources: add("warning","missing-source-table",1,"no F<idx> source line")
    for s in doc.sources:
        if not re.fullmatch(r"[0-9a-fA-F]{8,64}",s["hash"]):
            add("warning","bad-source-hash",0,f"F{s['idx']} hash {s['hash']!r} not hex")
    if doc.raw and not doc.raw.endswith("\n"): add("warning","no-final-newline",len(lines),"missing final newline")
    if "\r\n" in doc.raw: add("warning","crlf",0,"CRLF line endings")
    if "​" in doc.raw: add("warning","zero-width",0,"zero-width characters present")
    seen={}; prev=-1; texts={}
    for r in doc.records:
        if r.id in seen: add("error","duplicate-id",r.line_no,f"@{r.id} also at line {seen[r.id]}")
        seen[r.id]=r.line_no
        if r.id<prev: add("warning","non-monotonic-id",r.line_no,f"@{r.id} after @{prev}")
        prev=max(prev,r.id)
        if r.kind not in KINDS: add("warning","unknown-kind",r.line_no,f"kind {r.kind!r}")
        if not r.text: add("error","empty-record",r.line_no,f"@{r.id} has no text")
        if len(r.text)>2000: add("warning","long-record",r.line_no,f"@{r.id} {len(r.text)} chars; split it")
        if r.file_idx not in {s["idx"] for s in doc.sources} and doc.sources:
            add("warning","unknown-source-idx",r.line_no,f"@{r.id} refs F{r.file_idx} not declared")
        h=hashlib.sha1(r.text.lower().encode()).hexdigest()
        if h in texts and r.text: add("warning","duplicate-text",r.line_no,f"@{r.id} duplicates @{texts[h]}")
        texts[h]=r.id
        if r.stale: add("warning","stale-marker",r.line_no,f"@{r.id} marked stale/historical/closed")
        if SECRET.search(r.text) and not re.search(r"(?i)(example|redacted|placeholder|xxx|<[^>]+>|\.\.\.)",r.text): add("warning","possible-secret",r.line_no,f"@{r.id} looks like a credential")
        if re.search(r"\b(TODO|FIXME|XXX)\b",r.text): add("warning","todo",r.line_no,f"@{r.id} TODO/FIXME")
    for ln,line in doc.other_lines:
        if line.startswith("@"): add("error","malformed-record",ln,line[:80])
        elif not line.startswith(("|","#capri")): add("warning","unparsed-line",ln,line[:80])
    # contradiction heuristic: same salient noun, opposite polarity markers
    pos,neg={},{}
    for r in doc.records:
        low=r.text.lower(); salient=[t for t in tokens(low) if len(t)>4][:6]
        tgt=neg if re.search(r"\b(never|not|no longer|forbidden|banned)\b",low) else \
            pos if re.search(r"\b(always|must|required)\b",low) else None
        if tgt is not None:
            for t in salient: tgt.setdefault(t,[]).append(r.id)
    for t in sorted(set(pos)&set(neg)):
        add("warning","possible-contradiction",0,
            f"'{t}': always/must in {pos[t][:3]} vs never/not in {neg[t][:3]} — human check")
    return out

def doctor(paths):
    files=collect(paths); docs=[parse(f) for f in files]
    issues=[i for d in docs for i in validate(d)]
    by_code=collections.Counter(i["code"] for i in issues)
    by_level=collections.Counter(i["level"] for i in issues)
    recs=sum(len(d.records) for d in docs)
    return {"files":len(files),"records":recs,"chars":sum(len(d.raw) for d in docs),
      "est_tokens":sum(est_tokens(d.raw) for d in docs),
      "versions":dict(collections.Counter(d.version or "none" for d in docs)),
      "kinds":dict(collections.Counter(r.kind for d in docs for r in d.records)),
      "issues":dict(by_level),
      "warning_rates":{c:{"count":n,"per_file":round(n/max(1,len(files)),4),
                          "per_1000_records":round(1000*n/max(1,recs),2),
                          "files_affected":len({i['path'] for i in issues if i['code']==c}),
                          "file_rate":round(len({i['path'] for i in issues if i['code']==c})/max(1,len(files)),4)}
                       for c,n in by_code.most_common()},
      "files_with_errors":len({i['path'] for i in issues if i['level']=='error'})}

# ---------------- search (BM25) ----------------
class Index:
    def __init__(self, records):
        self.records=records; self.tf=[]; self.df=collections.Counter(); self.dl=[]
        for r in records:
            c=collections.Counter(tokens(r.text)); self.tf.append(c)
            self.dl.append(sum(c.values()) or 1)
            for t in c: self.df[t]+=1
        self.avgdl=sum(self.dl)/max(1,len(self.dl)); self.N=len(records)
    def idf(self,t):
        df=self.df.get(t,0); return math.log(1+(self.N-df+0.5)/(df+0.5))
    def score(self,qi,qt,k1=1.5,b=0.75,use_idf=True,use_len=True):
        s=0.0; parts={}
        for t in qt:
            f=self.tf[qi].get(t,0)
            if not f: continue
            denom=f+k1*(1-b+b*(self.dl[qi]/self.avgdl if use_len else 1))
            v=(self.idf(t) if use_idf else 1.0)*f*(k1+1)/denom
            parts[t]=round(v,4); s+=v
        return s,parts
    def search(self,query,k=10,kind=None,include_stale=True,stale_penalty=0.5,
               include_failed=False,include_expired=False,today=None,**kw):
        if k is None or k<=0: return []
        import datetime as _dt
        today=today or _dt.date.today().isoformat()
        qt=tokens(query); exact=set(re.findall(r"@([A-Za-z0-9_-]+)",query))
        if not qt and not exact: return []
        scored=[]
        for i,r in enumerate(self.records):
            if kind and r.kind!=kind: continue
            if not include_failed and "failed" in r.flags: continue
            if not include_expired and r.exp and r.exp<today: continue
            s,parts=self.score(i,qt,**kw)
            if r.uid in exact: s+=10.0; parts["@id"]=10.0
            if s<=0: continue
            if r.stale and not include_stale: continue
            if r.stale and stale_penalty!=1.0: s*=stale_penalty; parts["stale_penalty"]=stale_penalty
            scored.append((s,i,parts))
        scored.sort(key=lambda x:(-x[0],x[1]))
        return [{"score":round(s,4),"record":asdict(self.records[i]),"terms":p,
                 "attribution":f"{self.records[i].path}@{self.records[i].uid} "
                                f"(src {self.records[i].file_idx}:{self.records[i].src_line})"}
                for s,i,p in scored[:k]]

def load_records(paths):
    docs=[parse(f) for f in collect(paths)]
    return docs,[r for d in docs for r in d.records]

# ---------------- diff / fmt / prune ----------------
def diff_docs(a,b):
    A={r.uid:r for r in a.records}; B={r.uid:r for r in b.records}
    return {"added":[asdict(B[i]) for i in sorted(B.keys()-A.keys(),key=str)],
            "removed":[asdict(A[i]) for i in sorted(A.keys()-B.keys(),key=str)],
            "changed":[{"id":(i if A[i].sid and not A[i].sid.isdigit() else int(i)),
                        "before":A[i].text,"after":B[i].text,
                        "kind":[A[i].kind,B[i].kind]}
                       for i in sorted(A.keys()&B.keys(),key=str)
                       if A[i].text!=B[i].text or A[i].kind!=B[i].kind
                       or A[i].flags!=B[i].flags
                       or A[i].continuations!=B[i].continuations],
            "unchanged":sum(1 for i in A.keys()&B.keys()
                            if A[i].text==B[i].text and A[i].kind==B[i].kind
                            and A[i].flags==B[i].flags
                            and A[i].continuations==B[i].continuations)}

def fmt_text(text,renumber=False):
    if _is_capri1(text):
        sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
        import capri_sdk as sdk
        return sdk.fmt(text)
    doc=parse("<fmt>",text); out=[]
    if doc.header: out.append(re.sub(r"\s+"," ",doc.header).strip())
    for s in doc.sources: out.append(f"F{s['idx']} {s['name']} {s['hash']}")
    for n,r in enumerate(doc.records):
        rid=n if renumber else r.id
        flags=(" ["+",".join(r.flags)+"]") if r.flags else ""
        out.append(f"@{rid} {r.kind} {r.file_idx}:{r.src_line}{flags} {r.text}".rstrip())
        out.extend(r.continuations)  # stay attached to their record
    for _,line in doc.other_lines: out.append(line.rstrip())
    return "\n".join(out)+"\n"

def prune_text(text,drop_stale=False):
    if _is_capri1(text):
        sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
        import capri_sdk as sdk
        out,dropped=sdk.prune(text)
        return out,[{"id":d,"why":"expired/failed/superseded","text":""} for d in dropped]
    doc=parse("<prune>",text); seen=set(); kept=[]; dropped=[]
    for r in doc.records:
        h=hashlib.sha1(r.text.lower().encode()).hexdigest()
        why=None
        if not r.text: why="empty"
        elif h in seen: why="duplicate-text"
        elif drop_stale and r.stale: why="stale"
        if why: dropped.append({"id":r.id,"why":why,"text":r.text[:80]})
        else: seen.add(h); kept.append(r)
    lines=[]
    if doc.header: lines.append(doc.header)
    lines+=[f"F{s['idx']} {s['name']} {s['hash']}" for s in doc.sources]
    for r in kept:  # dropped records take their continuations with them
        flags=(" ["+",".join(r.flags)+"]") if r.flags else ""
        lines.append(f"@{r.id} {r.kind} {r.file_idx}:{r.src_line}{flags} {r.text}".rstrip())
        lines.extend(r.continuations)
    lines+=[l for _,l in doc.other_lines]
    return "\n".join(lines)+"\n",dropped

# ---------------- legacy capri/3 -> canonical capri/1 migration ----------------
# Kind letters differ between profiles; map by MEANING, never by letter:
#   legacy g guidance -> r rule      legacy s state     -> t state
#   legacy t task     -> q question  legacy p procedure -> s skill
#   legacy n note     -> f fact      r/f/d/q keep their meaning.
LEGACY_KIND_MAP = {"n": "f", "r": "r", "g": "r", "s": "t",
                   "t": "q", "p": "s", "f": "f", "d": "d", "q": "q"}
_EVIDENCE_FLAGS = {"verified", "reported", "inferred", "unverified",
                   "waived", "failed"}

def migrate_text(text):
    """Convert a legacy capri/3 index document to canonical capri/1 text.

    Source table entries become src=<name>:<line> provenance; evidence
    flags become ev=; stale/superseded flags become ev=waived only when
    no evidence flag is present (never upgrade evidence). Continuation
    lines are preserved in a verbatim block. Output validates under
    capri_sdk.validate() (tested in tests/test_lane4.py).
    """
    if _is_capri1(text):
        return text if text.endswith("\n") else text + "\n"  # idempotent
    doc = parse("<migrate>", text)
    sources = {s["idx"]: s["name"] for s in doc.sources}
    lines = []
    for r in doc.records:
        kind = LEGACY_KIND_MAP.get(r.kind, "f")
        ev = next((f for f in r.flags if f in _EVIDENCE_FLAGS), None)
        if ev is None and r.stale:
            ev = "waived"
        parts = [f"@{r.id}", kind]
        if ev:
            parts.append(f"ev={ev}")
        src_name = sources.get(r.file_idx)
        if src_name:
            clean_src = re.sub(r"[^A-Za-z0-9._/-]", "_", src_name)
            parts.append(f"src={clean_src}:{r.src_line}")
        body = " ".join(str(r.text).split())
        if not body:
            body = "(empty legacy record)"  # never emit an invalid record
        first = body.split(None, 1)[0]
        if re.fullmatch(r"(ev|exp|src|conf|trust|scope|sup|supersedes|rev|review|tier|cost)=\S+", first) \
                or first.startswith("!"):
            body = "\\" + body
        parts.append(body)
        lines.append(" ".join(parts))
    out = "\n".join(lines)
    if out:
        out += "\n"
    cont = [ln for r in doc.records for ln in r.continuations] + \
           [ln for _, ln in doc.other_lines if ln.startswith("|")]
    if cont:
        esc = ["\\" + ln if re.match(r"^\\*===end===$", ln.strip()) else ln
               for ln in cont]
        out += "===verbatim===\n" + "\n".join(esc) + "\n===end===\n"
    return out

# ---------------- CLI ----------------
def emit(obj,as_json):
    print(json.dumps(obj,indent=2,ensure_ascii=False) if as_json else obj)

def main(argv=None):
    ap=argparse.ArgumentParser(prog="capri",description=__doc__)
    sub=ap.add_subparsers(dest="cmd",required=True)
    for name in ("search","explain"):
        p=sub.add_parser(name); p.add_argument("query"); p.add_argument("paths",nargs="+")
        p.add_argument("-k",type=int,default=10); p.add_argument("--kind")
        p.add_argument("--no-stale",action="store_true"); p.add_argument("--json",action="store_true")
        p.add_argument("--include-failed",action="store_true")
        p.add_argument("--include-expired",action="store_true")
    for name in ("validate","doctor","review"):
        p=sub.add_parser(name); p.add_argument("paths",nargs="+")
        p.add_argument("--json",action="store_true"); p.add_argument("--strict",action="store_true")
    p=sub.add_parser("diff"); p.add_argument("a"); p.add_argument("b"); p.add_argument("--json",action="store_true")
    p=sub.add_parser("migrate",help="legacy capri/3 index -> canonical capri/1 (stdout)")
    p.add_argument("path")
    for name in ("fmt","prune"):
        p=sub.add_parser(name); p.add_argument("path")
        p.add_argument("--check",action="store_true"); p.add_argument("--write",action="store_true")
        p.add_argument("--renumber",action="store_true"); p.add_argument("--drop-stale",action="store_true")
        p.add_argument("--json",action="store_true")
    a=ap.parse_args(argv)

    if a.cmd in ("search","explain"):
        _,recs=load_records(a.paths)
        hits=Index(recs).search(a.query,k=a.k,kind=a.kind,include_stale=not a.no_stale,
                                include_failed=a.include_failed,
                                include_expired=a.include_expired)
        if a.json: emit(hits,True)
        else:
            for h in hits:
                r=h["record"]
                print(f"{h['score']:.3f} {h['attribution']} [{r['kind']}] {r['text'][:160]}")
                if a.cmd=="explain": print(f"      terms={h['terms']} stale={Record(**r).stale}")
            if not hits: print("no hits")
        return 0
    if a.cmd=="validate":
        issues=[i for f in collect(a.paths) for i in validate(parse(f),strict=a.strict)]
        if a.json: emit(issues,True)
        else:
            for i in issues: print(f"{i['level']:7} {i['path']}:{i['line']} {i['code']} {i['message']}")
            print(f"{len(issues)} issue(s), {sum(i['level']=='error' for i in issues)} error(s)")
        bad=any(i["level"]=="error" for i in issues) or (a.strict and issues)
        return 1 if bad else 0
    if a.cmd=="doctor":
        d=doctor(a.paths)
        if a.json: emit(d,True)
        else:
            print(f"files={d['files']} records={d['records']} est_tokens={d['est_tokens']} "
                  f"versions={d['versions']} kinds={d['kinds']} issues={d['issues']}")
            for c,v in d["warning_rates"].items():
                print(f"  {c:26} n={v['count']:<6} files={v['file_rate']:.1%} per1k-rec={v['per_1000_records']}")
        return 1 if (a.strict and d["issues"].get("error")) else 0
    if a.cmd=="review":
        # validate + top risks + suggested next action per code; read-only
        d=doctor(a.paths)
        sugg={"duplicate-id":"renumber with fmt --renumber after checking refs",
              "stale-marker":"confirm superseded, then prune --drop-stale (dry-run first)",
              "possible-contradiction":"human adjudication; mark loser superseded",
              "possible-secret":"rotate credential, remove from file and history",
              "long-record":"split record; long records hurt BM25 length norm",
              "duplicate-text":"prune (dry-run first)"}
        rev={"summary":d,"actions":[{"code":c,"count":v["count"],
               "suggestion":sugg.get(c,"inspect; warning only")} for c,v in d["warning_rates"].items()]}
        if a.json: emit(rev,True)
        else:
            print(f"review: {d['files']} files, {d['records']} records, issues={d['issues']}")
            for x in rev["actions"]: print(f"  {x['code']} x{x['count']}: {x['suggestion']}")
        return 1 if (a.strict and d["issues"].get("error")) else 0
    if a.cmd=="diff":
        d=diff_docs(parse(a.a),parse(a.b))
        if a.json: emit(d,True)
        else:
            for r in d["added"]: print(f"+ @{r['id']} {r['text'][:120]}")
            for r in d["removed"]: print(f"- @{r['id']} {r['text'][:120]}")
            for c in d["changed"]: print(f"~ @{c['id']}\n  - {c['before'][:120]}\n  + {c['after'][:120]}")
            print(f"unchanged={d['unchanged']}")
        return 0
    if a.cmd=="migrate":
        text=open(a.path,encoding="utf-8",errors="replace").read()
        sys.stdout.write(migrate_text(text))
        return 0
    if a.cmd in ("fmt","prune"):
        text=open(a.path,encoding="utf-8",errors="replace").read()
        if a.cmd=="fmt": new,dropped=fmt_text(text,renumber=a.renumber),[]
        else: new,dropped=prune_text(text,drop_stale=a.drop_stale)
        changed=new!=text
        if a.write and changed and not a.check:
            open(a.path,"w",encoding="utf-8").write(new)
        if a.json: emit({"path":a.path,"changed":changed,"dropped":dropped,
                         "written":bool(a.write and changed and not a.check)},True)
        elif a.check: print(f"{'needs fmt/prune' if changed else 'clean'}: {a.path} dropped={dropped}")
        elif a.write:
            print(f"{'wrote' if changed else 'unchanged'}: {a.path} dropped={dropped}")
        else: sys.stdout.write(new)
        return 1 if (a.check and changed) else 0
    return 2

if __name__=="__main__":
    raise SystemExit(main())
