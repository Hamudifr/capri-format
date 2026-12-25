#!/usr/bin/env python3
"""capri-tooling — legacy/tooling CLI (NOT the canonical `capri`).

The canonical capri/1 CLI is capri_sdk.py: the `capri` console script
(pyproject) and the wrapper install.sh installs, with commands
selftest|validate|convert|query|explain. This tooling CLI exists for
legacy capri/3 files and repo tooling (migrate/doctor/review/fmt/
prune/add/diff, multi-file search). Where commands overlap the
canonical CLI (validate/search/explain) it warns on stderr -- the
argument shapes and legacy semantics differ, so silently aliasing
them would mislead -- while capri/1 validation/formatting/rendering
already delegate to capri_sdk internally. `selftest` delegates to
the canonical SDK outright. Silence the warning with
CAPRI_TOOLING_NO_WARN=1.

Commands: search/validate/explain/diff/doctor/review/fmt/prune/add.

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
import argparse, collections, datetime, hashlib, json, math, os, re, stat, sys, tempfile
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
    scope:str=""        # capri/1 scope= path glob; "" = global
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
    verbatim:list=None          # legacy verbatim block lines, or None
    verbatim_errors:list=field(default_factory=list)
    items:list=field(default_factory=list)  # ordered legacy layout for fmt/prune
    line_of:dict=field(default_factory=dict)  # capri/1 id -> [line numbers]
    mixed_profile:bool=False

def _shapes(text):
    """(capri1-shaped, capri3-shaped) record counts outside verbatim."""
    capri1=capri3=0; in_verb=False
    for line in text.splitlines():
        if line.strip()=="===verbatim===": in_verb=True; continue
        if line.strip()=="===end===": in_verb=False; continue
        if in_verb: continue
        if re.match(r"^F\d+ \S+ \S+$",line): capri3+=1; continue
        m=re.match(r"^@\S+ ([A-Za-z]) (\S+)",line)
        if not m: continue
        if re.fullmatch(r"\d+:\d+",m.group(2)): capri3+=1
        else: capri1+=1
    return capri1,capri3

def _is_capri1(text):
    text=text.lstrip("\ufeff")
    if re.match(r"#capri/1(\s|$)",text):
        return True
    if re.match(r"#capri/",text):
        return False  # capri/3, capri/2, capri/10, ... are not capri/1
    # Headerless: scan outside any verbatim block (its content is source
    # text, never records) for the capri/3 source table / record shape.
    capri1,capri3=_shapes(text)
    return capri1>0 and capri3==0

def _mixed_profile(text):
    """Both profiles' record shapes present, or header/shape disagreement.
    Such a file must be flagged, never silently read as either profile."""
    text=text.lstrip("\ufeff")
    capri1,capri3=_shapes(text)
    if re.match(r"#capri/1(\s|$)",text): return capri3>0
    if re.match(r"#capri/3(\s|$)",text): return capri1>0
    if re.match(r"#capri/",text): return False
    return capri1>0 and capri3>0

def read_text(path):
    """Strict UTF-8 read of a regular file. Invalid bytes / FIFOs / dirs
    raise instead of being silently replacement-char mangled (which a
    later --write would bake into the file) or blocking forever."""
    flags=os.O_RDONLY|getattr(os,"O_NONBLOCK",0)
    fd=os.open(path,flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(f"not a regular file: {path}")
        chunks=[]
        while True:
            chunk=os.read(fd,65536)
            if not chunk: break
            chunks.append(chunk)
    finally:
        os.close(fd)
    return b"".join(chunks).decode("utf-8")  # UnicodeDecodeError propagates

def parse(path, text=None):
    if text is None:
        text=read_text(path)
    doc=Doc(path=path, raw=text, mixed_profile=_mixed_profile(text))
    text=text.lstrip("\ufeff")
    if _is_capri1(text):
        sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
        import capri_sdk as sdk
        doc.version="1"
        doc.header=text.splitlines()[0] if text.startswith("#capri/1") else ""
        m=re.search(r"src=(\S+)",doc.header); doc.generated_from=m.group(1) if m else ""
        in_verb=False
        for i,line in enumerate(text.splitlines(),1):
            if line.strip()=="===verbatim===": in_verb=True; continue
            if line.strip()=="===end===": in_verb=False; continue
            if in_verb: continue
            mm=re.match(r"@(\S+)\s",line)
            if mm: doc.line_of.setdefault(mm.group(1),[]).append(i)
        for n,r in enumerate(sdk.parse(text)):
            src_line=0
            mm=re.search(r":(\d+)$",str(r.get("src","")))
            if mm: src_line=int(mm.group(1))
            rid=int(r["id"]) if str(r["id"]).isdigit() else n
            flags=[r["ev"]] if r.get("ev") else []
            lines=doc.line_of.get(str(r["id"]),[0])
            doc.records.append(Record(rid,r["kind"],0,src_line,flags,r["body"],path,
                                      lines[0],
                                      sid=str(r["id"]),exp=str(r.get("exp","")),
                                      scope=str(r.get("scope",""))))
        # duplicate ids: give later records their own line numbers
        seen={}
        for r in doc.records:
            lines=doc.line_of.get(r.sid,[r.line_no])
            idx=seen.get(r.sid,0); seen[r.sid]=idx+1
            if idx<len(lines): r.line_no=lines[idx]
        return doc
    in_verb=False
    for i,line in enumerate(text.splitlines(),1):
        if in_verb:
            if line.strip()=="===end===":
                in_verb=False; doc.items.append(("verbatim-end",line.rstrip()))
            else:
                doc.verbatim.append(line[1:] if re.match(r"^\\+===end===$",line.strip()) else line)
            continue
        if line.strip()=="===verbatim===":
            if doc.verbatim is not None:
                doc.verbatim_errors.append((i,"multiple verbatim blocks"))
            else:
                doc.verbatim=[]
            in_verb=True; doc.items.append(("verbatim-start",line.rstrip()))
            continue
        if line.strip()=="===end===":
            doc.verbatim_errors.append((i,"===end=== without ===verbatim==="))
            doc.other_lines.append((i,line)); doc.items.append(("other",line.rstrip()))
            continue
        if i==1 and line.startswith("#capri/"):
            doc.header=line; doc.version=line.split()[0].split("/",1)[1]
            m=re.search(r"(?:generated-from\s+|source=)(\S+)",line)
            if m: doc.generated_from=m.group(1)
            doc.items.append(("header",line)); continue
        m=re.match(r"^F(\d+)\s+(\S+)\s+(\S+)\s*$",line)
        if m:
            src={"idx":int(m.group(1)),"name":m.group(2),"hash":m.group(3)}
            doc.sources.append(src); doc.items.append(("source",src)); continue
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
                while True:
                    w=rest.split(None,1)
                    if len(w)==2 and w[0] in FLAGS and not w[1][0].islower():
                        flags.append(w[0]); rest=w[1]
                    else: break
            elif first:
                rest=(first+" "+rest).strip()
            rec=Record(int(m.group(1)),m.group(2),int(m.group(3)),
                       int(m.group(4)),flags,rest.strip(),path,i)
            doc.records.append(rec); doc.items.append(("record",rec)); continue
        if line.startswith("|") and doc.records and doc.items and \
                doc.items[-1][0] in ("record","continuation"):
            doc.records[-1].continuations.append(line.rstrip())
            doc.items.append(("continuation",line.rstrip())); continue
        if not line.strip():
            doc.items.append(("blank","")); continue
        doc.other_lines.append((i,line)); doc.items.append(("other",line.rstrip()))
    if in_verb:
        doc.verbatim_errors.append((len(text.splitlines()),"unterminated verbatim block"))
    return doc

def collect(paths, missing=None):
    """Files for paths (dirs recursed for .capri/.capri3). Missing or
    non-regular explicit paths are reported via `missing` (and stderr),
    never silently dropped: validate on a typo'd path must not pass.
    Duplicates (same real file twice, e.g. pre-commit) are de-duplicated.
    FIFOs/devices are never opened."""
    files=[]; seen=set()
    def _add(f):
        key=os.path.realpath(f)
        if key not in seen: seen.add(key); files.append(f)
    for p in paths:
        if os.path.isdir(p) and not os.path.islink(p):
            for root,dirs,names in os.walk(p):
                dirs[:]=sorted(d for d in dirs if d not in {".git","__pycache__"}
                               and not os.path.islink(os.path.join(root,d)))
                for n in sorted(names):
                    f=os.path.join(root,n)
                    if n.endswith((".capri",".capri3")) and os.path.isfile(f):
                        _add(f)
        elif os.path.isfile(p):
            _add(p)
        else:
            print(f"warning: no such path: {p}",file=sys.stderr)
            if missing is not None: missing.append(p)
    return files

# ---------------- validation / doctor / review ----------------
def validate(doc, strict=False):
    """Return list of {level,code,line,message}. level: error|warning."""
    out=[]; add=lambda lv,code,ln,msg: out.append({"level":lv,"code":code,"line":ln,"message":msg,"path":doc.path})
    if doc.mixed_profile:
        add("error","mixed-profile",1,
            "capri/1 and legacy capri/3 record shapes in one file; "
            "split or migrate, profiles are never mixed")
    if doc.raw.startswith("\ufeff"):
        add("warning","bom",1,"UTF-8 BOM present")
    if doc.version=="1":
        sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
        import capri_sdk as sdk
        for e in sdk.validate(doc.raw.lstrip("\ufeff"), strict=strict):
            line=0
            m=re.search(r"@(\S+)|\bid (\S+)",e)
            rid=(m.group(1) or m.group(2)) if m else None
            if rid and doc.line_of.get(rid): line=doc.line_of[rid][-1]
            add("error","capri1",line,e)
        # Conflict candidates are warnings, never errors (same contract
        # as the legacy possible-contradiction heuristic below and
        # sdk.lint): doctor/validate must not be blind to capri/1
        # conflicts just because the file is canonical.
        try:
            recs=sdk.parse(doc.raw.lstrip("\ufeff"))
        except ValueError:
            recs=[]
        for c in sdk.contradictions(recs):
            line=(doc.line_of.get(c["b"]) or [0])[-1]
            add("warning","possible-contradiction",line,
                f"@{c['a']}~@{c['b']}: {c['reason']} "
                f"(overlap {c['overlap']}) — human check")
        return out
    if doc.version=="3":
        add("warning","deprecated-profile",1,"capri/3 deprecated: rename to .capri3 or migrate to capri/1")
    lines=doc.raw.splitlines()
    if not lines: add("error","empty-file",0,"file is empty"); return out
    if not doc.header: add("warning","missing-header",1,"no #capri/<ver> header")
    elif doc.version=="2": add("warning","docs-profile",1,"capri/2 is a docs profile, not capri/1 or legacy capri/3")
    elif doc.version not in {"1","3"}: add("error","unknown-version",1,f"version {doc.version!r}")
    if doc.header and not doc.generated_from: add("warning","no-generated-from",1,"header lacks generated-from provenance")
    if not doc.sources: add("warning","missing-source-table",1,"no F<idx> source line")
    src_seen={}
    for s in doc.sources:
        if s["idx"] in src_seen and src_seen[s["idx"]]!=(s["name"],s["hash"]):
            add("error","duplicate-source",0,
                f"F{s['idx']} redefined with different name/hash")
        elif s["idx"] in src_seen:
            add("warning","duplicate-source",0,f"F{s['idx']} declared twice")
        src_seen[s["idx"]]=(s["name"],s["hash"])
        if not re.fullmatch(r"[0-9a-fA-F]{8,64}",s["hash"]):
            add("warning","bad-source-hash",0,f"F{s['idx']} hash {s['hash']!r} not hex")
    for ln,msg in doc.verbatim_errors:
        add("error","verbatim",ln,msg)
    if doc.raw and not doc.raw.endswith("\n"): add("warning","no-final-newline",len(lines),"missing final newline")
    if "\r\n" in doc.raw: add("warning","crlf",0,"CRLF line endings")
    if "​" in doc.raw: add("warning","zero-width",0,"zero-width characters present")
    if not doc.records: add("error","no-records",0,"no records found")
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
        for f in r.flags:
            if re.fullmatch(r"x\d{4}-\d{2}-\d{2}",f):
                try: datetime.date.fromisoformat(f[1:])
                except ValueError:
                    add("error","bad-expiry-flag",r.line_no,f"@{r.id} flag {f} is not a date")
            elif f not in FLAGS:
                add("warning","unknown-flag",r.line_no,f"@{r.id} flag {f!r}")
        if r.stale: add("warning","stale-marker",r.line_no,f"@{r.id} marked stale/historical/closed")
        if SECRET.search(r.text) and not re.search(r"(?i)(example|redacted|placeholder|xxx|<[^>]+>|\.\.\.)",r.text): add("warning","possible-secret",r.line_no,f"@{r.id} looks like a credential")
        if re.search(r"\b(TODO|FIXME|XXX)\b",r.text): add("warning","todo",r.line_no,f"@{r.id} TODO/FIXME")
    for ln,line in doc.other_lines:
        if line.startswith("@"): add("error","malformed-record",ln,line[:80])
        elif line.startswith("#"): pass  # comments are legal, preserved by fmt
        elif not line.startswith("|"): add("warning","unparsed-line",ln,line[:80])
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
    missing=[]; files=collect(paths,missing)
    if missing: raise FileNotFoundError(f"no such path: {', '.join(missing)}")
    docs=[parse(f) for f in files]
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
               include_failed=False,include_expired=False,today=None,
               scope=None,**kw):
        if k is None or k<=0: return []
        if scope is not None:
            # Same visibility rule as capri_sdk.query: unscoped records
            # are global; a scoped record is visible only where its
            # scope path glob overlaps the query scope.
            sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
            import capri_sdk as _sdk
            if not _sdk._valid_scope(scope):
                raise ValueError(f"bad scope {scope!r}")
            _overlap=_sdk._scope_overlap
        else:
            _overlap=None
        import datetime as _dt
        today=today or _dt.date.today().isoformat()
        qt=tokens(query); exact=set(re.findall(r"@([A-Za-z0-9_-]+)",query))
        if not qt and not exact: return []
        scored=[]
        for i,r in enumerate(self.records):
            if kind and r.kind!=kind: continue
            if not include_failed and "failed" in r.flags: continue
            if not include_expired and r.exp and r.exp<today: continue
            if _overlap is not None and r.scope and \
                    not _overlap(r.scope,scope): continue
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
    missing=[]; files=collect(paths,missing)
    if missing: raise FileNotFoundError(f"no such path: {', '.join(missing)}")
    docs=[parse(f) for f in files]
    return docs,[r for d in docs for r in d.records]

# ---------------- diff / fmt / prune ----------------
def diff_docs(a,b):
    A={r.uid:r for r in a.records}; B={r.uid:r for r in b.records}
    return {"added":[{**asdict(B[i]),"uid":B[i].uid} for i in sorted(B.keys()-A.keys(),key=str)],
            "removed":[{**asdict(A[i]),"uid":A[i].uid} for i in sorted(A.keys()-B.keys(),key=str)],
            "changed":[{"id":(i if A[i].sid and not A[i].sid.isdigit() else int(i)),
                        "before":A[i].text,"after":B[i].text,
                        "kind":[A[i].kind,B[i].kind],
                        "scope":[A[i].scope,B[i].scope]}
                       for i in sorted(A.keys()&B.keys(),key=str)
                       if A[i].text!=B[i].text or A[i].kind!=B[i].kind
                       or A[i].flags!=B[i].flags or A[i].scope!=B[i].scope
                       or A[i].continuations!=B[i].continuations],
            "unchanged":sum(1 for i in A.keys()&B.keys()
                            if A[i].text==B[i].text and A[i].kind==B[i].kind
                            and A[i].flags==B[i].flags
                            and A[i].scope==B[i].scope
                            and A[i].continuations==B[i].continuations)}

def _legacy_line(r,rid=None):
    flags=(" ["+",".join(r.flags)+"]") if r.flags else ""
    return f"@{r.id if rid is None else rid} {r.kind} {r.file_idx}:{r.src_line}{flags} {r.text}".rstrip()

def _render_legacy(doc,keep_ids=None,renumber=False):
    """Render in original layout: header/sources/comments/blank lines/
    verbatim stay where they were (fmt must not move or drop them).
    keep_ids: set of id(record) to keep, or None for all."""
    out=[]; n=0; seen_src=set(); verb_written=False; last_rec=None
    for kind,payload in doc.items:
        if kind=="header":
            out.append(re.sub(r"\s+"," ",payload).strip())
        elif kind=="source":
            key=(payload["idx"],payload["name"],payload["hash"])
            if key in seen_src: continue  # exact duplicate declaration
            seen_src.add(key)
            out.append(f"F{payload['idx']} {payload['name']} {payload['hash']}")
        elif kind=="record":
            last_rec=payload
            if keep_ids is not None and id(payload) not in keep_ids:
                n+=1; continue
            out.append(_legacy_line(payload,n if renumber else None)); n+=1
        elif kind=="continuation":
            if keep_ids is None or (last_rec is not None and id(last_rec) in keep_ids):
                out.append(payload)
        elif kind=="verbatim-start":
            out.append("===verbatim===")
            if doc.verbatim is not None and not verb_written:
                out.extend(chr(92)+ln if re.match(r"^\\*===end===$",ln.strip()) else ln
                           for ln in doc.verbatim)
                verb_written=True
        elif kind=="verbatim-end":
            out.append("===end===")
        elif kind=="blank":
            out.append("")
        else:
            out.append(payload)
    while out and out[-1]=="": out.pop()
    return "\n".join(out)+"\n" if out else ""

def fmt_text(text,renumber=False):
    if _mixed_profile(text):
        raise ValueError("mixed capri/1 + capri/3 profile; refusing to format")
    if _is_capri1(text):
        sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
        import capri_sdk as sdk
        recs,verb,errs,*_rest=sdk._parse(text.lstrip("\ufeff"))
        errs=errs+[f"empty body {r['id']}" for r in recs if not r["body"]]
        if errs:
            raise ValueError("refusing to format invalid capri: "+"; ".join(errs))
        ids=[r["id"] for r in recs]
        if len(set(ids))!=len(ids) and any(r.get("supersedes") for r in recs):
            raise ValueError("cannot renumber duplicate ids with supersedes refs")
        if renumber:
            mapping={old:str(i) for i,old in enumerate(ids)}
            for i,r in enumerate(recs):
                if r.get("supersedes"):
                    r["supersedes"]=",".join(mapping.get(t,t)
                                             for t in str(r["supersedes"]).split(","))
                r["id"]=str(i)
        comments=[ln.rstrip() for ln in text.splitlines()
                  if ln.startswith("#") and not ln.startswith("#capri/")]
        return ("\n".join(comments)+"\n" if comments else "")+sdk._render(recs,verb)
    doc=parse("<fmt>",text)
    if doc.verbatim_errors:
        raise ValueError("refusing to format: "+"; ".join(m for _,m in doc.verbatim_errors))
    return _render_legacy(doc,renumber=renumber)

def prune_text(text,drop_stale=False):
    if _mixed_profile(text):
        raise ValueError("mixed capri/1 + capri/3 profile; refusing to prune")
    if _is_capri1(text):
        sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
        import capri_sdk as sdk
        recs,verb,errs,*_rest=sdk._parse(text.lstrip("\ufeff"))
        if errs:
            raise ValueError("refusing to prune invalid capri: "+"; ".join(errs))
        today=datetime.date.today().isoformat()
        sup=sdk._superseded_ids(recs,today) if hasattr(sdk,"_superseded_ids") else set()
        keep=[]; dropped=[]
        for r in recs:
            if (r.get("exp") and r["exp"]<today) or r.get("ev")=="failed" \
                    or str(r["id"]) in sup:
                dropped.append({"id":r["id"],"why":"expired/failed/superseded","text":""})
            else:
                keep.append(r)
        comments=[ln.rstrip() for ln in text.splitlines()
                  if ln.startswith("#") and not ln.startswith("#capri/")]
        out=("\n".join(comments)+"\n" if comments else "")+sdk._render(keep,verb)
        return out,dropped
    doc=parse("<prune>",text)
    if doc.verbatim_errors:
        raise ValueError("refusing to prune: "+"; ".join(m for _,m in doc.verbatim_errors))
    seen=set(); keep=set(); dropped=[]
    for r in doc.records:
        h=hashlib.sha1(r.text.lower().encode()).hexdigest()
        why=None
        if not r.text: why="empty"
        elif h in seen: why="duplicate-text"
        elif drop_stale and r.stale: why="stale"
        if why: dropped.append({"id":r.id,"why":why,"text":r.text[:80]})
        else: seen.add(h); keep.add(id(r))
    return _render_legacy(doc,keep_ids=keep),dropped

# ---------------- legacy capri/3 -> canonical capri/1 migration ----------------
# Kind letters differ between profiles; map by MEANING, never by letter:
#   legacy g guidance -> r rule      legacy s state     -> t state
#   legacy t task     -> q question  legacy p procedure -> s skill
#   legacy n note     -> f fact      r/f/d/q keep their meaning.
LEGACY_KIND_MAP = {"n": "f", "r": "r", "g": "r", "s": "t",
                   "t": "q", "p": "s", "f": "f", "d": "d", "q": "q"}
_EVIDENCE_FLAGS = {"verified", "reported", "inferred", "unverified",
                   "waived", "failed"}

_EV_RANK={"failed":0,"waived":1,"unverified":2,"inferred":3,"reported":4,"verified":5}
_FLAG_EV={"veri":"verified","hist":"waived","historical":"waived",
          "stale":"waived","superseded":"waived"}

def migrate_text(text):
    """Convert a legacy capri/3 index document to canonical capri/1 text.

    Source table entries become src=<name>:<line> provenance; evidence
    flags become ev= (conflicting flags resolve to the WEAKEST evidence,
    never an upgrade); x<date> flags become exp=; stale/superseded flags
    become ev=waived only when no evidence flag is present. Duplicate
    legacy ids are disambiguated with -2/-3 suffixes (output must
    validate). Comments stay comments; continuation/other lines and any
    legacy verbatim block are preserved in one verbatim block. Bodies
    are escaped with the SDK guard so leading metadata-like tokens,
    triggers and ^refs can never be re-read as metadata.
    """
    if _mixed_profile(text):
        raise ValueError("mixed capri/1 + capri/3 profile; refusing to migrate")
    if _is_capri1(text):
        return text if text.endswith("\n") else text + "\n"  # idempotent
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
    import capri_sdk as sdk
    doc = parse("<migrate>", text)
    if doc.verbatim_errors:
        raise ValueError("refusing to migrate: " +
                         "; ".join(m for _, m in doc.verbatim_errors))
    sources = {}
    for src in doc.sources:
        prev = sources.get(src["idx"])
        if prev is not None and prev != src["name"]:
            raise ValueError(f"F{src['idx']} redefined; refusing to migrate")
        sources[src["idx"]] = src["name"]
    used = {str(r.id) for r in doc.records}
    seen = {}
    lines = []
    rec_lines = {}
    for r in doc.records:
        kind = LEGACY_KIND_MAP.get(r.kind, "f")
        evs = [f for f in r.flags if f in _EVIDENCE_FLAGS]
        evs += [_FLAG_EV[f] for f in r.flags if f in _FLAG_EV]
        ev = min(evs, key=lambda e: _EV_RANK[e]) if evs else None
        if ev is None and r.stale:
            ev = "waived"
        exp = next((f[1:] for f in r.flags
                    if re.fullmatch(r"x\d{4}-\d{2}-\d{2}", f)), None)
        if exp:
            try:
                datetime.date.fromisoformat(exp)
            except ValueError:
                raise ValueError(f"@{r.id} expiry flag x{exp} is not a date") from None
        base_id = str(r.id)
        count = seen.get(base_id, 0)
        seen[base_id] = count + 1
        rid = base_id
        if count:
            suffix = count + 1
            rid = f"{base_id}-{suffix}"
            while rid in used:
                suffix += 1
                rid = f"{base_id}-{suffix}"
            used.add(rid)
        parts = [f"@{rid}", kind]
        if ev:
            parts.append(f"ev={ev}")
        if exp:
            parts.append(f"exp={exp}")
        src_name = sources.get(r.file_idx)
        if src_name:
            clean_src = re.sub(r"[^A-Za-z0-9._/-]", "_", src_name)
            parts.append(f"src={clean_src}:{r.src_line}")
        body = " ".join(str(r.text).split())
        if not body:
            body = "(empty legacy record)"  # never emit an invalid record
        parts.append(sdk._escape_body(body))
        line = " ".join(parts)
        if len(line) > sdk.MAX_LINE:
            raise ValueError(f"@{r.id} exceeds MAX_LINE; split it before migrating")
        rec_lines[id(r)] = line
    for kind, payload in doc.items:  # comments keep their place
        if kind == "record":
            lines.append(rec_lines[id(payload)])
        elif kind == "other" and payload.startswith("#") \
                and not payload.startswith("#capri/"):
            lines.append(payload)
    out = "\n".join(lines)
    if out:
        out += "\n"
    cont = [ln for r in doc.records for ln in r.continuations]
    cont += [ln for _, ln in doc.other_lines
             if not ln.startswith("#")]
    if doc.verbatim:
        cont += doc.verbatim
    if cont:
        esc = [chr(92) + ln if re.match(r"^\\*===end===$", ln.strip()) else ln
               for ln in cont]
        out += "===verbatim===\n" + "\n".join(esc) + "\n===end===\n"
    return out

# ---------------- safe add / retire ----------------
def add_record(path,rid,kind,body,ev="unverified",exp="",src="",scope="",
               supersedes="",triggers=(),dry_run=False):
    """Append one capri/1 record, or refuse and leave the file untouched.

    Retire is add with supersedes=<old id>: the SDK validator enforces
    authorization (evidence strength, same kind for gates/rules, no
    cross-scope), so there is no separate retire verb to keep in sync.
    Refusals (ValueError, file byte-identical): legacy/mixed profile,
    verbatim/compact files and header-default files (append position,
    trigger inheritance and inherited defaults would silently change
    the new record — run fmt first to materialize, or edit manually),
    duplicate id, bad kind/ev/exp/src/scope/trigger, missing
    supersedes target, and any candidate that introduces a validation
    error the file did not already have. The write itself is
    write_atomic. Returns (line, conflict_warnings)."""
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
    import capri_sdk as sdk
    text=read_text(path)
    if text.startswith("\ufeff"):
        raise ValueError("BOM present; run fmt --write first")
    if _mixed_profile(text) or not _is_capri1(text):
        raise ValueError("not a plain capri/1 file; refusing to add "
                         "(legacy files: migrate first)")
    lines=text.splitlines()
    if any(ln.strip() in ("===verbatim===","===end===") for ln in lines):
        raise ValueError("verbatim/compact file; refusing to add "
                         "(generated form — edit the source instead)")
    if lines and lines[0].startswith("#capri/1") and len(lines[0].split())>1:
        raise ValueError("header defaults present; run fmt --write to "
                         "materialize them before adding")
    body=" ".join(str(body).split())
    if not body:
        raise ValueError("empty body")
    if not sdk.IDOK.match(str(rid)):
        raise ValueError(f"bad id {rid!r}")
    if kind not in KINDS1:
        raise ValueError(f"bad kind {kind!r} (want one of {''.join(KINDS1)})")
    if ev not in _EVIDENCE_FLAGS:
        raise ValueError(f"bad ev {ev!r}")
    if exp and not sdk._valid_date(exp):
        raise ValueError(f"bad exp {exp!r} (want YYYY-MM-DD)")
    if src and not sdk.SRC_RE.match(src):
        raise ValueError(f"bad src {src!r}")
    if scope and not sdk._valid_scope(scope):
        raise ValueError(f"bad scope {scope!r}")
    trig=[t for t in triggers if t]
    for t in trig:
        if not sdk._trigger_ok(t):
            raise ValueError(f"bad trigger {t!r}")
    recs=sdk.parse(text)
    ids={r["id"] for r in recs}
    if str(rid) in ids:
        raise ValueError(f"duplicate id @{rid}")
    sup=[s for s in str(supersedes).split(",") if s]
    for s in sup:
        if s not in ids:
            raise ValueError(f"supersedes target @{s} not in file")
    parts=[f"@{rid}",kind,f"ev={ev}"]
    if exp: parts.append(f"exp={exp}")
    if src: parts.append(f"src={src}")
    if scope: parts.append(f"scope={scope}")
    if sup: parts.append("supersedes="+",".join(sup))
    # !- when triggerless: never inherit the previous record's triggers.
    parts.append("!"+",".join(trig) if trig else "!-")
    parts.append(sdk._escape_body(body))
    line=" ".join(parts)
    if len(line)>sdk.MAX_LINE:
        raise ValueError("record exceeds MAX_LINE; split it")
    candidate=(text.rstrip("\n")+"\n" if text.strip() else "#capri/1\n") \
        +line+"\n"
    before=collections.Counter(sdk.validate(text))
    after=collections.Counter(sdk.validate(candidate))
    new_errors=list((after-before).elements())
    if new_errors:
        raise ValueError("refusing to add: "+"; ".join(new_errors))
    warnings=[f"conflict {c['a']}~{c['b']}: {c['reason']}"
              for c in sdk.contradictions(sdk.parse(candidate))
              if str(rid) in (c["a"],c["b"])]
    if not dry_run:
        write_atomic(path,candidate)
    return line,warnings

# ---------------- CLI ----------------
# Exit codes: 0 ok / clean / hits / identical; 1 validation errors,
# strict warnings, fmt/prune --check dirty, diff differs, search no hits;
# 2 usage, missing/non-regular/unreadable/invalid-UTF-8 input, refused
# transforms. A missing path is never a silent pass.
def emit(obj,as_json):
    print(json.dumps(obj,indent=2,ensure_ascii=False) if as_json else obj)

def write_atomic(path,text):
    """Replace path with text atomically: temp file in the same directory,
    fsync, os.replace. Preserves the target's mode and follows a symlink
    to its target (the link itself is kept). A crash mid-write can never
    leave a truncated .capri behind."""
    target=os.path.realpath(path)
    st=os.stat(target)
    if not stat.S_ISREG(st.st_mode):
        raise OSError(f"not a regular file: {path}")
    fd,tmp=tempfile.mkstemp(dir=os.path.dirname(target) or ".",
                            prefix=".capri-",suffix=".tmp")
    try:
        with os.fdopen(fd,"w",encoding="utf-8",newline="") as fh:
            fh.write(text); fh.flush(); os.fsync(fh.fileno())
        os.chmod(tmp,stat.S_IMODE(st.st_mode))
        os.replace(tmp,target)
    except BaseException:
        try: os.unlink(tmp)
        except OSError: pass
        raise
    try:
        dfd=os.open(os.path.dirname(target) or ".",os.O_RDONLY)
        try: os.fsync(dfd)
        finally: os.close(dfd)
    except OSError:
        pass

def _files_or_error(paths):
    missing=[]; files=collect(paths,missing)
    if missing:
        raise _CliError(f"no such path: {', '.join(missing)}")
    if not files:
        raise _CliError("no .capri/.capri3 files found")
    return files

class _CliError(Exception):
    pass

# Commands whose names also exist on the canonical capri_sdk CLI with
# different argument shapes/semantics. Warn (stderr only; stdout and
# exit codes unchanged) instead of silently pretending to be `capri`.
_CANONICAL_OVERLAP={
    "validate":"capri validate [--strict] FILE... (capri_sdk.py)",
    "search":"capri query FILE WORDS... (capri_sdk.py)",
    "explain":"capri explain FILE WORDS... (capri_sdk.py)",
}

def main(argv=None):
    for _s in (sys.stdout,sys.stderr):
        try: _s.reconfigure(encoding="utf-8")
        except Exception: pass
    ap=argparse.ArgumentParser(prog="capri-tooling",description=__doc__)
    sub=ap.add_subparsers(dest="cmd",required=True)
    sub.add_parser("selftest",help="delegate to canonical capri_sdk selftest")
    for name in ("search","explain"):
        p=sub.add_parser(name); p.add_argument("query"); p.add_argument("paths",nargs="+")
        p.add_argument("-k",type=int,default=10); p.add_argument("--kind")
        p.add_argument("--no-stale",action="store_true"); p.add_argument("--json",action="store_true")
        p.add_argument("--include-failed",action="store_true")
        p.add_argument("--include-expired",action="store_true")
        p.add_argument("--scope",help="scope path glob, e.g. repo/capri or repo/**")
    for name in ("validate","doctor","review"):
        p=sub.add_parser(name); p.add_argument("paths",nargs="+")
        p.add_argument("--json",action="store_true"); p.add_argument("--strict",action="store_true")
    p=sub.add_parser("diff",help="exit 1 when the files differ")
    p.add_argument("a"); p.add_argument("b"); p.add_argument("--json",action="store_true")
    p=sub.add_parser("migrate",help="legacy capri/3 index -> canonical capri/1 (stdout)")
    p.add_argument("path")
    p=sub.add_parser("add",help="append one capri/1 record atomically; "
                     "retire with --supersedes <old-id> (refuses unsafe adds)")
    p.add_argument("path"); p.add_argument("--id",required=True)
    p.add_argument("--kind",required=True); p.add_argument("--ev",default="unverified")
    p.add_argument("--exp",default=""); p.add_argument("--src",default="")
    p.add_argument("--scope",default=""); p.add_argument("--supersedes",default="")
    p.add_argument("--trigger",default="",help="comma-separated triggers")
    p.add_argument("--dry-run",action="store_true")
    p.add_argument("--json",action="store_true")
    p.add_argument("body",nargs="+")
    for name in ("fmt","prune"):
        p=sub.add_parser(name,help="one or more files (pre-commit passes many); "
                                   "stdout only for a single file")
        p.add_argument("paths",nargs="+")
        grp=p.add_mutually_exclusive_group()
        grp.add_argument("--check",action="store_true")
        grp.add_argument("--write",action="store_true")
        p.add_argument("--renumber",action="store_true"); p.add_argument("--drop-stale",action="store_true")
        p.add_argument("--json",action="store_true")
    a=ap.parse_args(argv)
    if a.cmd in _CANONICAL_OVERLAP and \
            os.environ.get("CAPRI_TOOLING_NO_WARN")!="1":
        print(f"warning: tooling/capri.py {a.cmd} is the legacy/tooling "
              f"CLI, not canonical capri; canonical form: "
              f"{_CANONICAL_OVERLAP[a.cmd]}. capri/1 files are still "
              f"checked via capri_sdk internally; legacy capri/3 "
              f"semantics differ. (CAPRI_TOOLING_NO_WARN=1 silences)",
              file=sys.stderr)
    try:
        return _run(a)
    except _CliError as e:
        print(f"error: {e}",file=sys.stderr); return 2
    except UnicodeDecodeError as e:
        print(f"error: input is not valid UTF-8: {e}",file=sys.stderr); return 2
    except (OSError,ValueError) as e:
        print(f"error: {e}",file=sys.stderr); return 2
    except BrokenPipeError:
        return 2

def _run(a):
    if a.cmd=="selftest":
        # Canonical command, canonical implementation: delegate, do
        # not grow a second selftest that can drift from capri_sdk.
        sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
        import capri_sdk as sdk
        sdk.selftest()
        return 0
    if a.cmd in ("search","explain"):
        if a.k<=0: raise _CliError("-k must be positive")
        files=_files_or_error(a.paths)
        recs=[r for f in files for r in parse(f).records]
        hits=Index(recs).search(a.query,k=a.k,kind=a.kind,include_stale=not a.no_stale,
                                include_failed=a.include_failed,
                                include_expired=a.include_expired,
                                scope=a.scope)
        if a.json: emit(hits,True)
        else:
            for h in hits:
                r=h["record"]
                print(f"{h['score']:.3f} {h['attribution']} [{r['kind']}] {r['text'][:160]}")
                if a.cmd=="explain": print(f"      terms={h['terms']} stale={Record(**r).stale}")
            if not hits: print("no hits")
        return 0 if hits else 1
    if a.cmd=="validate":
        files=_files_or_error(a.paths)
        issues=[i for f in files for i in validate(parse(f),strict=a.strict)]
        if a.json: emit(issues,True)
        else:
            for i in issues: print(f"{i['level']:7} {i['path']}:{i['line']} {i['code']} {i['message']}")
            print(f"{len(issues)} issue(s), {sum(i['level']=='error' for i in issues)} error(s)")
        bad=any(i["level"]=="error" for i in issues) or (a.strict and issues)
        return 1 if bad else 0
    if a.cmd in ("doctor","review"):
        files=_files_or_error(a.paths)
        docs=[parse(f) for f in files]
        issues=[i for d in docs for i in validate(d,strict=a.strict)]
        # doctor() re-collects; compute from already-checked files instead
        d=doctor(files)
        errors=sum(i["level"]=="error" for i in issues)
        if a.cmd=="doctor":
            if a.json: emit(d,True)
            else:
                print(f"files={d['files']} records={d['records']} est_tokens={d['est_tokens']} "
                      f"versions={d['versions']} kinds={d['kinds']} issues={d['issues']}")
                for c,v in d["warning_rates"].items():
                    print(f"  {c:26} n={v['count']:<6} files={v['file_rate']:.1%} per1k-rec={v['per_1000_records']}")
        else:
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
        if errors: return 1
        return 1 if (a.strict and issues) else 0
    if a.cmd=="diff":
        for f in (a.a,a.b):
            if not os.path.isfile(f): raise _CliError(f"no such path: {f}")
        d=diff_docs(parse(a.a),parse(a.b))
        if a.json: emit(d,True)
        else:
            for r in d["added"]: print(f"+ @{r['uid'] if 'uid' in r else r['id']} {r['text'][:120]}")
            for r in d["removed"]: print(f"- @{r['uid'] if 'uid' in r else r['id']} {r['text'][:120]}")
            for c in d["changed"]: print(f"~ @{c['id']}\n  - {c['before'][:120]}\n  + {c['after'][:120]}")
            print(f"unchanged={d['unchanged']}")
        return 1 if (d["added"] or d["removed"] or d["changed"]) else 0
    if a.cmd=="migrate":
        if not os.path.isfile(a.path): raise _CliError(f"no such path: {a.path}")
        sys.stdout.write(migrate_text(read_text(a.path)))
        return 0
    if a.cmd=="add":
        if not os.path.isfile(a.path): raise _CliError(f"no such path: {a.path}")
        line,warnings=add_record(
            a.path,a.id,a.kind," ".join(a.body),ev=a.ev,exp=a.exp,src=a.src,
            scope=a.scope,supersedes=a.supersedes,
            triggers=[t for t in a.trigger.split(",") if t],
            dry_run=a.dry_run)
        if a.json:
            emit({"path":a.path,"line":line,"warnings":warnings,
                  "written":not a.dry_run},True)
        else:
            print(("would add: " if a.dry_run else "added: ")+line)
            for w in warnings: print(f"warning: {w}",file=sys.stderr)
        return 0
    if a.cmd in ("fmt","prune"):
        if len(a.paths)>1 and not (a.check or a.write):
            raise _CliError("multiple files need --check or --write")
        results=[]; any_changed=False
        for path in a.paths:
            if not os.path.isfile(path): raise _CliError(f"no such path: {path}")
            text=read_text(path)
            if a.cmd=="fmt": new,dropped=fmt_text(text,renumber=a.renumber),[]
            else: new,dropped=prune_text(text,drop_stale=a.drop_stale)
            changed=new!=text; any_changed|=changed
            written=False
            if a.write and changed:
                write_atomic(path,new); written=True
            results.append({"path":path,"changed":changed,"dropped":dropped,
                            "written":written})
            if not a.json:
                if a.check: print(f"{'needs fmt/prune' if changed else 'clean'}: {path} dropped={dropped}")
                elif a.write: print(f"{'wrote' if changed else 'unchanged'}: {path} dropped={dropped}")
                else: sys.stdout.write(new)
        if a.json:
            emit(results[0] if len(results)==1 else results,True)
        return 1 if (a.check and any_changed) else 0
    return 2

if __name__=="__main__":
    raise SystemExit(main())
