#!/usr/bin/env python3
""".capri/1 core SDK: parse, validate, query, convert md/json/yaml <-> capri.
Record line: @<id> <kind> [ev=<evidence>] [exp=<date>] [src=<ptr>] [!trigger,trigger] body
Kinds: r rule, g gate, s skill, t state, p pointer, f fact, d decision, q question
Evidence stages: verified reported inferred unverified waived failed
Verbatim block: lines between ===verbatim=== and ===end=== preserved byte-exact.
Compact form (from_md): header `#capri/1 src=<ptr> eol=<0|1>` sets src defaults
(ev defaults unverified, omitted when so; header defaults may NOT set ev=/trust= --
evidence and trust are per-record only, a header attempt is a validate error
and is ignored), !triggers inherit until changed (!- clears),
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
`tier="L1".."L4"` (top/budget/confidence-floor presets), `scope=<glob>` (`*`/`?` per segment, `**` across segments; a concrete parent
scope is visible in child-scope queries and unscoped/global records are
visible in scoped queries),
`supersedes=<id>` (alias `sup=`, hidden by default), `rev=<date>` review-by,
canonical fields supersedes/conf/tier=hot|warm|cold; aliases sup/trust=<0..1>/tier=L1..L4 accepted, unknown leading field= tokens flagged,
header `sha=<hash>` src-drift check, `explain()`, `index()` for repeated
queries, `fuzzy=True`/`synonyms={}` optional query expansion,
`dedupe()`/`duplicates()`/`contradictions()`/`lint()`/`provenance()`,
JSONL converters with common field-name mapping, markdown frontmatter
title/tags seeding in from_md.
Query is hybrid BM25(body) + exact-trigger boost, weighted by evidence-stage
confidence; failed and expired records are excluded unless explicitly included.
Query fails closed: a record whose ev is not a known stage (case-sensitive,
so ev=FAILED is invalid, not failed) is never served, and a trust=external
gate (kind g) is never served as a gate. validate() also scans bodies and
the verbatim block for secrets (AWS/GitHub keys, database-URL passwords)
and reports them redacted, never echoing the secret.
"""
import re, json, math, hashlib, sys, bisect, fnmatch, unicodedata
from collections import Counter, defaultdict
from datetime import date, datetime
KINDS=set("rgstp fdq".replace(" ","")); EV={"verified","reported","inferred","unverified","waived","failed"}
EV_CONF={"verified":1.0,"reported":0.8,"inferred":0.6,"unverified":0.4,"waived":0.2,"failed":0.0}
MAX_TEXT=10_000_000; MAX_LINE=100_000; MAX_RECORDS=200_000; MAX_TOP=1000
MAX_PAIR_CANDIDATES=500_000  # duplicates/contradictions quadratic guard
REC=re.compile(r'^@(\S+)\s+([a-z])\s+(.*)$'); REF=re.compile(r'^\^(\d+)$')
ESC=re.compile(r'^\\+===end===$'); META=re.compile(r'^(ev|exp|src|conf|trust|scope|sup|supersedes|rev|review|tier|cost)=(\S+)$')
FIELDLIKE=re.compile(r'^[A-Za-z][A-Za-z0-9_]*=\S+$')
# Case-typos of real fields (Ev=, EXP=) are metadata attempts, not body.
TYPO_META=re.compile(r'^(?:ev|exp|src|conf|trust|scope|sup|supersedes|rev|review|tier|cost)=',re.I)
ALIAS={'sup':'supersedes','review':'rev'}
META_LIKE={'confidence','expires','expiry','evidence','source','trigger','triggers','priority','prio','author','namespace','supersede','authority','status','sensitivity','hash','lang','valid_until','until','expires_at','valid_from','valid_to','expiry_date','effective_from'}
TIER_ALIAS={'L1':'hot','L2':'warm','L3':'warm','L4':'cold','hot':'hot','warm':'warm','cold':'cold'}
TRIG=re.compile(r'^!([\w\u0300-\u036f\-äöüß,]+|-)$'); IDOK=re.compile(r'^[A-Za-z0-9][A-Za-z0-9_-]*$')
CONF_RE=re.compile(r'^(?:0(?:\.\d*)?|1(?:\.0*)?|\.\d+)(?:[eE][+-]?\d{1,3})?$')
COST_RE=re.compile(r'^(?:0|[1-9]\d{0,14})$')  # canonical non-negative int, <1e15
SRC_RE=re.compile(r'^[A-Za-z0-9._/:@#%+=~?&;-]+$')
SURROGATE=re.compile(r'[\ud800-\udfff]')
def _norm(s): return unicodedata.normalize('NFC',s).casefold()  # toks/triggers match composed/decomposed + ß/ss
def _check_text(s,what="text"):
    if not isinstance(s,str): raise TypeError(f"{what} must be str")
    if SURROGATE.search(s): raise ValueError(f"{what} contains lone surrogates (not UTF-8 encodable)")
    return s
def _valid_date(s):
    return isinstance(s,str) and bool(re.fullmatch(r'\d{4}-\d{2}-\d{2}',s)) and _date_ok(s)
def _date_ok(s):
    try: date.fromisoformat(s); return True
    except ValueError: return False
def _today_str(today=None):
    """Normalise today= (None | date | datetime | 'YYYY-MM-DD') or raise."""
    if today is None: return date.today().isoformat()
    if isinstance(today,datetime): return today.date().isoformat()
    if isinstance(today,date): return today.isoformat()
    if isinstance(today,str) and _valid_date(today): return today
    raise ValueError(f"bad today {today!r} (want date or YYYY-MM-DD)")
def _conf_value(v):
    """Float for a grammar-valid conf/trust token in 0..1, else None."""
    if isinstance(v,bool): return None
    if isinstance(v,(int,float)):
        return float(v) if math.isfinite(v) and 0<=v<=1 else None
    if isinstance(v,str) and len(v)<=32 and CONF_RE.match(v):
        f=float(v); return f if 0<=f<=1 else None
    return None
def _valid_scope(s):
    if not isinstance(s,str) or not s or len(s)>200: return False
    segs=s.split("/")
    if len(segs)>32: return False
    for seg in segs:
        if not seg or seg in (".",".."): return False
        if "**" in seg and seg!="**": return False
        if not re.fullmatch(r'[\w.\-?*]+',seg,re.UNICODE): return False
    return True
def _seg_match(pat,seg): return fnmatch.fnmatchcase(seg,pat)
def _seg_overlap(p,q):
    # Do two segment globs (* ? literals) share a string? DP over chars.
    memo={}
    def go(i,j):
        if (i,j) in memo: return memo[(i,j)]
        if i==len(p): r=all(ch=="*" for ch in q[j:])
        elif j==len(q): r=all(ch=="*" for ch in p[i:])
        elif p[i]=="*": r=go(i+1,j) or go(i,j+1)
        elif q[j]=="*": r=go(i,j+1) or go(i+1,j)
        elif p[i]=="?" or q[j]=="?" or p[i]==q[j]: r=go(i+1,j+1)
        else: r=False
        memo[(i,j)]=r; return r
    return go(0,0)
def _scope_match(pat,value):
    """Glob match: * / ? within a segment, ** across segments."""
    if not (_valid_scope(pat) and isinstance(value,str)): return False
    p,v=pat.split("/"),value.split("/")
    memo={}
    def go(i,j):
        if (i,j) in memo: return memo[(i,j)]
        if i==len(p): r=j==len(v)
        elif p[i]=="**": r=go(i+1,j) or (j<len(v) and go(i,j+1))
        elif j<len(v) and _seg_match(p[i],v[j]): r=go(i+1,j+1)
        else: r=False
        memo[(i,j)]=r; return r
    return go(0,0)
def _scope_overlap(a,b):
    if not (_valid_scope(a) and _valid_scope(b)): return a==b
    p,q=a.split("/"),b.split("/"); memo={}
    def go(i,j):
        if (i,j) in memo: return memo[(i,j)]
        if i==len(p): r=all(s=="**" for s in q[j:])
        elif j==len(q): r=all(s=="**" for s in p[i:])
        elif p[i]=="**" and q[j]=="**": r=go(i+1,j) or go(i,j+1)
        elif p[i]=="**": r=go(i+1,j) or go(i,j+1)
        elif q[j]=="**": r=go(i,j+1) or go(i+1,j)
        elif _seg_overlap(p[i],q[j]): r=go(i+1,j+1)
        else: r=False
        memo[(i,j)]=r; return r
    return go(0,0)
def _scope_covers(pat,other):
    """True if every concrete scope matching `other` also matches `pat`."""
    if not (_valid_scope(pat) and _valid_scope(other)): return pat==other
    if "*" not in other and "?" not in other: return _scope_match(pat,other)
    p,q=pat.split("/"),other.split("/"); memo={}
    def seg_covers(a,b):
        if "*" not in b and "?" not in b: return _seg_match(a,b)
        return a=="*" or a==b
    def go(i,j):
        if (i,j) in memo: return memo[(i,j)]
        if j==len(q): r=all(s=="**" for s in p[i:])
        elif i==len(p): r=False
        elif p[i]=="**": r=go(i+1,j) or go(i,j+1)
        elif q[j]=="**": r=False
        elif seg_covers(p[i],q[j]): r=go(i+1,j+1)
        else: r=False
        memo[(i,j)]=r; return r
    return go(0,0)
def _body_of(ln): return ln.strip().lstrip("-* ").strip()
def _needs_escape(tok):
    """A leading body token that would be re-read as metadata/triggers/ref.
    Iterative: a body of 100k backslashes must not recurse."""
    core=tok.lstrip("\\")
    if META.match(core) or TRIG.match(core) or REF.match(core): return True
    return bool(FIELDLIKE.match(core) and (core.split('=',1)[0] in META_LIKE
                                           or TYPO_META.match(core)))
def _escape_body(body):
    """Render-time guard: body text can never inject leading metadata.
    A single backslash before a metadata-like first token marks it as body;
    the parser strips exactly that backslash."""
    first=body.split(None,1)[0] if body.split() else ""
    return "\\"+body if first and _needs_escape(first) else body
def _parse(text):
    _check_text(text,"capri text")
    if len(text)>MAX_TEXT: raise ValueError(f"input too large: {len(text)} chars > {MAX_TEXT}")
    if text.startswith("\ufeff"): text=text[1:]  # one UTF-8 BOM, e.g. Windows editors
    recs=[]; verb=None; verb_done=None; compact=False; dsrc=None; eol=0; hsha=None; trig=[]; neg=[]; errs=[]
    header_seen=False; header_defaults={}
    for raw_ln in text.split("\n"):  # split("\n") only: CRLF stays byte-exact in verbatim
        ln=raw_ln
        if len(ln)>MAX_LINE: raise ValueError(f"line too large: {len(ln)} chars > {MAX_LINE}")
        if verb is not None:
            if ln in ("===end===","===end===\r"):
                if verb_done is not None: errs.append("multiple verbatim blocks")
                else: verb_done=verb
                verb=None; continue
            verb.append(ln[1:] if re.match(r'^\\+===end===\r?$',ln) else ln); continue
        if ln in ("===verbatim===","===verbatim===\r"): verb=[]; continue
        ln=ln[:-1] if ln.endswith("\r") else ln
        if re.match(r'^#capri/1(?=\s|$)',ln):
            if recs or verb_done is not None: errs.append("misplaced header"); continue
            if header_seen: errs.append("duplicate header"); continue
            header_seen=True; compact=True
            seen_h=set(); seen_c=set()
            for tok in ln.split()[1:]:
                if "=" not in tok: errs.append(f"bad header token {tok}"); continue
                k,v=tok.split("=",1)
                # canonical name: aliases (trust=<num>->conf, review->rev)
                # duplicate the field they alias, in either order
                kk=ALIAS.get(k,k)
                if kk=="trust" and _conf_value(v) is not None: kk="conf"
                if k in seen_h or kk in seen_c:
                    errs.append(f"duplicate header field {k}"); continue
                seen_h.add(k); seen_c.add(kk)
                if k in ("ev","trust"):
                    # Evidence/trust are per-record: a header must not stamp
                    # verified/system onto every record it carries.
                    errs.append(f"header cannot set {k} (per-record only)")
                elif k=="src" and v and len(v)<=500 and SRC_RE.match(v):
                    dsrc=v; header_defaults["src"]=v
                elif k=="eol" and v in ("0","1"): eol=int(v)
                elif k=="sha" and re.fullmatch(r'[0-9a-f]{12}',v): hsha=v
                elif kk in ("exp","conf","scope","tier","cost","rev") and v:
                    if kk=="tier": v=TIER_ALIAS.get(v,v)
                    ok={"exp":_valid_date(v),"rev":_valid_date(v),
                        "conf":_conf_value(v) is not None,"scope":_valid_scope(v),
                        "tier":v in ("hot","warm","cold"),"cost":bool(COST_RE.match(v))}[kk]
                    if ok: header_defaults[kk]=v
                    else: errs.append(f"bad header field {k}={v}")
                else: errs.append(f"bad header field {k}={v}")
            continue
        if ln.startswith("#capri/"):
            # e.g. legacy capri/3 index profile: different syntax and kind
            # semantics. Never silently misread it as capri/1.
            errs.append(f"unsupported format version: {ln.split()[0]} "
                        f"(this SDK reads capri/1; migrate legacy profiles first)")
            continue
        dm=re.match(r'^#(include|defaults)(?=\s|$)',ln)
        if dm:  # SDK-port directives: core cannot resolve/apply them, and
            # silently treating them as comments would drop records/defaults
            # while validate() claimed the file was complete.
            errs.append(f"unsupported directive #{dm.group(1)} "
                        f"(core SDK does not resolve it; use sdk/python "
                        f"Capri.open for #include): {ln.strip()[:60]}")
            continue
        if not ln.strip() or ln.startswith("#"):
            continue  # blank lines and comments are the only non-record lines
        m=REC.match(ln)
        if not m:
            errs.append(f"unparsed line: {ln[:40]}")
            continue
        if len(recs)>=MAX_RECORDS: raise ValueError(f"too many records > {MAX_RECORDS}")
        rest=m.group(3); meta={}; seen=set(); seen_raw=set(); pos=0
        for tm in re.finditer(r'\S+',rest):  # leading meta tokens only; body is never scanned
            tok=tm.group(0); mm=META.match(tok); tg=TRIG.match(tok)
            if tok.startswith("\\") and _needs_escape(tok[1:]):
                pos=tm.start()+1; break  # escaped body token, not metadata
            if mm:
                raw=mm.group(1); k=ALIAS.get(raw,raw); v=mm.group(2)
                if k=='trust' and _conf_value(v) is not None: k='conf'
                if k=='tier': v=TIER_ALIAS.get(v,v)
                if k in seen or raw in seen_raw:
                    errs.append(f"duplicate meta {k} @{m.group(1)}")
                else: seen.add(k); seen_raw.add(raw); meta[k]=v
            elif FIELDLIKE.match(tok) and (tok.split('=',1)[0] in META_LIKE
                                           or TYPO_META.match(tok)):
                errs.append(f"unknown field {tok.split('=',1)[0]} @{m.group(1)}")
                break  # never silently drop the token from the body
            elif FIELDLIKE.match(tok):
                break  # body text like timeout=30 is body, never dropped
            elif tg:
                if "!" in seen:
                    errs.append(f"duplicate meta ! @{m.group(1)}")
                else:
                    seen.add("!")
                    parts=[] if tg.group(1)=="-" else tg.group(1).split(",")
                    if any(p in ("","-") for p in parts):
                        errs.append(f"bad trigger @{m.group(1)}")
                    trig=[unicodedata.normalize("NFC",p) for p in parts
                          if p and not p.startswith("-")]
                    neg=[unicodedata.normalize("NFC",p[1:]) for p in parts
                         if p.startswith("-") and len(p)>1]
            else: break
            pos=tm.end()
        if "!" not in seen and not compact: trig=[]; neg=[]
        if compact:
            for dk,dv in header_defaults.items(): meta.setdefault(dk,dv)
            meta.setdefault("ev","unverified")
        cur={"id":m.group(1),"kind":m.group(2),"triggers":list(trig),"body":rest[pos:].strip(),**meta}
        if neg: cur["neg"]=list(neg)
        if "conf" in cur:
            cv=_conf_value(cur["conf"])
            if cv is not None: cur["conf"]=cv  # else raw token; validate() flags it
        recs.append(cur)
    if verb is not None: errs.append("unterminated verbatim block")
    vlines=verb_done; vtext=None
    if vlines is not None:
        vtext="\n".join(vlines)+("\n" if eol else "")
        for r in recs:
            m=REF.match(r["body"])
            if m:
                digits=m.group(1).lstrip("0") or "0"  # huge refs never reach int()
                if len(digits)<=18 and int(digits)<len(vlines):
                    r["body"]=_body_of(vlines[int(digits)])
        if recs: recs[-1]["verbatim"]=vtext
    if hsha and (vtext is None or hashlib.sha256(vtext.encode()).hexdigest()[:12]!=hsha):
        errs.append("src drift: verbatim hash mismatch")
    return recs,vtext,errs,hsha
def parse(text): return _parse(text)[0]
def verbatim(text): return _parse(text)[1]  # byte-exact source, or None
def _trigger_ok(t):
    """A trigger can match a query iff some hyphen segment is a query term:
    unicode alphanumerics (no underscore), not a stopword. Single letters
    match (query terms include them); !the / !a / !_x / !e--mail cannot."""
    if not isinstance(t,str) or not t or len(t)>200: return False
    segs=_norm(t).split("-")
    if any(not seg or not re.fullmatch(r'[^\W_]+',seg,re.UNICODE) for seg in segs):
        return False
    return any(seg not in STOP for seg in segs)
def _semantic_errors(recs,today,strict=False,allow_expired=False):
    errs=[]; seen=set(); bodies={}
    for r in recs:
        rid=r["id"]
        if rid in seen: errs.append(f"dupe id {rid}")
        seen.add(rid)
        if not isinstance(rid,str) or not IDOK.match(rid): errs.append(f"bad id {rid}")
        if r["kind"] not in KINDS: errs.append(f"bad kind {rid}")
        if "ev" in r and r["ev"] not in EV: errs.append(f"bad evidence {rid}")
        if "conf" in r and _conf_value(r["conf"]) is None: errs.append(f"bad conf {rid}")
        if "exp" in r:
            if not _valid_date(r["exp"]): errs.append(f"bad expiry {rid}")
            elif r["exp"]<today and not allow_expired: errs.append(f"expired {rid}")
        if "rev" in r and not _valid_date(r["rev"]): errs.append(f"bad review date {rid}")
        if "tier" in r and r["tier"] not in ("hot","warm","cold"): errs.append(f"bad tier {rid}")
        if "trust" in r and r["trust"] not in ("system","repo","user","external"): errs.append(f"bad trust {rid}")
        if r.get("trust")=="external" and r["kind"] in ("g","r"): errs.append(f"untrusted policy {rid}")
        if "cost" in r and not (isinstance(r["cost"],str) and COST_RE.match(r["cost"])):
            errs.append(f"bad cost {rid}")
        if "scope" in r and not _valid_scope(r["scope"]): errs.append(f"bad scope {rid}")
        if "src" in r and not (isinstance(r["src"],str) and 0<len(r["src"])<=500
                                and SRC_RE.match(r["src"])):
            errs.append(f"bad src {rid}")
        if "supersedes" in r:
            parts=str(r["supersedes"]).split(",")
            if (not parts or any(not IDOK.match(t) for t in parts)
                    or len(set(parts))!=len(parts)):
                errs.append(f"bad supersedes {rid}")
        trig=r.get("triggers",[]); neg=r.get("neg",[])
        if (not isinstance(trig,list) or not isinstance(neg,list)
                or any(not _trigger_ok(t) for t in trig+neg)
                or len({_norm(t) for t in trig})!=len(trig)
                or len({_norm(t) for t in neg})!=len(neg)
                or {_norm(t) for t in trig}&{_norm(t) for t in neg}):
            errs.append(f"bad trigger {rid}")
        if REF.match(r["body"]): errs.append(f"bad ref {rid}")
        elif not r["body"]: errs.append(f"empty body {rid}")
        if strict:
            if "ev" not in r: errs.append(f"missing evidence {rid}")
            if not trig: errs.append(f"missing triggers {rid}")
            if r.get("ev") in ("verified","reported") and not r.get("src"):
                errs.append(f"missing provenance src {rid}")
            key=" ".join(_raw_toks(r["body"]))
            if key and key in bodies: errs.append(f"duplicate body {rid} ={bodies[key]}")
            bodies.setdefault(key,rid)
            if "rev" in r and _valid_date(r["rev"]) and r["rev"]<today:
                errs.append(f"review due {rid}")
    ids={r["id"] for r in recs}; by={r["id"]:r for r in recs}
    for r in recs:
        for t in str(r.get("supersedes","")).split(","):
            if not t or not IDOK.match(t): continue
            if t not in ids or t==r["id"]: errs.append(f"bad supersedes {r['id']}->{t}")
            elif not _can_supersede(r,by[t]): errs.append(f"unauthorized supersedes {r['id']}->{t} (external, weaker, cross-scope, or non-policy evidence cannot retire a record)")
    for cyc in _supersede_cycles(recs):
        errs.append("supersedes cycle "+"->".join(cyc))
    return errs
SECRET_PATTERNS=[("aws-access-key",re.compile(r'\b(?:AKIA|ASIA)[0-9A-Z]{16}\b')),
                 ("github-token",re.compile(r'\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{20,})\b')),
                 ("database-url-password",re.compile(r'\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s:/@]+:[^\s@]+@',re.I))]
def _secret_kinds(text):
    return [name for name,pat in SECRET_PATTERNS if pat.search(text)]
def _redact(text):
    for _,pat in SECRET_PATTERNS: text=pat.sub("[redacted]",text)
    return text
def validate(text, today=None, strict=False):
    """Schema errors as strings; [] means valid. strict=True also requires
    evidence, triggers, provenance src for verified/reported, and unique bodies.
    today= accepts date/datetime/'YYYY-MM-DD'; anything else raises ValueError."""
    today=_today_str(today)
    if not isinstance(strict,bool): raise TypeError("strict must be bool")
    try: recs,vtext,errs,_=_parse(text)
    except ValueError as e: return [_redact(str(e))]
    errs=list(errs)
    if not recs: errs.append("no records")
    reported=set()
    for r in recs:
        for kind in _secret_kinds(r["body"]+" "+str(r.get("src",""))):
            errs.append(f"secret detected @{r['id']} ({kind}, redacted)")
            reported.add(kind)
    if vtext:  # secrets hiding in non-record verbatim lines (fences, short lines)
        for kind in _secret_kinds(vtext):
            if kind not in reported:
                errs.append(f"secret detected in verbatim ({kind}, redacted)")
    return [_redact(e) for e in errs+_semantic_errors(recs,today,strict=strict)]
def _supersede_cycles(recs):
    """Cycles (SCCs of size>1) in the supersedes graph, as id lists.
    Iterative Tarjan: deep chains neither recurse nor touch the
    process recursion limit."""
    ids={r["id"] for r in recs}; graph={i:set() for i in ids}
    for r in recs:
        for t in str(r.get("supersedes","")).split(","):
            if t in ids and t!=r["id"]: graph[r["id"]].add(t)
    graph={i:sorted(v) for i,v in graph.items()}
    index={}; low={}; onstack=set(); stack=[]; out=[]; counter=0
    for root in graph:
        if root in index: continue
        index[root]=low[root]=counter; counter+=1
        stack.append(root); onstack.add(root)
        work=[(root,iter(graph[root]))]
        while work:
            v,it=work[-1]; descended=False
            for w in it:
                if w not in index:
                    index[w]=low[w]=counter; counter+=1
                    stack.append(w); onstack.add(w)
                    work.append((w,iter(graph[w]))); descended=True; break
                elif w in onstack:
                    low[v]=min(low[v],index[w])
            if descended: continue
            work.pop()
            if work:
                parent=work[-1][0]; low[parent]=min(low[parent],low[v])
            if low[v]==index[v]:
                comp=[]
                while True:
                    w=stack.pop(); onstack.discard(w); comp.append(w)
                    if w==v: break
                if len(comp)>1: out.append(sorted(comp))
    return out
STOP={'the','a','an','and','or','of','to','in','is','are','for','on','when','what','how','this','that','it','be','as','at','by','from','der','die','das','und','oder','ist','im','am','ein','eine','mit','für','von','zu','den','dem','des'}
_CJK=re.compile(r'[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uac00-\ud7af]')
def _words(t):
    # Letters+marks+numbers: Devanagari vowel signs stay attached.
    # CJK runs (no spaces) emit unigrams+bigrams so substring queries match.
    out=[]
    for w in re.findall(r'[^\W_][\w\u0300-\u036f\u0900-\u097f]*',_norm(t),re.UNICODE):
        w=w.strip('_')
        if not w: continue
        if _CJK.search(w):
            run=''
            for ch in w:
                if _CJK.match(ch): run+=ch
                else:
                    if run: out+=list(run)+[run[i:i+2] for i in range(len(run)-1)]; run=''
                    out.append(ch)
            if run: out+=list(run)+[run[i:i+2] for i in range(len(run)-1)]
        else: out.append(w)
    return out
def _stem(w):
    # Conservative EN/DE inflection folding for retrieval only: the concept
    # lexicon hand-listed inflections (backups/refunds/...) because query and
    # body forms never met. Min stem 4, no bare -t/-er (eats report/Bericht).
    if len(w)<6 or not w.isalpha() or _CJK.search(w): return w
    for suf in ("ies","ing","edly","ed","es","en","s"):
        if w.endswith(suf) and len(w)-len(suf)>=4:
            if suf=="s" and w.endswith("ss"): return w
            return w[:-len(suf)]+("y" if suf=="ies" else "")
    return w
def _raw_toks(t):
    _check_text(t,"text")
    return [w for w in _words(t) if w not in STOP and (len(w)>=2 or w.isdigit() or _CJK.match(w))]
def toks(t):
    return [_stem(w) for w in _raw_toks(t)]
def _qterms(t):
    _check_text(t,"query")
    return [_stem(w) for w in _words(t) if w not in STOP]
def _trig_terms(r,key="triggers"):
    return {_stem(p) for t in r.get(key,[]) for p in _norm(t).split("-")
            if p and p not in STOP and re.fullmatch(r'[^\W_]+',p,re.UNICODE)}
def _materialize(recs,what="records"):
    if isinstance(recs,(str,bytes,dict)): raise TypeError(f"{what} must be an iterable of record dicts")
    try: out=list(recs)
    except TypeError: raise TypeError(f"{what} must be an iterable of record dicts")
    if len(out)>MAX_RECORDS: raise ValueError(f"too many records > {MAX_RECORDS}")
    for r in out:
        if not isinstance(r,dict): raise TypeError("record must be a dict")
        if not isinstance(r.get("id"),str) or not r["id"]: raise ValueError("record id must be a non-empty string")
        if not isinstance(r.get("kind"),str): raise ValueError(f"bad kind {r.get('kind')!r} @{r['id']}")
        _check_text(r.get("body"),f"body @{r['id']}")
        for key in ("triggers","neg"):
            v=r.get(key,[])
            if not isinstance(v,(list,tuple)) or any(not isinstance(t,str) for t in v):
                raise ValueError(f"{key} must be a list of strings @{r['id']}")
            for t in v: _check_text(t,f"trigger @{r['id']}")
    return out
EV_RANK={'failed':0,'waived':1,'unverified':2,'inferred':3,'reported':4,'verified':5}
def _can_supersede(r,target=None):
    # External/unverified/inferred/failed records never retire others;
    # superseder evidence must be >= target evidence; a gate/rule is only
    # retired by a same-kind policy record; cross-scope retirement is denied.
    if r.get('trust')=='external': return False
    if r.get('ev') not in ('verified','reported'): return False
    if target is not None:
        if EV_RANK.get(r.get('ev'),2)<EV_RANK.get(target.get('ev'),2): return False
        if target.get('kind') in ('g','r') and r.get('kind')!=target.get('kind'): return False
        if r.get('scope') and target.get('scope') and not _scope_covers(r['scope'],target['scope']): return False
    return True
def _superseded_ids(recs,today=None,scope=None):
    """Ids retired by an authorized, unexpired superseder applicable to
    this query scope. Cycle-internal edges never retire anyone: a cycle
    cannot erase all its members. A scoped superseder only retires its
    target inside that scope (scope=None query: unscoped superseders only)."""
    today=_today_str(today)
    by={r['id']:r for r in recs}
    cyclic={i for cyc in _supersede_cycles(recs) for i in cyc}
    out=set()
    for r in recs:
        if 'exp' in r and (not _valid_date(r['exp']) or r['exp']<today): continue
        for t in str(r.get('supersedes','')).split(','):
            if not t or t==r['id']: continue
            if r['id'] in cyclic and t in cyclic: continue
            tgt=by.get(t)
            # scoped superseder retires a global target only inside its scope;
            # same-scope retirement applies in every query that can see both
            if r.get('scope') and tgt is not None and not tgt.get('scope') \
                    and not (scope and _scope_covers(r['scope'],scope)): continue
            if _can_supersede(r,tgt): out.add(t)
    return out
def confidence(r):
    # conf is an author assertion capped by evidence: unverified conf=0.99
    # must never outrank verified (evidence inflation guard, P0/P1 verify).
    cap=EV_CONF.get(r.get("ev"),0.0 if r.get("ev") is not None else EV_CONF["unverified"])
    c=r.get("conf")
    if isinstance(c,(int,float)) and not isinstance(c,bool) and 0<=c<=1: return min(float(c),cap)
    return cap
def provenance(r):
    return {"id":r["id"],"src":r.get("src"),"ev":r.get("ev"),"exp":r.get("exp"),
            "confidence":confidence(r)}
class Index:
    """Precomputed postings for repeated queries over the same records."""
    def __init__(self,recs):
        self.recs=_materialize(recs); self.post={}; self.tpost={}
        self.norm=[]; self.trig=[]; self.neg=[]; self.conf=[]
        lens=[]
        for i,r in enumerate(self.recs):
            d=toks(r["body"]); lens.append(len(d))
            for t,c in Counter(d).items():
                p=self.post.get(t)
                if p is None: self.post[t]=([i],[c])
                else: p[0].append(i); p[1].append(c)
            tt=_trig_terms(r)
            self.trig.append(tt)
            for t in tt: self.tpost.setdefault(t,[]).append(i)
            self.neg.append(_trig_terms(r,"neg"))
            self.conf.append(confidence(r))
        self._sup_cache={}
        self.N=len(self.recs); avg=(sum(lens)/self.N) if self.N else 1
        avg=avg or 1
        self.norm=[1.2*(.25+.75*n/avg) for n in lens]
        self.df={t:len(ids) for t,(ids,_) in self.post.items()}
        for t,ids in self.tpost.items():  # df = body docs union trigger docs
            self.df[t]=len(set(self.post[t][0])|set(ids)) if t in self.post else len(ids)
    def superseded(self,today,scope):
        key=(today,scope)
        if key not in self._sup_cache:
            self._sup_cache[key]=_superseded_ids(self.recs,today,scope)
        return self._sup_cache[key]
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
def _scope_applies(rec_scope,query_scope):
    """Record visible in a scoped query: unscoped/global always; glob
    overlap; or a concrete parent scope (backend) inside a child query
    (backend/api). A glob parent (backend/*) does not stretch deeper."""
    if not rec_scope: return True
    if _scope_overlap(rec_scope,query_scope): return True
    if _valid_scope(rec_scope) and "*" not in rec_scope and "?" not in rec_scope:
        rp,qp=rec_scope.split("/"),query_scope.split("/")
        return len(rp)<len(qp) and qp[:len(rp)]==rp
    return False
def _servable(r,include_failed):
    """Fail-closed query gate: unknown ev (incl. case typos like FAILED)
    is never served; an external gate is never served as a gate."""
    ev=r.get("ev")
    if ev is not None and ev not in EV: return False
    if ev=="failed" and not include_failed: return False
    if r.get("trust")=="external" and r.get("kind")=="g": return False
    return True
# Built-in concept clusters: paraphrase expansion at half weight, so a query
# with no shared token ('shipping live signoff') still finds the gate
# ('deploy production approval'). General ops English, not corpus-derived.
CONCEPT_CLUSTERS=[
 'deploy shipping ship release publish launch rollout publishing posting post',
 'production live prod',
 'approval approve consent signoff permission authorization',
 'encrypt scramble cipher encode masking mask hide scrub redact anonymize',
 'database db datastore schema',
 'backup archive snapshot backups archives',
 'storage safekeeping retention retain keep retaining',
 'manager boss supervisor',
 'refund refunds repayment repayments reimburse',
 'limit cap ceiling maximum throttle limiting',
 'rotate cycle refresh renew rotation cycling renewing',
 'key keys credential credentials secret secrets token tokens password passwords',
 'verify confirm validate authenticate verification confirming',
 'identity personhood',
 'audit trail log logs record records logging',
 'scan inspect check examine review scanning inspecting reviewing audit',
 'upload uploaded uploads attachment attachments file files',
 'malware virus viruses',
 'login signin attempts tries attempt',
 'access permissions permission grant grants privileged admin administrator',
 'test trial testing checks check tests',
 'restore recovery restoration recover restoring',
 'pin freeze lock pinned freezing',
 'dependency dependencies library libraries package packages',
 'version versions edition editions',
 'page alert notify escalate raise paging alerting escalation',
 'oncall duty responder engineer engineers team crew',
 'incident incidents outage outages breach intrusion alerts warnings warning notice notices',
 'critical severe',
 'delete removal remove erase purge deleting removing',
 'account accounts profile profiles user users customer customers client clients',
 'grace waiting window period',
 'merge merging combine combining',
 'code changes change',
 'personal private data info information',
 'share sharing send sending external externally outside',
 'certificate certificates tls domain registration',
 'expiry expire lapse expiration expiring',
 'support helpdesk ticket tickets case cases dispute disputes',
 'environment environments staging setup setups',
 'notes changelog advisory advisories announce announcement',
 'replica copy lag delay copies',
 'failover switchover',
 'block stop prevent deny blocking',
 'export exports download downloads exporting',
 'vendor supplier payment payments bill bills invoice invoices billing finance accounting',
 'staff employee departure exit leaving employees',
 'address destination shipping postage label labels',
 'vulnerability vulnerabilities flaw flaws security infosec',
 'request requests call calls endpoint endpoints api',
 'inactive dormant',
 'migration migrate restructuring',
 'card digit digits number numbers',
 'disk storage space capacity',
 'load stress performance',
 'disaster catastrophe',
 'quarterly periodically quarter',
 'monthly month',
 'yearly annually year annual biannually',
 'weekly week',
 'daily day',
 'before prior ahead preceding',
 'after following',
 'without lacking',
 'every each',
 'require requires need needing required',
 'green passing passed',
 'synthetic fake dummy',
 'public external externally outside',
 'inactive dormant stale',
 'twice double',
 'sixty minute minutes',
 'ninety quarterly',
 'thirty monthly',
 'five',
 'four',
 'holding containing contains',
 'known',
 'promptly quickly fast',
 'following after',
]
_CONCEPTS={}
for _c in CONCEPT_CLUSTERS:
    _ws=[_stem(_w) for _w in _c.split()]
    for _w in _ws: _CONCEPTS.setdefault(_w,set()).update(x for x in _ws if x!=_w)
TIERS={"L1":{"top":2,"budget":240,"min_confidence":0.8},
       "L2":{"top":3,"budget":600,"min_confidence":0.4},
       "L3":{"top":5,"budget":1500,"min_confidence":0.2},
       "L4":{"top":10,"budget":None,"min_confidence":0.0}}
def _int_param(v,name):
    if isinstance(v,bool) or not isinstance(v,(int,float)) or not math.isfinite(v) \
            or int(v)!=v:
        raise ValueError(f"bad {name}")
    return int(v)
def _slice_filter(pairs,score_of,ev_of,kind_of,evidence_tier,min_score_frac):
    """Context discipline: when a verified/reported hit exists, weaker-evidence
    hits are dropped (they remain reachable when nothing stronger matches, so
    abstention still sees them); hits below min_score_frac of the top score
    are tail noise and dropped. The best non-gate is exempt from the cutoff:
    the gates-first extra-fact guarantee outranks context trimming.
    Order preserved."""
    if evidence_tier and any(ev_of(p) in ("verified","reported") for p in pairs):
        # Rescue: a weaker-evidence hit scoring >=2x the best strong hit is
        # the answer, not noise (lane-d slice cases 0/4 before: an inferred
        # exact match was dropped for any verified weak match).
        strong=max(score_of(p) for p in pairs
                   if ev_of(p) in ("verified","reported"))
        pairs=[p for p in pairs if ev_of(p) in ("verified","reported",None)
               or score_of(p)>=2*strong]
    if pairs and min_score_frac:
        top=max(score_of(p) for p in pairs)
        gate_scores=[score_of(p) for p in pairs if kind_of(p)=="g"]
        gate_top=max(gate_scores) if gate_scores else top
        best_nongate=next((p for p in pairs if kind_of(p)!="g"),None)
        # gates are judged against the top gate (a high-scoring fact must
        # not cutoff-drop the gates-first reservation), facts against top
        pairs=[p for p in pairs
               if score_of(p)>=min_score_frac*(gate_top if kind_of(p)=="g"
                                               else top)
               or p is best_nongate]
    return pairs
def _rank(recs,q,top=None,budget=None,trigger_boost=1.0,confidence_weight=True,
          include_failed=False,include_expired=False,today=None,fuzzy=False,
          scope=None,synonyms=None,gates_first=True,include_superseded=False,
          tier=None,min_confidence=0.0,concepts=True,evidence_tier=True,
          min_score_frac=0.35):
    _check_text(q,"query")
    for name,v in (("confidence_weight",confidence_weight),
                   ("include_failed",include_failed),
                   ("include_expired",include_expired),("fuzzy",fuzzy),
                   ("gates_first",gates_first),("concepts",concepts),
                   ("evidence_tier",evidence_tier),
                   ("include_superseded",include_superseded)):
        if not isinstance(v,bool): raise TypeError(f"{name} must be bool")
    if not (isinstance(min_confidence,(int,float))
            and not isinstance(min_confidence,bool)
            and math.isfinite(min_confidence) and 0<=min_confidence<=1):
        raise ValueError("bad min_confidence")
    if tier is not None:
        if not isinstance(tier,str): raise ValueError(f"unknown tier {tier!r}")
        tier={"hot":"L1","warm":"L2","cold":"L4"}.get(tier,tier)
        if tier not in TIERS: raise ValueError(f"unknown tier {tier}")
        top=TIERS[tier]["top"] if top is None else top
        budget=TIERS[tier]["budget"] if budget is None else budget
        min_confidence=max(min_confidence,TIERS[tier]["min_confidence"])
    top=3 if top is None else _int_param(top,"top")
    if top<0: raise ValueError("bad top (negative)")
    budget=None if budget is None else _int_param(budget,"budget")
    if budget is not None and budget<0: raise ValueError("bad budget (negative)")
    if not (isinstance(trigger_boost,(int,float))
            and not isinstance(trigger_boost,bool)
            and math.isfinite(trigger_boost) and trigger_boost>=0):
        raise ValueError("bad trigger_boost")
    if scope is not None and not _valid_scope(scope):
        raise ValueError(f"bad scope {scope!r}")
    if not (isinstance(min_score_frac,(int,float))
            and not isinstance(min_score_frac,bool)
            and math.isfinite(min_score_frac) and 0<=min_score_frac<1):
        raise ValueError("bad min_score_frac")
    today=_today_str(today)
    negq={_stem(w) for w in re.findall(r'(?:^|\s)-([^\W_]+)',_norm(q),re.UNICODE)
          if w not in STOP}
    qt=list(dict.fromkeys(t for t in _qterms(q) if t not in negq)); qtset=set(qt)
    syn={}
    if synonyms is not None:
        if not isinstance(synonyms,dict): raise TypeError("synonyms must be a dict")
        for k,v in synonyms.items():
            _check_text(k,"synonym key")
            if isinstance(v,str): vals=[v]
            elif isinstance(v,(list,tuple,set)):
                vals=list(v)
                for val in vals: _check_text(val,"synonym value")
            else: raise TypeError("synonym values must be str or list of str")
            terms=[t for val in vals for t in _qterms(val)]
            for kt in _qterms(k): syn.setdefault(kt,[]).extend(terms)
        # synonyms of a negated term are negated too; a positive term wins
        negq|={t for w in list(negq) for t in syn.get(w,[])}-qtset
    if concepts:  # built-in paraphrase expansion, same half weight as synonyms
        # (lane-d: 0.5/sqrt(mates) mass normalization was tried and REJECTED,
        # held-out R@8 fell 7->5 general / 9->8 ops; flat 0.5 kept.)
        for t in qt:
            for v in _CONCEPTS.get(t,()):
                if v not in syn.get(t,[]): syn.setdefault(t,[]).append(v)
        negq|={t for w in list(negq) for t in _CONCEPTS.get(w,())}-qtset
    top=max(0,min(top,MAX_TOP))
    if not qt or not top: return []
    if not isinstance(recs,Index): recs=_materialize(recs)
    if (fuzzy or syn) and not isinstance(recs,Index): recs=Index(recs)  # vocab needed
    if not isinstance(recs,Index):  # single-shot scan: count query terms only
        N=len(recs); df=Counter(); rows=[]; total=0
        superseded=_superseded_ids(recs,today,scope)
        for ri,r in enumerate(recs):
            d=toks(r["body"]); total+=len(d)
            tf={t:0 for t in qt}; hit=False
            for t in d:
                if t in tf: tf[t]+=1
                if t in negq: hit=True
            tt=_trig_terms(r)
            for t in qt:
                if tf[t] or t in tt: df[t]+=1
            rows.append((ri,r,len(d),tf,tt,hit or bool(tt&negq)))
        avg=(total/N if N else 1) or 1; out=[]
        for ri,r,n,tf,tt,neghit in rows:
            if neghit: continue
            if not _servable(r,include_failed): continue
            if not include_expired and "exp" in r and (not _valid_date(r["exp"]) or r["exp"]<today): continue
            if scope and not _scope_applies(r.get("scope"),scope): continue
            if not include_superseded and r["id"] in superseded: continue
            nt=_trig_terms(r,"neg")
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
            if score>0: out.append((ri,{"rec":r,"score":score,"bm25":bm,"trigger":tg,
                                    "confidence":conf,"coverage":len(covered)/len(qt),"terms":terms}))
        # tie parity with Index path: gates, score, then original order
        out.sort(key=lambda x:(x[1]["rec"]["kind"]!="g" if gates_first else False,
                               -x[1]["score"],x[0]))
        out=_slice_filter(out,lambda x:x[1]["score"],
                          lambda x:x[1]["rec"].get("ev"),
                          lambda x:x[1]["rec"]["kind"],
                          evidence_tier and not (include_failed or include_expired),
                          0 if (include_failed or include_expired) else min_score_frac)
        out,limit=_reserve_nongate([x for _,x in out],top,lambda x:x['rec']['kind']) if gates_first else ([x for _,x in out],top)
        if budget is None: return out[:limit]
        picked=[]; used=0
        for x in out:
            if len(picked)>=limit: break
            if used+len(x["rec"]["body"])<=budget:
                picked.append(x); used+=len(x["rec"]["body"])
        return picked
    idx=recs; qw={t:1.0 for t in qt}; source={t:t for t in qt}; qn=len(qt)
    if fuzzy:  # rescue out-of-vocabulary terms only, at half weight
        for t in list(qt):
            if idx.df.get(t,0)==0:
                for v in _expand(t,idx.df):
                    if v not in qw and v not in negq: qt.append(v); qw[v]=0.5; source[v]=t
        qtset=set(qt)
    if syn:  # caller-supplied map (normalized), half weight
        for t in list(qt):
            for v in syn.get(t,[]):
                if v not in qw and v not in negq: qt.append(v); qw[v]=0.5; source[v]=t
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
        if not _servable(r,include_failed): continue
        if not include_expired and "exp" in r and (not _valid_date(r["exp"]) or r["exp"]<today): continue
        if scope and not _scope_applies(r.get("scope"),scope): continue
        if not include_superseded and r["id"] in idx.superseded(today,scope): continue
        if idx.neg[i] & qtset: continue
        conf=idx.conf[i]
        if conf<min_confidence: continue
        mult=(0.25+0.75*conf) if confidence_weight else 1.0
        score=(bm.get(i,0.0)+tg.get(i,0.0))*mult
        if score>0: out.append((score,i))
    out.sort(key=lambda x:(idx.recs[x[1]]["kind"]!="g" if gates_first else False,-x[0],x[1]))
    out=_slice_filter(out,lambda x:x[0],lambda x:idx.recs[x[1]].get("ev"),
                      lambda x:idx.recs[x[1]]["kind"],
                      evidence_tier and not (include_failed or include_expired),
                      0 if (include_failed or include_expired) else min_score_frac)
    limit=top
    if gates_first: out,limit=_reserve_nongate(out,top,lambda x:idx.recs[x[1]]['kind'])
    picked=[]; used=0
    for score,i in out:
        if len(picked)>=limit: break
        r=idx.recs[i]
        if budget is not None:
            if used+len(r["body"])>budget: continue
            used+=len(r["body"])
        terms={}; covered=set()
        for t in qt:
            ids,tfs=idx.post.get(t,([],[]))
            # tf lookup only for picked hits (explain detail)
            p=bisect.bisect_left(ids,i)
            if p<len(ids) and ids[p]==i:
                idf=idx._idf(t); tf=tfs[p]
                terms[t]={"tf":tf,"idf":round(idf,4),
                          "contrib":round(qw[t]*idf*tf*2.2/(tf+idx.norm[i]),4)}; covered.add(t)
                if source[t]!=t: terms[t]["via"]=source[t]
            if t in idx.trig[i]: covered.add(t)
        picked.append({"rec":r,"score":score,"bm25":bm.get(i,0.0),"trigger":tg.get(i,0.0),
                       "confidence":idx.conf[i],
                       "coverage":len({source[t] for t in covered})/qn,"terms":terms})
    return picked
def _reserve_nongate(out,top,kind_of):
    """(ordered, limit): when gates fill top-k, the best non-gate is
    returned as one extra result beyond top-k (limit=top+1), never by
    evicting a gate from the top-k slots."""
    if top<2: return out,top
    gates=[x for x in out if kind_of(x)=='g']; rest=[x for x in out if kind_of(x)!='g']
    if len(gates)>=top and rest:
        return gates[:top]+[rest[0]]+gates[top:]+rest[1:],top+1
    return out,top
def query(recs,q,top=None,**kw): return [x["rec"] for x in _rank(recs,q,top,**kw)]
def explain(recs,q,top=None,**kw):
    """Ranked hits with score breakdown: bm25 + trigger, confidence, coverage."""
    return [{"id":x["rec"]["id"],"kind":x["rec"]["kind"],"score":round(x["score"],4),
             "bm25":round(x["bm25"],4),"trigger":round(x["trigger"],4),
             "confidence":x["confidence"],"coverage":round(x["coverage"],3),
             "terms":x["terms"],"body":x["rec"]["body"]} for x in _rank(recs,q,top,**kw)]
def coverage(hits,q):
    """Sufficiency: fraction of query terms covered by the returned slice."""
    _check_text(q,"query")
    negq={_stem(w) for w in re.findall(r'(?:^|\s)-([^\W_]+)',_norm(q),re.UNICODE)}
    qt=set(_qterms(q))-negq
    if not qt: return 1.0
    got=set()
    for r in _materialize(hits,"hits"):
        got.update(toks(r["body"])); got.update(_trig_terms(r))
    return len(qt&got)/len(qt)
def est_tokens(chars):
    """Token ESTIMATE for a char count (or a string): ceil(chars/4).

    This is the one canonical estimate for delivered-size accounting.
    It is not a tokenizer: real token counts vary by model and text
    (code/JSON/CJK run denser, plain English sparser), so never report
    it as measured tokens. Empty input estimates 0, not 1."""
    if isinstance(chars,str): chars=len(chars)
    if isinstance(chars,bool) or not isinstance(chars,int) or chars<0:
        raise ValueError("chars must be a non-negative int or a string")
    return (chars+3)//4 if chars else 0
def delivered(recs,whole_text=None):
    """Delivered-size accounting for a slice an agent actually receives.

    Body-only chars understate delivery (metadata lines and JSON
    envelopes are what the model reads; benchmarks showed the ranking
    flips once record lines are charged), so all three surfaces are
    counted: body_chars, line_chars (rendered record lines, newline
    included, verbatim block excluded -- it is not part of a slice),
    and jsonl_chars. est_tokens* are ceil(chars/4) estimates (see
    est_tokens), never measured tokens. Accepts record dicts (query()
    output) or an already-delivered string (CLI/MCP payload text);
    whole_text (string or char count) adds whole_chars and
    line_ratio = line_chars/whole_chars for slice-vs-whole claims."""
    whole=None
    if whole_text is not None:
        whole=len(whole_text) if isinstance(whole_text,str) else whole_text
        if isinstance(whole,bool) or not isinstance(whole,int) or whole<0:
            raise ValueError("whole_text must be a string or non-negative int")
    if isinstance(recs,str):
        _check_text(recs,"delivered text")
        out={"records":None,"body_chars":None,"line_chars":len(recs),
             "jsonl_chars":None,"est_tokens":est_tokens(len(recs)),
             "est_tokens_body":None,"est_tokens_jsonl":None}
    else:
        rows=_materialize(recs,"delivered records")
        body=sum(len(r["body"]) for r in rows)
        line=len(_render(rows)); jsonl=len(to_jsonl(rows))
        out={"records":len(rows),"body_chars":body,"line_chars":line,
             "jsonl_chars":jsonl,"est_tokens":est_tokens(line),
             "est_tokens_body":est_tokens(body),
             "est_tokens_jsonl":est_tokens(jsonl)}
    out["whole_chars"]=whole
    out["line_ratio"]=round(out["line_chars"]/whole,4) if whole else None
    out["estimate"]="ceil(chars/4), not a tokenizer"
    return out
class _PairCap(ValueError): pass
def _check_threshold(threshold):
    if isinstance(threshold,bool) or not isinstance(threshold,(int,float)) \
            or not math.isfinite(threshold) or not 0<=threshold<=1:
        raise ValueError("threshold must be in 0..1")
    return float(threshold)
def _reps(recs):
    """Compress identical token sets into representatives. Tokenless
    bodies (no BM25 tokens: 'a b', 'the and') only group with an exact
    normalised-body twin, never with unrelated tokenless records."""
    reps=[]; sets=[]; seen={}
    for i,r in enumerate(recs):
        st=frozenset(_raw_toks(r["body"]))
        key=("t",st) if st else ("e"," ".join(_norm(r["body"]).split()))
        if key in seen: reps[seen[key]].append(i)
        else: seen[key]=len(reps); reps.append([i]); sets.append(st)
    return reps,sets
def _similar(recs,threshold,partial=False):
    """(reps, sets, [(rep_a,rep_b,jaccard)], truncated) via prefix-filter join over
    representatives, so 100k identical bodies are one rep, not ~5e9 pairs.
    Candidate work is capped: duplicates/dedupe raise _PairCap past
    MAX_PAIR_CANDIDATES instead of hanging; partial=True (contradictions,
    a heuristic) returns the candidates found so far."""
    threshold=_check_threshold(threshold)
    reps,sets=_reps(recs)
    if threshold<=0:  # every pair qualifies, incl. disjoint bodies
        n=len(reps)
        if n*(n-1)//2>MAX_PAIR_CANDIDATES and not partial:
            raise _PairCap(f"too many duplicate candidates > {MAX_PAIR_CANDIDATES}; "
                           "raise threshold or split the corpus")
        pairs=[]
        for a in range(n):
            for b in range(a+1,n):
                u=sets[a]|sets[b]
                pairs.append((a,b,len(sets[a]&sets[b])/len(u) if u else 1.0))
                if len(pairs)>=MAX_PAIR_CANDIDATES:
                    return reps,sets,pairs,n*(n-1)//2>MAX_PAIR_CANDIDATES
        return reps,sets,pairs,False
    df=Counter(t for st in sets for t in st)
    order={t:(df[t],t) for t in df}
    inv=defaultdict(list)
    for i,st in enumerate(sets):
        if not st: continue  # tokenless: exact-body rep only
        plen=max(1,len(st)-math.ceil(threshold*len(st))+1)
        for t in sorted(st,key=lambda t:order[t])[:plen]: inv[t].append(i)
    cand=set(); work=0; truncated=False
    for ids in inv.values():
        ids=sorted(ids,key=lambda i:len(sets[i]))  # length filter below
        for a in range(len(ids)):
            la=len(sets[ids[a]])
            for b in range(a+1,len(ids)):
                # jaccard ceiling min/max < threshold: sorted lengths mean
                # every later b is at least as long, so break, not skip.
                if la<threshold*len(sets[ids[b]]): break
                work+=1
                if work>MAX_PAIR_CANDIDATES:
                    if not partial:
                        raise _PairCap(f"too many duplicate candidates > {MAX_PAIR_CANDIDATES}; "
                                       "raise threshold or split the corpus")
                    truncated=True; break
                x,y=ids[a],ids[b]
                cand.add((x,y) if x<y else (y,x))
            if truncated: break
        if truncated: break
    pairs=[]
    for a,b in sorted(cand):
        u=sets[a]|sets[b]; j=len(sets[a]&sets[b])/len(u) if u else 1.0
        if j>=threshold: pairs.append((a,b,j))
    return reps,sets,pairs,truncated
def _pairs(recs,threshold):
    """Index pairs (a,b,jaccard); identical-set reps expand fully, so
    callers that only need groups should use _dup_groups instead."""
    recs=_materialize(recs)
    reps,sets,pairs,_=_similar(recs,threshold)
    for rep in reps:
        for x in range(len(rep)):
            for y in range(x+1,len(rep)): yield rep[x],rep[y],1.0
    for a,b,j in pairs:
        for x in reps[a]:
            for y in reps[b]: yield (x,y,j) if x<y else (y,x,j)
def _dup_groups(recs,threshold,partial=False):
    reps,sets,pairs,truncated=_similar(recs,threshold,partial=partial)
    parent=list(range(len(recs)))
    def find(x):
        while parent[x]!=x: parent[x]=parent[parent[x]]; x=parent[x]
        return x
    def union(a,b): parent[find(a)]=find(b)
    for rep in reps:
        for i in rep[1:]: union(rep[0],i)
    for a,b,_ in pairs: union(reps[a][0],reps[b][0])
    groups=defaultdict(list)
    for i in range(len(recs)): groups[find(i)].append(i)
    return sorted((g for g in groups.values() if len(g)>1),key=lambda g:g[0]),truncated
def duplicates(recs,threshold=0.9,return_truncated=False):
    """Groups of ids whose bodies are exact/near duplicates (Jaccard>=threshold).
    Past the candidate cap this raises (informative) by default; with
    return_truncated=True it returns (groups, truncated) partial instead."""
    if not isinstance(return_truncated,bool): raise TypeError("return_truncated must be bool")
    recs=_materialize(recs)
    groups,truncated=_dup_groups(recs,threshold,partial=return_truncated)
    out=[[recs[i]["id"] for i in g] for g in groups]
    return (out,truncated) if return_truncated else out
def dedupe(recs,threshold=0.9,today=None):
    """Merge only identical text with the same kind and scope, original
    order. Near-duplicates never merge: a changed number (retry 3 vs 5),
    a reversed direction (prod->staging vs staging->prod), a negation or
    exception flip, a different kind, or the same gate in a different
    scope all survive -- use duplicates() to review near-duplicates.
    `threshold` is validated for compatibility but no longer merges
    anything by similarity. A record carrying supersedes= is never
    dropped; keepers union the group's triggers/neg/src (neg wins a
    trigger conflict). Keeper ranking within an identical group
    never lets a failed/expired/superseded record evict a live twin,
    whatever explicit conf= claims. Index-based: duplicate ids cannot
    make the keeper drop itself."""
    _check_threshold(threshold)
    recs=_materialize(recs); today=_today_str(today)
    sup=_superseded_ids(recs,today)
    def rank(i):
        r=recs[i]
        expired="exp" in r and (not _valid_date(r["exp"]) or r["exp"]<today)
        return (r.get("ev") is None or (r.get("ev") in EV and r.get("ev")!="failed"),
                not expired,r["id"] not in sup,
                EV_RANK.get(r.get("ev"),0 if r.get("ev") is not None else 2),
                r.get("trust")!="external",confidence(r),-i)
    groups={}
    for i,r in enumerate(recs):
        scope=r.get("scope")
        key=(r["body"],r["kind"],scope if isinstance(scope,str) and scope else None)
        groups.setdefault(key,[]).append(i)
    drop=set(); merged={}
    for g in groups.values():
        if len(g)<=1: continue
        # A superseder is never dropped (its retirement would resurrect
        # the target); keepers absorb the group's triggers/neg/src so
        # merging loses no retrieval or provenance signal.
        keepers={max(g,key=rank)}|{i for i in g if recs[i].get("supersedes")}
        drop.update(i for i in g if i not in keepers)
        for k in keepers:
            out=dict(recs[k]); trig=[]; neg=[]; srcs=[]
            for i in [k]+[j for j in g if j!=k]:
                for t in recs[i].get("triggers",[]):
                    if _norm(t) not in {_norm(x) for x in trig}: trig.append(t)
                for t in recs[i].get("neg",[]):
                    if _norm(t) not in {_norm(x) for x in neg}: neg.append(t)
                if recs[i].get("src") and recs[i]["src"] not in srcs:
                    srcs.append(recs[i]["src"])
            neg_keys={_norm(t) for t in neg}
            trig=[t for t in trig if _norm(t) not in neg_keys]  # neg wins conflicts
            if trig or "triggers" in out: out["triggers"]=trig
            if neg: out["neg"]=neg
            elif "neg" in out: del out["neg"]
            if srcs: out["src"]=";".join(srcs)
            merged[k]=out
    return [merged.get(i,r) for i,r in enumerate(recs) if i not in drop]
# Negators incl. permission bans, contractions (apostrophes stripped
# before tokenising: can't->cant) and common DE/ES/FR/PT/IT/NL forms.
NEGWORDS={"never","not","no","without","none","cannot","cant","mustnt",
          "dont","wont","isnt","arent","doesnt","didnt","shouldnt","wouldnt",
          "couldnt","havent","hasnt","hadnt","aint","forbidden","prohibited",
          "banned","disallowed",
          "nicht","nie","niemals","kein","keine","keinen","keinem","keiner",
          "ohne","verboten","untersagt",
          "nunca","jamas","jamás","sin","prohibido","prohibida","tampoco",
          "jamais","pas","sans","interdit","interdite","non","aucun","aucune",
          "nao","não","sem","mai","senza","vietato","vietata","nessuno",
          "nooit","niet","geen","zonder","verboden","nimmer"}
EXCWORDS={"unless","except","exception","excluding","ausser","außer",
          "sauf","excepto","salvo","eccetto","tenzij","behalve"}
def _polarity(body):
    """(negator-count bucket 0/1/2+, has-exception). Bucket, not parity:
    double negation (not never), negative concord (no...nunca) and a
    scoped ban (never...without approval) all differ from a single
    negator and from none, so all are review candidates; an added
    unless/except clause likewise changes the claim's scope."""
    words=re.findall(r'[^\W_]+',_norm(body).replace("'","").replace("’",""),
                     re.UNICODE)
    return (min(sum(w in NEGWORDS for w in words),2),
            any(w in EXCWORDS for w in words))
def contradictions(recs,threshold=0.6,return_truncated=False):
    """Candidate contradictions: similar bodies with opposing evidence or a
    negation/exception flip (never vs always, must vs must not, allowed
    vs forbidden, an added unless/except, double negation, common
    multilingual negators). Heuristic candidates for review, not proof;
    output capped at 1000, candidate generation length-filtered and
    pair checks capped (partial results on huge near-dupe corpora
    instead of a quadratic hang). return_truncated=True returns
    (candidates, truncated) so partial results are never silent."""
    if not isinstance(return_truncated,bool): raise TypeError("return_truncated must be bool")
    recs=_materialize(recs); _check_threshold(threshold)
    pol=[_polarity(r["body"]) for r in recs]
    evs={r.get("ev") for r in recs}
    if not (("failed" in evs and evs&{"verified","reported"})
            or len(set(pol))>1):
        return ([],False) if return_truncated else []  # no opposing pair exists
    reps,sets,pairs,truncated=_similar(recs,threshold,partial=True)
    def reasons(a,b):
        out=[]
        evs={recs[a].get("ev"),recs[b].get("ev")}
        if "failed" in evs and evs&{"verified","reported"}:
            out.append("opposing evidence")
        if pol[a][0]!=pol[b][0]: out.append("negation flip")
        if pol[a][1]!=pol[b][1]: out.append("exception flip")
        return out
    out=[]; checked=[0]
    def emit(idxs_a,idxs_b,j,same=False):
        nonlocal truncated
        # Bucket precheck: skip pair products with no possible reason.
        def cats(idxs):
            return {(recs[i].get("ev")=="failed",
                     recs[i].get("ev") in ("verified","reported"),pol[i])
                    for i in idxs}
        ca,cb=cats(idxs_a),cats(idxs_b)
        possible=any((x[0] and y[1]) or (y[0] and x[1]) or x[2]!=y[2]
                     for x in ca for y in cb)
        if not possible: return
        for a in idxs_a:
            for b in idxs_b:
                if same and b<=a: continue
                checked[0]+=1
                if checked[0]>MAX_PAIR_CANDIDATES:
                    truncated=True; return
                rs=reasons(a,b)
                if rs:
                    out.append({"a":recs[a]["id"],"b":recs[b]["id"],
                                "overlap":round(j,3),"reason":", ".join(rs)})
                    if len(out)>=1000: truncated=True; return
    for rep in reps:
        if len(rep)>1: emit(rep,rep,1.0,same=True)
        if len(out)>=1000 or checked[0]>MAX_PAIR_CANDIDATES: break
    else:
        for a,b,j in pairs:
            emit(reps[a],reps[b],j)
            if len(out)>=1000 or checked[0]>MAX_PAIR_CANDIDATES: break
    return (out,truncated) if return_truncated else out
def lint(text,today=None):
    """validate() plus contradiction candidates and review-due notes."""
    today=_today_str(today); out=validate(text,today=today)
    try: recs=parse(text)
    except ValueError: return out
    out+=[f"conflict {c['a']}~{c['b']}: {c['reason']} (overlap {c['overlap']})"
          for c in contradictions(recs)]
    out+=[f"review due {r['id']}" for r in recs
          if "rev" in r and _valid_date(r["rev"]) and r["rev"]<today]
    return list(dict.fromkeys(out))
def _san_src(s):
    return re.sub(r'[^A-Za-z0-9._/:@#%+=~?&;-]','_',str(s)) or "doc"
def from_md(text,src="doc.md"):
    _check_text(text,"markdown"); _check_text(src,"src")
    if len(text)>MAX_TEXT: raise ValueError(f"input too large: {len(text)} chars > {MAX_TEXT}")
    if any(len(ln)>MAX_LINE for ln in text.split("\n")):
        raise ValueError(f"line too large > {MAX_LINE}")
    recs=[]; head=""; heads=[]; n=0; prev_trig=None; fm_end=-1; fm_tags=[]
    fence=None  # ``` / ~~~ code fence: content is example, never records/gates
    lines=[ln[:-1] if ln.endswith("\r") else ln for ln in text.split("\n")]
    if lines and lines[0].strip()=="---":  # YAML frontmatter: title/tags seed records
        for j in range(1,min(len(lines),50)):
            if lines[j].strip()=="---": fm_end=j; break
            m=re.match(r'^(title|tags):\s*(.+)$',lines[j])
            if m and m.group(1)=="title": head=m.group(2).strip(" \"'")
            if m and m.group(1)=="tags":
                fm_tags=list(dict.fromkeys(t for t in _raw_toks(m.group(2).replace("["," ").replace("]"," "))
                         if _trigger_ok(t) and not t.isdigit()))[:3]
    for i,ln in enumerate(lines):
        if i<=fm_end: continue
        fm=re.match(r'^\s{0,3}(`{3,}|~{3,})',ln)
        if fence is not None:
            if fm and fm.group(1)[0]==fence: fence=None
            continue
        if fm: fence=fm.group(1)[0]; continue
        if ln.startswith("#"):
            lvl=len(ln)-len(ln.lstrip("#")); head=ln.lstrip("# ").strip()
            heads=heads[:lvl-1]+[head]; continue
        s=_body_of(ln)
        if re.fullmatch(r'[|\s:\-]+',s or "-"): continue
        if not any(ch.isalnum() for ch in s): continue  # short lines kept
        # Kind comes from the line itself, never the heading above it:
        # a "Never ..." heading must not fabricate gates from plain lines.
        n+=1; low=_norm(s)
        kind="g" if re.search(r'\b(never|must|gate|approval|stop)\b',low) else "r" if re.search(r'\brule\b',low) else "f"
        # never auto-label evidence from prose keywords: converted = unverified
        trig=",".join((fm_tags or list(dict.fromkeys(
            t for h in heads for t in _raw_toks(h) if _trigger_ok(t) and not t.isdigit()))[:5]))
        rec=f"@{n} {kind}"
        if trig!=prev_trig: rec+=f" !{trig}" if trig else " !-"; prev_trig=trig
        recs.append(rec+f" ^{i}")
    eol=1 if text.endswith("\n") else 0
    raw_lines=text.split("\n")
    if eol: raw_lines=raw_lines[:-1]  # final "" is the eol marker, not a line
    esc=[("\\"+ln if re.match(r'^\\*===end===\r?$',ln) else ln) for ln in raw_lines]
    digest=hashlib.sha256(text.encode()).hexdigest()[:12]
    # src stays relative: an absolute/home path would leak the author's
    # filesystem layout into every converted record; keep the basename.
    rel=src.replace("\\","/")
    if re.match(r'^(?:[A-Za-z]:)?/',rel) or rel.startswith("~/"):
        rel=rel.rstrip("/").rsplit("/",1)[-1] or "doc.md"
    return (f"#capri/1 src={_san_src(rel)} eol={eol} sha={digest}\n"+"\n".join(recs)
            +("\n" if recs else "")+"===verbatim===\n"+"\n".join(esc)
            +("\n" if esc else "")+"===end===\n")
def _san_id(v,fallback):
    s=re.sub(r'[^A-Za-z0-9_-]','-',str(v)).strip('-')
    return s if IDOK.match(s) else fallback
def _san_trig(v):
    """Sanitise converter triggers; never-match triggers raise instead of
    being silently dropped or emitted as dead metadata."""
    if isinstance(v,str): v=v.split(",")
    if isinstance(v,dict): raise ValueError("triggers must be a list or comma string")
    try: items=list(v)
    except TypeError: raise ValueError("triggers must be a list or comma string")
    out=[]; seen=set()
    for x in items:
        if not isinstance(x,str): raise ValueError("trigger must be a string")
        _check_text(x,"trigger")
        t=unicodedata.normalize("NFC",re.sub(r'-+','-',
            re.sub(r'[^\w\u0300-\u036f\-äöüß]','-',x.strip())).strip('-'))
        if not t or not _trigger_ok(t): raise ValueError(f"bad trigger {x!r} (can never match a query)")
        if _norm(t) not in seen: seen.add(_norm(t)); out.append(t)
    return out
_JSON_ALIAS={"evidence":"ev","expires":"exp","source":"src","confidence":"conf",
             "review":"rev","sup":"supersedes"}
_JSON_FIELDS={"id","kind","ev","exp","src","scope","supersedes","rev","tier",
              "trust","cost","conf","triggers","neg","body","text","verbatim"}
def from_json(obj):
    """JSON records -> capri, input order preserved. Strict: unknown or
    alias-duplicated fields, null/fabricated bodies, invalid kind/ev and
    empty input raise instead of inventing records. Optional metadata
    set to None means absent; id=None means positional."""
    if isinstance(obj,dict):
        items=[]
        for k,v in obj.items():
            _check_text(k,"id")
            if not k: raise ValueError("empty id")
            if not isinstance(v,str): raise ValueError(f"body for {k!r} must be a string")
            items.append({"id":k,"body":v})
    elif isinstance(obj,(str,bytes)):
        raise ValueError("from_json needs a list, object, or iterable of records")
    else:
        try: items=list(obj)
        except TypeError: raise ValueError("from_json needs a list, object, or iterable of records")
    if not items: raise ValueError("no records")
    if len(items)>MAX_RECORDS: raise ValueError(f"too many records > {MAX_RECORDS}")
    recs=[]; used=set(); verbatim_text=None
    for i,it in enumerate(items,1):
        if isinstance(it,dict):
            canon={}
            for k,v in it.items():
                if not isinstance(k,str): raise ValueError("field names must be strings")
                ck=_JSON_ALIAS.get(k,k)
                if ck not in _JSON_FIELDS: raise ValueError(f"unknown field {k!r}")
                if ck in canon: raise ValueError(f"duplicate field {ck!r} (alias of {k!r})")
                canon[ck]=v
            it=canon
            if "body" in it and "text" in it: raise ValueError("duplicate field 'body' (alias 'text')")
            if it.get("verbatim") is not None:
                if i!=len(items): raise ValueError("verbatim must be on the last record")
                verbatim_text=_check_text(it["verbatim"],"verbatim")
                if any(len(ln)>MAX_LINE for ln in verbatim_text.split("\n")):
                    raise ValueError(f"line too large > {MAX_LINE}")
            if "trust" in it and it["trust"] is not None:
                tv=it.pop("trust")
                cv=_conf_value(tv)
                if cv is not None:
                    if it.get("conf") is not None:
                        raise ValueError("duplicate field 'conf' (alias 'trust')")
                    it["conf"]=cv
                elif tv in ("system","repo","user","external"): it["trust"]=tv
                else: raise ValueError(f"bad trust {tv!r}")
            else: it.pop("trust",None)
            body=it.get("body",it.get("text"))
            if not isinstance(body,str): raise ValueError("body must be a string")
            rid_raw=it.get("id")
            if rid_raw is None: rid=str(i)
            elif isinstance(rid_raw,bool) or not isinstance(rid_raw,(str,int)):
                raise ValueError("bad id")
            else:
                if isinstance(rid_raw,str): _check_text(rid_raw,"id")
                rid=_san_id(rid_raw,"")
                if not rid: raise ValueError(f"bad id {rid_raw!r}")
            kind=it.get("kind","f"); ev=it.get("ev","unverified")
            if kind not in KINDS: raise ValueError(f"bad kind {kind!r}")
            if ev not in EV: raise ValueError(f"bad evidence {ev!r}")
            extra=""
            if it.get("exp") is not None:
                if not _valid_date(it["exp"]): raise ValueError(f"bad expiry {it['exp']!r}")
                extra+=f" exp={it['exp']}"
            if it.get("src") is not None:
                src=it["src"]
                if not (isinstance(src,str) and 0<len(src)<=500 and SRC_RE.match(src)):
                    raise ValueError(f"bad src {src!r}")
                _check_text(src,"src"); extra+=f" src={src}"
            if it.get("scope") is not None:
                if not _valid_scope(it["scope"]): raise ValueError(f"bad scope {it['scope']!r}")
                extra+=f" scope={it['scope']}"
            if it.get("supersedes") is not None:
                sup=it["supersedes"]
                if isinstance(sup,str): sup=sup.split(",")
                elif isinstance(sup,(list,tuple,set)): sup=list(sup)
                else: raise ValueError("supersedes must be an id, comma list, or list")
                ids=[]
                for x in sup:
                    if isinstance(x,bool) or not isinstance(x,(str,int)) \
                            or not IDOK.match(str(x)):
                        raise ValueError(f"bad supersedes id {x!r}")
                    if str(x) not in ids: ids.append(str(x))
                if not ids: raise ValueError("bad supersedes")
                extra+=" supersedes="+",".join(ids)
            if it.get("rev") is not None:
                if not _valid_date(it["rev"]): raise ValueError("bad review date")
                extra+=f" rev={it['rev']}"
            if it.get("tier") is not None:
                if not isinstance(it["tier"],str): raise ValueError("bad tier")
                tier=TIER_ALIAS.get(it["tier"],it["tier"])
                if tier not in ("hot","warm","cold"): raise ValueError("bad tier")
                extra+=f" tier={tier}"
            if it.get("trust") is not None: extra+=f" trust={it['trust']}"
            if it.get("cost") is not None:
                cost=it["cost"]
                if isinstance(cost,str) and COST_RE.match(cost): cost=int(cost)
                if isinstance(cost,bool) or not isinstance(cost,int) \
                        or not 0<=cost<10**15:
                    raise ValueError(f"bad cost {it['cost']!r}")
                extra+=f" cost={cost}"
            if it.get("conf") is not None:
                cv=_conf_value(it["conf"])
                if cv is None: raise ValueError(f"bad conf {it['conf']!r}")
                extra+=f" conf={cv!r}"
            trig=_san_trig(it["triggers"]) if it.get("triggers") is not None else []
            neg=_san_trig(it["neg"]) if it.get("neg") is not None else []
            if {_norm(t) for t in trig}&{_norm(t) for t in neg}:
                raise ValueError("trigger in both triggers and neg")
            if trig or neg: extra+=" !"+",".join(trig+[f"-{t}" for t in neg])
        elif isinstance(it,str):
            body=it; rid=str(i); kind="f"; ev="unverified"; extra=""
        else:
            raise ValueError(f"record must be an object or string, not {type(it).__name__}")
        base=rid; k=2
        while rid in used: rid=f"{base}-{k}"; k+=1
        used.add(rid)
        _check_text(body,"body")
        body=" ".join(body.split())  # newlines can never inject records
        if not body: raise ValueError("empty body")
        line=f"@{rid} {kind} ev={ev}{extra} {_escape_body(body)}"
        if len(line)>MAX_LINE: raise ValueError(f"line too large > {MAX_LINE}")
        recs.append(line)
    out="\n".join(recs)+"\n"
    if verbatim_text is not None:
        esc=["\\"+ln if re.match(r'^\\*===end===\r?$',ln) else ln
             for ln in verbatim_text.split("\n")]
        out+="===verbatim===\n"+"\n".join(esc)+"\n===end===\n"
    if len(out)>MAX_TEXT: raise ValueError(f"output too large > {MAX_TEXT}")
    return out
def from_yaml(text):
    """Flat key: value subset. Empty/garbage/nested input raises instead
    of silently fabricating or dropping records."""
    _check_text(text,"yaml")
    if len(text)>MAX_TEXT: raise ValueError(f"input too large > {MAX_TEXT}")
    obj={}
    for ln in text.splitlines():
        if not ln.strip() or ln.lstrip().startswith("#"): continue
        m=re.match(r'^([\w\-]+):\s+(.+)$',ln) or re.match(r'^([\w\-]+):(\S.*)$',ln)
        if not m: raise ValueError(f"unsupported yaml line: {ln[:40]!r} (flat key: value only)")
        k,v=m.group(1),m.group(2).strip()
        if k in obj: raise ValueError(f"duplicate yaml key {k!r}")
        if len(v)>=2 and v[0]==v[-1] and v[0] in "\"'": v=v[1:-1]
        if not v: raise ValueError(f"empty yaml value for {k!r}")
        obj[k]=v
    if not obj: raise ValueError("no records (empty yaml)")
    return from_json(obj)
def from_jsonl(text):
    _check_text(text,"jsonl")
    if len(text)>MAX_TEXT: raise ValueError(f"input too large > {MAX_TEXT}")
    items=[]
    def no_dup(pairs):
        obj={}
        for k,v in pairs:
            if k in obj: raise ValueError(f"duplicate json key {k!r}")
            obj[k]=v
        return obj
    def no_const(x): raise ValueError(f"bad json constant {x}")
    for n,ln in enumerate(text.splitlines(),1):
        if not ln.strip(): continue
        try: items.append(json.loads(ln,object_pairs_hook=no_dup,
                                     parse_constant=no_const))
        except ValueError as e: raise ValueError(f"bad jsonl line {n}: {e}")
    if not items: raise ValueError("no records (empty jsonl)")
    return from_json(items)
def to_jsonl(recs):
    recs=_materialize(recs)
    return _check_text("".join(
        json.dumps({k:v for k,v in r.items() if k!="verbatim"},
                   ensure_ascii=False)+"\n" for r in recs),"jsonl")
def to_md(recs):
    recs=_materialize(recs)
    if not recs: return ""
    return "\n".join(f"- [{r['kind']}/{r.get('ev','?')}] {' '.join(r['body'].split())}"
                     for r in recs)+"\n"
def to_json(recs):
    return _check_text(json.dumps(_materialize(recs),ensure_ascii=False,indent=1),"json")
def sha(text):
    _check_text(text)
    return hashlib.sha256(text.encode()).hexdigest()[:12]

def _render(recs, verbatim_text=None, sha=None):
    """Render records in expanded capri/1 form, input order preserved
    (order is semantic: query ties, dedupe keepers). One comma-joined
    trigger token per record, metadata in a fixed order; re-parsing is
    exact and rendering idempotent. With sha=, a header carries the
    verbatim drift hash and every record gets explicit ev=/trigger
    tokens so compact header inheritance/defaults cannot change it."""
    lines = []
    for r in recs:
        parts = [f"@{r['id']}", r["kind"]]
        if sha is not None:
            parts.append(f"ev={r.get('ev') or 'unverified'}")
        for k in ("ev", "exp", "src", "scope", "supersedes", "rev", "conf", "trust", "tier", "cost"):
            if sha is not None and k == "ev":
                continue
            if r.get(k) not in (None, ""):
                v = repr(r[k]) if k == "conf" and isinstance(r[k], float) else r[k]
                parts.append(f"{k}={v}")
        trig = list(r.get("triggers", [])) + ["-" + n for n in r.get("neg", [])]
        if trig:
            parts.append("!" + ",".join(trig))
        elif sha is not None:
            parts.append("!-")  # explicit: no trigger inheritance
        body = " ".join(str(r["body"]).split())
        if body:
            parts.append(_escape_body(body))
        lines.append(" ".join(parts))
    out = ""
    if sha is not None and verbatim_text is not None:
        out += f"#capri/1 sha={sha}\n"
    if lines:
        out += "\n".join(lines) + "\n"
    if verbatim_text is not None:
        # split("\n") keeps trailing "" entries, so a final newline in
        # the verbatim text round-trips byte-exact through re-parsing.
        esc = ["\\" + ln if re.match(r'^\\*===end===\r?$', ln) else ln
               for ln in verbatim_text.split("\n")]
        out += "===verbatim===\n" + "\n".join(esc) + "\n===end===\n"
    return out

def _refuse(verb, text, today):
    recs, verbatim_text, errs, hsha = _parse(text)
    errs = list(errs)
    if not recs: errs.append("no records")
    # Expired is not malformed: fmt preserves it, prune drops it. Every
    # other semantic error (dupe id, bad kind/ev/conf/cost/scope/src/
    # trigger/ref, dangling/unauthorized/cyclic supersedes) refuses.
    errs += _semantic_errors(recs, today, allow_expired=True)
    if errs:
        raise ValueError(f"refusing to {verb} invalid capri: " + _redact("; ".join(errs)))
    return recs, verbatim_text, hsha

def fmt(text):
    """Canonical formatting of capri/1 text: metadata/trigger form
    normalised, record order and verbatim (incl. its sha= drift hash)
    preserved, idempotent. Raises ValueError on any parse or semantic
    error instead of laundering it into clean-looking output."""
    recs, verbatim_text, hsha = _refuse("format", text, _today_str(None))
    return _render(recs, verbatim_text, sha=hsha)

def prune(text, today=None):
    """Drop expired/failed/superseded records; return (text, dropped_ids).
    Kept records retain ALL metadata and order; supersedes refs to
    dropped records are removed (retirement accomplished, no dangling
    refs). If anything was dropped the verbatim block is dropped too:
    it contains the source text of pruned records, so keeping it would
    leak exactly what prune removed. With no drops, verbatim and its
    sha= hash are preserved. Semantic errors refuse, as in fmt()."""
    today = _today_str(today)
    recs, verbatim_text, hsha = _refuse("prune", text, today)
    sup = _superseded_ids(recs, today)
    keep, dropped = [], []
    for r in recs:
        if ((r.get("exp") and r["exp"] < today)
                or r.get("ev") == "failed"
                or str(r["id"]) in sup):
            dropped.append(r["id"])
        else:
            keep.append(dict(r))
    if dropped:
        dropped_set = set(dropped)
        for r in keep:
            if r.get("supersedes"):
                left = [t for t in r["supersedes"].split(",")
                        if t not in dropped_set]
                if left: r["supersedes"] = ",".join(left)
                else: del r["supersedes"]
        return _render(keep), dropped
    return _render(keep, verbatim_text, sha=hsha), dropped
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
    # Windows consoles default cp1252; record bodies are UTF-8
    for _s in (sys.stdout,sys.stderr):
        try: _s.reconfigure(encoding="utf-8")
        except Exception: pass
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
            text=_read(args[1]); recs=parse(text); q=" ".join(words)
            ranked=_rank(recs,q,**kw)
            if cmd=="query":
                for x in ranked: print(f"@{x['rec']['id']} {x['rec']['kind']} {x['rec']['body']}")
            else:
                for x in ranked:
                    print(f"@{x['rec']['id']} score={round(x['score'],4)} bm25={round(x['bm25'],4)} "
                          f"trigger={round(x['trigger'],4)} confidence={x['confidence']} "
                          f"coverage={round(x['coverage'],3)} {x['rec']['body']}")
            if "--accounting" in args:
                d=delivered([x["rec"] for x in ranked],whole_text=text)
                print(f"delivered: records={d['records']} body_chars={d['body_chars']} "
                      f"line_chars={d['line_chars']} jsonl_chars={d['jsonl_chars']} "
                      f"est_tokens={d['est_tokens']} whole_chars={d['whole_chars']} "
                      f"line_ratio={d['line_ratio']} ({d['estimate']})",file=sys.stderr)
        else:
            print("usage: capri_sdk.py selftest|validate [--strict] FILE|convert FILE|"
                  "query|explain FILE WORDS [--budget N] [--include-failed] [--include-expired] [--accounting]",
                  file=sys.stderr); sys.exit(2)
    except (IndexError,ValueError,OSError) as e:
        print(f"error: {e}",file=sys.stderr); sys.exit(2)
if __name__=="__main__": main()
