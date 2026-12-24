#!/usr/bin/env python3
""".capri/1 core SDK: parse, validate, query, convert md/json/yaml <-> capri.
Record line: @<id> <kind> [ev=<evidence>] [exp=<date>] [src=<ptr>] [!trigger,trigger] body
Kinds: r rule, g gate, s skill, t state, p pointer, f fact, d decision, q question
Evidence: verified reported inferred unverified waived failed
Verbatim block: lines between ===verbatim=== and ===end=== preserved byte-exact.
Compact form (from_md): header `#capri/1 src=<ptr> eol=<0|1>` sets src/ev defaults
(ev defaults unverified, omitted when so), !triggers inherit until changed (!- clears),
and body `^<n>` references verbatim line n instead of duplicating it — storage
~1.0x source instead of ~2.16x (records+verbatim both carrying every body).
parse() resolves refs/defaults, so record dicts match the old expanded form.
Old expanded files (no header) parse unchanged. Stdlib only, vendor this file."""
import re, json, math, hashlib, sys
from collections import Counter, defaultdict
from datetime import date
KINDS=set("rgstp fdq".replace(" ","")); EV={"verified","reported","inferred","unverified","waived","failed"}
REC=re.compile(r'^@(\S+)\s+([a-z])\s+(.*)$'); REF=re.compile(r'^\^(\d+)$')
ESC=re.compile(r'^\\+===end===$')
def _body_of(ln): return ln.strip().lstrip("-* ").strip()
def _parse(text):
    recs=[]; verb=None; verb_done=None; cur=None; compact=False; dsrc=None; eol=0; trig=[]
    for ln in text.splitlines():
        if verb is not None:
            if ln.strip()=="===end===":
                verb_done=verb; verb=None; continue
            verb.append(ln[1:] if ESC.match(ln.strip()) else ln); continue
        if ln.strip()=="===verbatim===": verb=[]; continue
        if ln.startswith("#capri/1"):
            compact=True
            m=re.search(r'\bsrc=(\S+)',ln); dsrc=m.group(1) if m else None
            m=re.search(r'\beol=([01])',ln); eol=int(m.group(1)) if m else 0
            continue
        m=REC.match(ln)
        if m:
            rest=m.group(3); meta={}
            for k in ("ev","exp","src"):
                mm=re.search(rf'\b{k}=(\S+)',rest)
                if mm: meta[k]=mm.group(1); rest=rest.replace(mm.group(0),"",1)
            mm=re.search(r'!([\w\-äöüß,]+|-)',rest)
            if mm:
                trig=[] if mm.group(1)=="-" else mm.group(1).split(",")
                rest=rest.replace(mm.group(0),"",1)
            elif not compact: trig=[]
            if compact:
                meta.setdefault("ev","unverified")
                if dsrc: meta.setdefault("src",dsrc)
            cur={"id":m.group(1),"kind":m.group(2),"triggers":list(trig),"body":rest.strip(),**meta}
            recs.append(cur)
    vlines=verb_done
    vtext=None
    if vlines is not None:
        vtext="\n".join(vlines)+("\n" if eol else "")
        for r in recs:
            m=REF.match(r["body"])
            if m and int(m.group(1))<len(vlines): r["body"]=_body_of(vlines[int(m.group(1))])
        if recs: recs[-1]["verbatim"]=vtext
    return recs,vtext
def parse(text): return _parse(text)[0]
def verbatim(text): return _parse(text)[1]  # byte-exact source, or None
def validate(text, today=None):
    today=today or date.today().isoformat(); errs=[]; seen=set()
    for r in parse(text):
        if r["id"] in seen: errs.append(f"dupe id {r['id']}")
        seen.add(r["id"])
        if r["kind"] not in KINDS: errs.append(f"bad kind {r['id']}")
        if "ev" in r and r["ev"] not in EV: errs.append(f"bad evidence {r['id']}")
        if "exp" in r:
            if not re.fullmatch(r'\d{4}-\d{2}-\d{2}',r["exp"]): errs.append(f"bad expiry {r['id']}")
            elif r["exp"]<today: errs.append(f"expired {r['id']}")
        if REF.match(r["body"]): errs.append(f"bad ref {r['id']}")
        elif not r["body"]: errs.append(f"empty body {r['id']}")
    return errs
def toks(t): return re.findall(r'[a-z0-9äöüß][a-z0-9äöüß\-]{1,}',t.lower())
def query(recs,q,top=3):
    docs=[toks(r["body"]+" "+" ".join(r["triggers"])) for r in recs]
    df=Counter(t for d in docs for t in set(d)); N=len(docs) or 1
    avg=sum(len(d) for d in docs)/N if docs else 1; qt=toks(q); out=[]
    for r,d in zip(recs,docs):
        tf=Counter(d); s=0.0
        for t in qt:
            if t in tf:
                idf=math.log(1+(N-df[t]+.5)/(df[t]+.5))
                s+=idf*tf[t]*2.2/(tf[t]+1.2*(.25+.75*len(d)/avg))
        if s: out.append((s,r))
    return [r for _,r in sorted(out,key=lambda x:-x[0])[:top]]
def from_md(text,src="doc.md"):
    recs=[]; head=""; n=0; prev_trig=None
    for i,ln in enumerate(text.splitlines()):
        if ln.startswith("#"): head=ln.lstrip("# ").strip(); continue
        s=_body_of(ln)
        if len(s)<12: continue
        n+=1; low=(head+" "+s).lower()
        kind="g" if any(k in low for k in ("never","must","gate","approval","stop")) else "r" if "rule" in low else "f"
        ev="verified" if "verified" in low else "unverified"
        trig=",".join(toks(head)[:3])
        rec=f"@{n} {kind}"+(f" ev={ev}" if ev!="unverified" else "")
        if trig!=prev_trig: rec+=f" !{trig}" if trig else " !-"; prev_trig=trig
        recs.append(rec+f" ^{i}")
    eol=1 if text.endswith("\n") else 0
    esc=[("\\"+ln if re.match(r'^\\*===end===$',ln.strip()) else ln) for ln in text.splitlines()]
    return (f"#capri/1 src={src} eol={eol}\n"+"\n".join(recs)
            +("\n" if recs else "")+"===verbatim===\n"+"\n".join(esc)
            +("\n" if esc else "")+"===end===\n")
def from_json(obj):
    recs=[]
    items=obj if isinstance(obj,list) else [{"id":k,"body":json.dumps(v)} for k,v in obj.items()]
    for i,it in enumerate(items,1):
        if isinstance(it,dict):
            body=it.get("body") or it.get("text") or json.dumps(it)
            recs.append(f"@{it.get('id',i)} {it.get('kind','f')} ev={it.get('ev','unverified')} {body}")
        else: recs.append(f"@{i} f ev=unverified {it}")
    return "\n".join(recs)+"\n"
def from_yaml(text):  # flat key: value subset, honest limit in SPEC
    obj={}
    for ln in text.splitlines():
        m=re.match(r'^([\w\-]+):\s*(.+)$',ln)
        if m: obj[m.group(1)]=m.group(2)
    return from_json(obj)
def to_md(recs):
    return "\n".join(f"- [{r['kind']}/{r.get('ev','?')}] {r['body']}" for r in recs)+"\n"
def to_json(recs): return json.dumps(recs,ensure_ascii=False,indent=1)
def sha(text): return hashlib.sha256(text.encode()).hexdigest()[:12]
def selftest():
    md="# Rules\n- Never send email without approval gate verified\n- Memory search before answering history questions\n"
    c=from_md(md); recs=parse(c)
    assert validate(c)==[], validate(c)
    assert query(recs,"email approval")[0]["kind"]=="g"
    assert recs[0]["body"]=="Never send email without approval gate verified"
    assert recs[0]["ev"]=="verified" and recs[1]["ev"]=="unverified"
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
    print("selftest PASS")
if __name__=="__main__":
    cmd=sys.argv[1] if len(sys.argv)>1 else "selftest"
    if cmd=="selftest": selftest()
    elif cmd=="validate":
        e=validate(open(sys.argv[2]).read()); print("\n".join(e) or "valid"); sys.exit(1 if e else 0)
    elif cmd=="convert":
        t=open(sys.argv[2]).read()
        print(from_md(t,sys.argv[2]) if sys.argv[2].endswith(".md") else from_json(json.loads(t)) if sys.argv[2].endswith(".json") else from_yaml(t),end="")
    elif cmd=="query":
        for r in query(parse(open(sys.argv[2]).read())," ".join(sys.argv[3:])): print(f"@{r['id']} {r['kind']} {r['body']}")
