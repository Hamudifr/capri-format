#!/usr/bin/env python3
"""Git merge driver for .capri: record-level 3-way merge.
git config:  merge.capri.driver = python3 /path/merge/capri_merge.py %O %A %B %P
.gitattributes:  *.capri merge=capri
Rules: record changed on one side only -> take it; added on either side -> keep;
deleted one side + unchanged other -> delete; same id changed both sides
differently (or delete vs modify) -> conflict markers in %A, exit 1."""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import capri as C

def sig(r): return (r.kind, tuple(r.flags), r.text)
def render(header,sources,records,conflicts):
    lines=[header] if header else []
    lines+=[f"F{s['idx']} {s['name']} {s['hash']}" for s in sources]
    for r in sorted(records,key=lambda r:r.id):
        fl=(" "+" ".join(r.flags)) if r.flags else ""
        lines.append(f"@{r.id} {r.kind} {r.file_idx}:{r.src_line}{fl} {r.text}".rstrip())
    for rid,ours,theirs in conflicts:
        lines+=["<<<<<<< ours",f"@{rid} {ours}","=======",f"@{rid} {theirs}",">>>>>>> theirs"]
    return "\n".join(lines)+"\n"

def merge(base_t,ours_t,theirs_t):
    base,ours,theirs=(C.parse("<m>",t) for t in (base_t,ours_t,theirs_t))
    B={r.id:r for r in base.records}; O={r.id:r for r in ours.records}; T={r.id:r for r in theirs.records}
    kept=[]; conflicts=[]
    for rid in sorted(set(B)|set(O)|set(T)):
        b,o,t=B.get(rid),O.get(rid),T.get(rid)
        if o and t and sig(o)==sig(t): kept.append(o)
        elif b and o and t:
            if sig(o)==sig(b): kept.append(t)
            elif sig(t)==sig(b): kept.append(o)
            else: conflicts.append((rid,o.text,t.text))
        elif o and not t:
            if not b: kept.append(o)                      # added by ours
            elif sig(o)!=sig(b): conflicts.append((rid,o.text,"<deleted>"))
            # else deleted by theirs, unchanged ours -> drop
        elif t and not o:
            if not b: kept.append(t)
            elif sig(t)!=sig(b): conflicts.append((rid,"<deleted>",t.text))
    header=ours.header or theirs.header or base.header
    sources=ours.sources or theirs.sources or base.sources
    return render(header,sources,kept,conflicts),conflicts

if __name__=="__main__":
    base_p,ours_p,theirs_p=sys.argv[1],sys.argv[2],sys.argv[3]
    text,conflicts=merge(open(base_p).read(),open(ours_p).read(),open(theirs_p).read())
    open(ours_p,"w").write(text)
    raise SystemExit(1 if conflicts else 0)
