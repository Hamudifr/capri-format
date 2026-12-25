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

def sig(r): return (r.kind, tuple(r.flags), r.text, r.file_idx, r.src_line,
                    tuple(r.continuations))
def render(header,sources,records,conflicts):
    lines=[header] if header else []
    lines+=[f"F{s['idx']} {s['name']} {s['hash']}" for s in sources]
    for r in sorted(records,key=lambda r:r.id):
        # bracketed flags round-trip regardless of body case (bare flags
        # are only honoured before non-lowercase text and would be lost)
        fl=(" ["+",".join(r.flags)+"]") if r.flags else ""
        lines.append(f"@{r.id} {r.kind} {r.file_idx}:{r.src_line}{fl} {r.text}".rstrip())
        lines.extend(r.continuations)
    for rid,ours,theirs in conflicts:
        lines+=["<<<<<<< ours",f"@{rid} {ours}","=======",f"@{rid} {theirs}",">>>>>>> theirs"]
    return "\n".join(lines)+"\n"

def merge_capri1(base_t,ours_t,theirs_t):
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
    import capri_sdk as sdk
    def _by(text):
        out={}; dup=[]
        for r in sdk.parse(text):
            if r["id"] in out: dup.append(r["id"])
            out[r["id"]]=r
        return out,dup
    B,bd=_by(base_t); O,od=_by(ours_t); T,td=_by(theirs_t)
    dup_conflicts=[(f"dup:{i}","duplicate id in one side","duplicate id in one side")
                   for i in sorted(set(bd+od+td))]
    def sig1(r): return sdk._render([r]).strip() if r else None
    kept=[]; conflicts=[]
    for rid in sorted(set(B)|set(O)|set(T),key=lambda x:(len(str(x)),str(x))):
        b,o,t=B.get(rid),O.get(rid),T.get(rid)
        if o and t and sig1(o)==sig1(t): kept.append(o)
        elif b and o and t:
            if sig1(o)==sig1(b): kept.append(t)
            elif sig1(t)==sig1(b): kept.append(o)
            else: conflicts.append((rid,sig1(o),sig1(t)))
        elif o and t and not b: conflicts.append((rid,sig1(o),sig1(t)))  # add/add
        elif o and not t:
            if not b: kept.append(o)
            elif sig1(o)!=sig1(b): conflicts.append((rid,sig1(o),"<deleted>"))
        elif t and not o:
            if not b: kept.append(t)
            elif sig1(t)!=sig1(b): conflicts.append((rid,"<deleted>",sig1(t)))
    # verbatim: one-sided change wins; both-sided different = conflict,
    # never silent total loss
    bv,ov,tv=sdk.verbatim(base_t),sdk.verbatim(ours_t),sdk.verbatim(theirs_t)
    verb = ov if ov==tv else tv if ov==bv else ov if tv==bv else None
    if verb is None and (ov is not None or tv is not None):
        conflicts.append(("verbatim","<verbatim block ours>","<verbatim block theirs>"))
        verb = ov
    text=sdk._render(kept, verb)
    conflicts=dup_conflicts+conflicts
    for rid,ours,theirs in conflicts:
        text+="<<<<<<< ours\n"+ours+"\n=======\n"+theirs+"\n>>>>>>> theirs\n"
    return text,conflicts

def merge(base_t,ours_t,theirs_t):
    import re as _re
    versions={m.group(1) for t in (base_t,ours_t,theirs_t)
              for m in [_re.match(r"#capri/(\S+)",t)] if m}
    if versions and versions<={"1"} or not versions:
        return merge_capri1(base_t,ours_t,theirs_t)
    if versions=={"3"}:
        pass  # legacy path below
    else:
        # capri/2 / mixed / unknown: refuse rather than total-loss merge
        return (ours_t,[("version",f"unsupported/mixed versions {sorted(versions)}",
                         "resolve manually")])
    base,ours,theirs=(C.parse("<m>",t) for t in (base_t,ours_t,theirs_t))
    def _by(doc):
        out={}; dup=[]
        for r in doc.records:
            if r.id in out: dup.append(r.id)
            out[r.id]=r
        return out,dup
    B,bd=_by(base); O,od=_by(ours); T,td=_by(theirs)
    dup_conflicts=[(f"dup:{i}","duplicate id in one side","duplicate id in one side")
                   for i in sorted(set(bd+od+td))]
    kept=[]; conflicts=[]
    for rid in sorted(set(B)|set(O)|set(T)):
        b,o,t=B.get(rid),O.get(rid),T.get(rid)
        if o and t and sig(o)==sig(t): kept.append(o)
        elif b and o and t:
            if sig(o)==sig(b): kept.append(t)
            elif sig(t)==sig(b): kept.append(o)
            else: conflicts.append((rid,o.text,t.text))
        elif o and t and not b:
            conflicts.append((rid,o.text,t.text))         # add/add same id
        elif o and not t:
            if not b: kept.append(o)                      # added by ours
            elif sig(o)!=sig(b): conflicts.append((rid,o.text,"<deleted>"))
            # else deleted by theirs, unchanged ours -> drop
        elif t and not o:
            if not b: kept.append(t)
            elif sig(t)!=sig(b): conflicts.append((rid,"<deleted>",t.text))
    header=ours.header or theirs.header or base.header
    # union sources by idx; same idx with different name/hash = conflict
    src_by_idx={}
    for doc in (base,ours,theirs):
        for src in doc.sources:
            prev=src_by_idx.get(src["idx"])
            if prev and (prev["name"],prev["hash"])!=(src["name"],src["hash"]):
                dup_conflicts.append((f"source:F{src['idx']}",
                                      f"{prev['name']} {prev['hash']}",
                                      f"{src['name']} {src['hash']}"))
            else:
                src_by_idx[src["idx"]]=src
    sources=[src_by_idx[k] for k in sorted(src_by_idx)]
    conflicts=dup_conflicts+conflicts
    return render(header,sources,kept,conflicts),conflicts

if __name__=="__main__":
    base_p,ours_p,theirs_p=sys.argv[1],sys.argv[2],sys.argv[3]
    text,conflicts=merge(open(base_p).read(),open(ours_p).read(),open(theirs_p).read())
    open(ours_p,"w").write(text)
    raise SystemExit(1 if conflicts else 0)
