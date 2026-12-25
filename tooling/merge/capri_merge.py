#!/usr/bin/env python3
"""Git merge driver for .capri/.capri3: record-level 3-way merge.
git config:  merge.capri.driver = python3 /path/merge/capri_merge.py %O %A %B %P
.gitattributes:  *.capri merge=capri   (and *.capri3 merge=capri)
Rules: record changed on one side only -> take it; added on either side -> keep;
deleted one side + unchanged other -> delete; same id changed both sides
differently (or delete vs modify, duplicate ids, conflicting verbatim /
header / comments / source table) -> conflict markers with the FULL
record lines in %A, exit 1. Mixed or unsupported profiles and inputs
with parse errors (duplicate metadata, unterminated verbatim, ...) are
never laundered into a clean merge: ours is preserved byte-exact and
the merge reports a conflict. Marker length grows past any marker-like
line already in the content, so markers stay unambiguous.
"""
import hashlib
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import capri as C


def sig(r):
    return (r.kind, tuple(r.flags), r.text, r.file_idx, r.src_line,
            tuple(r.continuations))


def _marker_len(*texts):
    longest = 6
    for t in texts:
        for line in str(t).splitlines():
            m = re.match(r"^(<{7,}|>{7,}|={7,})(\s|$)", line)
            if m:
                longest = max(longest, len(m.group(1)))
    return longest + 1


def _conflict_block(ours, theirs, n=7):
    return (f"{'<' * n} ours\n{ours}\n{'=' * n}\n{theirs}\n{'>' * n} theirs\n")


def _three_way(base, ours, theirs):
    """Chosen value, or None when both sides changed it differently."""
    if ours == theirs:
        return ours
    if ours == base:
        return theirs
    if theirs == base:
        return ours
    return None


def render(header, sources, records, conflicts, n=7):
    lines = [header] if header else []
    lines += [f"F{s['idx']} {s['name']} {s['hash']}" for s in sources]
    for r in sorted(records, key=lambda r: r.id):
        lines.append(C._legacy_line(r))
        lines.extend(r.continuations)
    text = "\n".join(lines) + "\n" if lines else ""
    for _rid, ours, theirs in conflicts:
        text += _conflict_block(ours, theirs, n)
    return text


def _legacy_record_text(r):
    if r is None:
        return "<deleted>"
    return "\n".join([C._legacy_line(r)] + list(r.continuations))


def _comments(text):
    """Comment lines outside verbatim (header excluded), in order."""
    out, in_verb = [], False
    for line in text.splitlines():
        if line.strip() == "===verbatim===":
            in_verb = True
            continue
        if line.strip() == "===end===":
            in_verb = False
            continue
        if in_verb:
            continue
        if line.startswith("#") and not line.startswith("#capri/"):
            out.append(line.rstrip())
    return out


def _header_line(text):
    first = text.lstrip("\ufeff").splitlines()[:1]
    return first[0].rstrip() if first and first[0].startswith("#capri/") else ""


def merge_capri1(base_t, ours_t, theirs_t):
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
    import capri_sdk as sdk
    n = _marker_len(base_t, ours_t, theirs_t)
    parsed = {}
    for label, text in (("base", base_t), ("ours", ours_t),
                        ("theirs", theirs_t)):
        recs, verb, errs, *_rest = sdk._parse(text.lstrip("\ufeff"))
        # duplicate ids are handled as record conflicts below, not here
        errs = [e for e in errs if not e.startswith("dupe")]
        if errs and label != "base":
            return (ours_t, [("parse", f"{label}: " + "; ".join(errs),
                              "fix parse errors, then merge manually")])
        parsed[label] = (recs, verb)

    def _by(recs):
        out, dups = {}, {}
        for r in recs:
            if r["id"] in out:
                dups.setdefault(r["id"], [out[r["id"]]]).append(r)
            out[r["id"]] = r
        return out, dups

    B, bd = _by(parsed["base"][0])
    O, od = _by(parsed["ours"][0])
    T, td = _by(parsed["theirs"][0])
    dup_ids = set(bd) | set(od) | set(td)

    def sig1(r):
        return sdk._render([r]).strip() if r else None

    kept, conflicts = [], []
    for rid in sorted(set(B) | set(O) | set(T),
                      key=lambda x: (len(str(x)), str(x))):
        if rid in dup_ids:
            # Ambiguous identity: keep neither copy silently; show every
            # variant from both sides in the conflict block.
            def variants(dups, single):
                rows = dups.get(rid) or ([single[rid]] if rid in single else [])
                return "\n".join(sig1(r) for r in rows) or "<absent>"
            conflicts.append((f"dup:{rid}", variants(od, O), variants(td, T)))
            continue
        b, o, t = B.get(rid), O.get(rid), T.get(rid)
        if o and t and sig1(o) == sig1(t):
            kept.append(o)
        elif b and o and t:
            if sig1(o) == sig1(b):
                kept.append(t)
            elif sig1(t) == sig1(b):
                kept.append(o)
            else:
                conflicts.append((rid, sig1(o), sig1(t)))
        elif o and t and not b:
            conflicts.append((rid, sig1(o), sig1(t)))  # add/add
        elif o and not t:
            if not b:
                kept.append(o)
            elif sig1(o) != sig1(b):
                conflicts.append((rid, sig1(o), "<deleted>"))
        elif t and not o:
            if not b:
                kept.append(t)
            elif sig1(t) != sig1(b):
                conflicts.append((rid, "<deleted>", sig1(t)))

    # verbatim: one-sided change wins; both-sided different = conflict
    # carrying the actual text (never placeholder loss)
    bv, ov, tv = (parsed[k][1] for k in ("base", "ours", "theirs"))
    verb = _three_way(bv, ov, tv)
    if verb is None and bv is None and ov is None and tv is None:
        verb = None
    elif verb is None and not (ov == tv or ov == bv or tv == bv):
        conflicts.append(("verbatim",
                          ov if ov is not None else "<no verbatim block>",
                          tv if tv is not None else "<no verbatim block>"))
        verb = None  # both texts live in the conflict block

    # header metadata + comments: 3-way, never silently dropped
    header = _three_way(_header_line(base_t), _header_line(ours_t),
                        _header_line(theirs_t))
    if header is None:
        conflicts.append(("header", _header_line(ours_t),
                          _header_line(theirs_t)))
        header = _header_line(ours_t)
    if header:
        # sha=/eol= describe the verbatim block; recompute for the merged
        # one so the result cannot fail its own drift check. Record-level
        # metadata was already expanded by the parser, so header defaults
        # remaining here are provenance, not semantics.
        toks = [t for t in header.split()
                if not t.startswith(("sha=", "eol="))]
        if verb is not None:
            toks.append("eol=1" if verb.endswith("\n") else "eol=0")
            toks.append("sha=" + hashlib.sha256(verb.encode()).hexdigest()[:12])
        header = " ".join(toks)
    comments = _three_way(_comments(base_t), _comments(ours_t),
                          _comments(theirs_t))
    if comments is None:
        conflicts.append(("comments", "\n".join(_comments(ours_t)),
                          "\n".join(_comments(theirs_t))))
        comments = _comments(ours_t)

    prefix = ([header] if header else []) + list(comments)
    text = ("\n".join(prefix) + "\n" if prefix else "") + \
        sdk._render(kept, verb)
    for _rid, ours, theirs in conflicts:
        text += _conflict_block(ours, theirs, n)
    return text, conflicts


def merge_legacy(base_t, ours_t, theirs_t):
    n = _marker_len(base_t, ours_t, theirs_t)
    base, ours, theirs = (C.parse("<m>", t) for t in (base_t, ours_t, theirs_t))
    for label, doc in (("ours", ours), ("theirs", theirs)):
        bad = [i for i in C.validate(doc)
               if i["level"] == "error" and i["code"] in
               ("malformed-record", "verbatim", "mixed-profile")]
        if bad:
            return (ours_t, [("parse",
                              f"{label}: " + "; ".join(i["message"] for i in bad),
                              "fix parse errors, then merge manually")])

    def _by(doc):
        out, dups = {}, {}
        for r in doc.records:
            if r.id in out:
                dups.setdefault(r.id, [out[r.id]]).append(r)
            out[r.id] = r
        return out, dups

    B, bd = _by(base)
    O, od = _by(ours)
    T, td = _by(theirs)
    dup_ids = set(bd) | set(od) | set(td)
    kept, conflicts = [], []
    for rid in sorted(set(B) | set(O) | set(T)):
        if rid in dup_ids:
            def variants(dups, single):
                rows = dups.get(rid) or ([single[rid]] if rid in single else [])
                return "\n".join(_legacy_record_text(r) for r in rows) or "<absent>"
            conflicts.append((f"dup:{rid}", variants(od, O), variants(td, T)))
            continue
        b, o, t = B.get(rid), O.get(rid), T.get(rid)
        if o and t and sig(o) == sig(t):
            kept.append(o)
        elif b and o and t:
            if sig(o) == sig(b):
                kept.append(t)
            elif sig(t) == sig(b):
                kept.append(o)
            else:
                conflicts.append((rid, _legacy_record_text(o),
                                  _legacy_record_text(t)))
        elif o and t and not b:
            conflicts.append((rid, _legacy_record_text(o),
                              _legacy_record_text(t)))
        elif o and not t:
            if not b:
                kept.append(o)
            elif sig(o) != sig(b):
                conflicts.append((rid, _legacy_record_text(o), "<deleted>"))
        elif t and not o:
            if not b:
                kept.append(t)
            elif sig(t) != sig(b):
                conflicts.append((rid, "<deleted>", _legacy_record_text(t)))

    header = _three_way(base.header, ours.header, theirs.header)
    if header is None:
        conflicts.append(("header", ours.header, theirs.header))
        header = ours.header

    # source table: per-idx 3-way (deletions respected, add/add conflicts)
    def src_map(doc):
        return {s["idx"]: (s["name"], s["hash"]) for s in doc.sources}
    bs, os_, ts = src_map(base), src_map(ours), src_map(theirs)
    sources = []
    for idx in sorted(set(bs) | set(os_) | set(ts)):
        chosen = _three_way(bs.get(idx), os_.get(idx), ts.get(idx))
        if chosen is None and not (os_.get(idx) == ts.get(idx)
                                   or os_.get(idx) == bs.get(idx)
                                   or ts.get(idx) == bs.get(idx)):
            conflicts.append((f"source:F{idx}",
                              f"F{idx} {os_[idx][0]} {os_[idx][1]}" if idx in os_ else "<deleted>",
                              f"F{idx} {ts[idx][0]} {ts[idx][1]}" if idx in ts else "<deleted>"))
            chosen = os_.get(idx)
        if chosen:
            sources.append({"idx": idx, "name": chosen[0], "hash": chosen[1]})

    # comments / other lines / verbatim: 3-way, preserved or conflicted
    def other(doc):
        return [ln for _, ln in doc.other_lines]
    others = _three_way(other(base), other(ours), other(theirs))
    if others is None:
        conflicts.append(("comments", "\n".join(other(ours)),
                          "\n".join(other(theirs))))
        others = other(ours)
    verb = _three_way(base.verbatim, ours.verbatim, theirs.verbatim)
    if verb is None and not (ours.verbatim == theirs.verbatim
                             or ours.verbatim == base.verbatim
                             or theirs.verbatim == base.verbatim):
        conflicts.append(("verbatim",
                          "\n".join(ours.verbatim) if ours.verbatim else "<no verbatim block>",
                          "\n".join(theirs.verbatim) if theirs.verbatim else "<no verbatim block>"))
        verb = ours.verbatim

    text = render(header, sources, kept, [], n)
    extra = list(others)
    if verb is not None:
        extra += ["===verbatim==="] + \
            ["\\" + ln if re.match(r"^\\*===end===$", ln.strip()) else ln
             for ln in verb] + ["===end==="]
    if extra:
        text += "\n".join(extra) + "\n"
    for _rid, o, t in conflicts:
        text += _conflict_block(o, t, n)
    return text, conflicts


def merge(base_t, ours_t, theirs_t):
    texts = (base_t, ours_t, theirs_t)
    if any(C._mixed_profile(t) for t in texts):
        return (ours_t, [("profile", "mixed capri/1 + capri/3 profile",
                          "resolve manually")])
    versions = set()
    for t in texts:
        m = re.match(r"#capri/(\S+)", t.lstrip("\ufeff"))
        if m:
            versions.add(m.group(1))
    capri1 = [C._is_capri1(t) for t in texts]
    legacy_shape = [C._shapes(t)[1] > 0 for t in texts]
    if versions and not versions <= {"1", "3"}:
        return (ours_t, [("version",
                          f"unsupported version(s) {sorted(versions)}",
                          "resolve manually")])
    if len(versions) > 1 or (any(capri1) and any(legacy_shape)):
        return (ours_t, [("profile", "mixed capri/1 and capri/3 inputs",
                          "migrate one side, then merge manually")])
    if versions == {"3"} or any(legacy_shape):
        return merge_legacy(base_t, ours_t, theirs_t)
    return merge_capri1(base_t, ours_t, theirs_t)


def main(argv):
    if len(argv) not in (4, 5):  # %O %A %B [%P]
        print("usage: capri_merge.py <base> <ours> <theirs> [path]",
              file=sys.stderr)
        return 2
    base_p, ours_p, theirs_p = argv[1], argv[2], argv[3]
    try:
        texts = [C.read_text(p) for p in (base_p, ours_p, theirs_p)]
    except (OSError, UnicodeDecodeError) as e:
        # Never overwrite %A on unreadable/invalid input.
        print(f"capri merge: {e}", file=sys.stderr)
        return 2
    text, conflicts = merge(*texts)
    try:
        C.write_atomic(ours_p, text)
    except OSError as e:
        print(f"capri merge: {e}", file=sys.stderr)
        return 2
    return 1 if conflicts else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
