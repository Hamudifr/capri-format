#!/usr/bin/env python3
"""Lane G tooling layer over the frozen capri/1 core (capri_sdk).

Everything here is opt-in tooling: it never changes capri/1 grammar,
never rewrites a record silently, and fails closed where the core is
permissive at retrieval time. Implemented, each with tests:

- scan_secrets(): credential-shaped strings, redacted findings
  (kind/line/col + sha256 fingerprint, never the value). Usable as a
  pre-commit entry: many files, exit 1 on any finding.
- query_filtered(): kind/ev/scope filters applied BEFORE ranking (so
  top-k is not crowded out), unknown evidence excluded fail-closed,
  optional min_score / trigger_boost pass-through.
- explain_duplicate_ids(): where duplicates are, how they differ, and
  why that is dangerous (by-id lookup, supersedes, prune ambiguity).
- convert_md_stripped(): paragraph-joining, markdown-stripping
  converter. LOSSY by design (no verbatim block); size stats returned
  so the trade is measured, not asserted.
- hash_id()/assign_hash_ids()/merge_records(): deterministic content
  ids (random ids rejected: non-reproducible, merge-hostile) and a
  merge that reports conflicts instead of overwriting.
- migrate_grammar(): capri/3 -> pointer to tooling migrate; aliases
  (sup=/trust=<n>/tier=L1) -> canonical via core fmt; capri/2 and
  unknown versions refused, never guessed.
- lint_fields(): valid_from=/owner= style leading tokens are currently
  swallowed into the body by the frozen grammar (validate() is
  silent); flag them instead of pretending they are metadata.
  temporal_filter() honours valid_from/owner/review when records carry
  them as dict keys (e.g. from JSON), without a grammar change.
- export_agents_md(): AGENTS.md/CLAUDE.md-shaped export, gates/rules
  first, expired/failed/unknown-ev excluded. Import is from_md /
  convert_md_stripped (src= names the source file).
- QueryCache: bounded LRU over core query with hit/miss stats.
- CLI: init add lint fix why diff stats scan-secrets checksum.
  Exit codes: 0 ok, 1 findings/differences, 2 usage/IO/refused.
  No tracebacks for expected errors; --json where it helps.

Stdlib only. Core is imported, never modified.
"""
import argparse, hashlib, json, os, re, sys, tempfile
from collections import Counter, OrderedDict
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import capri_sdk as sdk

EV = sdk.EV

# ---------------------------------------------------------------- secrets
_PLACEHOLDER = re.compile(
    r"(?i)^(x+|\*+|\.+|<[^>]*>|\$\{[^}]*\}|example|redacted|placeholder|"
    r"changeme|your[-_].*|none|null|true|false)$")
_SECRET_PATTERNS = [
    ("private-key", re.compile(r"-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----")),
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b"
                                r"|\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}"
                       r"\.[A-Za-z0-9_-]{8,}\b")),
    ("bearer", re.compile(r"(?i)\bbearer\s+([A-Za-z0-9._~+/=-]{16,})")),
    ("keyword-assignment", re.compile(
        r"(?i)\b(?:api[_-]?key|secret|password|passwd|token|credential)"
        r"\s*[:=]\s*[\"']?([^\s\"',;]{8,})")),
]


def scan_secrets(text, path="<text>"):
    """Credential-shaped findings, redacted. A finding carries kind,
    1-based line/col and an 8-hex sha256 fingerprint of the matched
    value (enough to correlate/dedupe, not enough to use). Prose like
    'never share secret credentials' does not match: a value shape is
    required. Placeholders (example/redacted/<...>/xxx/${VAR}) pass."""
    if not isinstance(text, str):
        raise TypeError("text must be str")
    out, seen = [], set()
    for ln, line in enumerate(text.splitlines(), 1):
        for kind, pat in _SECRET_PATTERNS:
            for m in pat.finditer(line):
                value = m.group(1) if m.groups() else m.group(0)
                if _PLACEHOLDER.match(value.strip("\"'")):
                    continue
                key = (ln, m.start(), kind)
                if key in seen:
                    continue
                seen.add(key)
                out.append({
                    "path": path, "line": ln, "col": m.start() + 1,
                    "kind": kind,
                    "fingerprint": hashlib.sha256(
                        value.encode()).hexdigest()[:8],
                    "message": f"{kind} shaped value (redacted); rotate "
                               f"it, remove from file and history",
                })
    return sorted(out, key=lambda f: (f["line"], f["col"], f["kind"]))


# ------------------------------------------------------- fail-closed query
def query_filtered(recs, q, top=5, kinds=None, evs=None, min_score=0.0,
                   trigger_boost=1.0, include_unknown_ev=False,
                   today=None, budget=None, scope=None):
    """Filter BEFORE rank; unknown evidence fails closed.

    Core query() surfaces ev=bogus records at unverified confidence
    (validate() flags them, retrieval does not). Here a record whose
    ev is present and not in the frozen EV set is excluded unless
    include_unknown_ev=True. Absent ev keeps core semantics
    (unverified). min_score is opt-in (default 0): scores scale with
    corpus/query, so an absolute threshold is a caller decision, not
    a safe default. Returns explain()-shaped hits."""
    if kinds is not None:
        kinds = set(kinds)
        bad = kinds - sdk.KINDS
        if bad:
            raise ValueError(f"unknown kind(s) {sorted(bad)}")
    if evs is not None:
        evs = set(evs)
        bad = evs - EV
        if bad:
            raise ValueError(f"unknown evidence {sorted(bad)}")
    if not isinstance(min_score, (int, float)) or isinstance(min_score, bool) \
            or min_score < 0:
        raise ValueError("min_score must be a number >= 0")
    pool = []
    for r in sdk._materialize(recs):
        ev = r.get("ev")
        if ev is not None and ev not in EV and not include_unknown_ev:
            continue
        if kinds is not None and r["kind"] not in kinds:
            continue
        if evs is not None and (ev or "unverified") not in evs:
            continue
        pool.append(r)
    hits = sdk.explain(pool, q, top=top, trigger_boost=trigger_boost,
                       today=today, budget=budget, scope=scope,
                       concepts=False, evidence_tier=False, min_score_frac=0)
    return [h for h in hits if h["score"] >= min_score]


def why_excluded(rec, q, today=None, min_score=0.0, kinds=None, evs=None):
    """One record, one query: [] if it can surface, else the reasons.
    Deterministic checks only; 'no term match' is reported as such."""
    today = sdk._today_str(today)
    reasons = []
    ev = rec.get("ev")
    if ev is not None and ev not in EV:
        reasons.append(f"unknown evidence ev={ev!r} (fail-closed; "
                       f"validate() flags it, core query() would not)")
    if ev == "failed":
        reasons.append("ev=failed (excluded unless include_failed)")
    if "exp" in rec and (not sdk._valid_date(rec["exp"])
                         or rec["exp"] < today):
        reasons.append(f"expired/invalid exp={rec['exp']}")
    if kinds is not None and rec["kind"] not in set(kinds):
        reasons.append(f"kind {rec['kind']} filtered out")
    if evs is not None and (ev or "unverified") not in set(evs):
        reasons.append(f"ev {ev or 'unverified'} filtered out")
    if rec.get("valid_from") and str(rec["valid_from"]) > today:
        reasons.append(f"not yet valid (valid_from={rec['valid_from']})")
    if not reasons:
        hits = sdk.explain([rec], q, top=1, today=today)
        if not hits:
            reasons.append("no query term matches body or triggers")
        elif hits[0]["score"] < min_score:
            reasons.append(f"score {hits[0]['score']} < min_score "
                           f"{min_score}")
    return reasons


# ------------------------------------------------------------ duplicate ids
def explain_duplicate_ids(text):
    """Duplicate ids with locations, differences, and the why.

    Core validate() says only 'dupe id 1' (once per extra copy, no
    line, no body). Query returns every copy; by-id maps
    (supersedes targets, prune, MCP get) silently keep the last.
    This reports each group so a human can renumber deliberately."""
    lines = text.splitlines()
    recs = sdk.parse(text)
    # locate record lines outside verbatim, in order
    locs, in_verb = [], False
    for i, ln in enumerate(lines, 1):
        if ln.strip() == "===verbatim===":
            in_verb = True
            continue
        if ln.strip() == "===end===":
            in_verb = False
            continue
        if not in_verb and sdk.REC.match(ln):
            locs.append(i)
    groups = {}
    for idx, r in enumerate(recs):
        groups.setdefault(r["id"], []).append(
            (locs[idx] if idx < len(locs) else None, r))
    out = []
    for rid, occ in groups.items():
        if len(occ) < 2:
            continue
        bodies = {" ".join(r["body"].split()) for _, r in occ}
        out.append({
            "id": rid,
            "occurrences": [{"line": ln, "kind": r["kind"],
                             "ev": r.get("ev"),
                             "body": r["body"][:120]} for ln, r in occ],
            "identical_body": len(bodies) == 1,
            "why": "by-id lookup/supersedes/prune keep only one copy "
                   "(last wins in dict maps) while query returns all; "
                   "renumber all but one and fix supersedes= refs",
        })
    return out


# ------------------------------------------------- stripped md converter
_MD_LINK = re.compile(r"!?\[([^\]]*)\]\([^)]*\)")
_MD_EMPH = re.compile(r"(\*\*|__|\*|_|~~|`+)(.+?)\1")


def _strip_md_inline(s):
    s = _MD_LINK.sub(r"\1", s)
    prev = None
    while prev != s:  # nested emphasis
        prev = s
        s = _MD_EMPH.sub(r"\2", s)
    s = re.sub(r"<[^>]+>", " ", s)               # html tags
    s = re.sub(r"^\s{0,3}>\s?", "", s)           # blockquote marker
    s = re.sub(r"^\s*(?:[-*+]|\d+[.)])\s+", "", s)  # list marker
    return " ".join(s.split())


def convert_md_stripped(text, src="doc.md"):
    """Markdown -> capri/1, paragraph-joined and syntax-stripped.

    Core from_md keeps one record per source line, markdown syntax in
    bodies, and a byte-exact verbatim block (~1.18x README.md). This
    variant joins wrapped paragraph lines, strips emphasis/links/
    quote/list/table syntax, and drops verbatim: smaller and cleaner
    to query, but LOSSY (no byte-exact roundtrip, link URLs dropped).
    Returns (capri_text, stats) with measured sizes for both paths."""
    sdk._check_text(text, "markdown")
    blocks, head, heads = [], "", []
    para = []

    def flush():
        if para:
            blocks.append((list(heads), " ".join(para)))
            para.clear()

    in_fence = False
    for ln in text.splitlines():
        if ln.strip().startswith("```"):
            flush()
            in_fence = not in_fence
            continue
        if in_fence:
            continue  # code fences are not knowledge records here
        if ln.startswith("#"):
            flush()
            lvl = len(ln) - len(ln.lstrip("#"))
            head = _strip_md_inline(ln.lstrip("# "))
            heads = heads[:lvl - 1] + [head]
            continue
        s = ln.strip()
        if not s:
            flush()
            continue
        if re.fullmatch(r"[|\s:\-]+", s):
            continue  # table separator
        if s.startswith("|"):
            flush()
            cells = [_strip_md_inline(c) for c in s.strip("|").split("|")]
            blocks.append((list(heads), " ".join(c for c in cells if c)))
            continue
        if re.match(r"^\s*(?:[-*+]|\d+[.)])\s+", ln):
            flush()
            blocks.append((list(heads), _strip_md_inline(ln)))
            continue
        para.append(_strip_md_inline(ln))
    flush()
    recs, prev_trig = [], None
    for n, (hs, body) in enumerate(blocks, 1):
        if len(body) < 4:
            continue
        low = (" ".join(hs) + " " + body).lower()
        kind = "g" if re.search(r"\b(never|must|gate|approval|stop)\b", low) \
            else "r" if re.search(r"\brule\b", low) else "f"
        trig = ",".join(list(dict.fromkeys(
            t for h in hs for t in sdk.toks(h)
            if sdk._trigger_ok(t) and not t.isdigit()))[:5])
        rec = f"@{len(recs) + 1} {kind} ev=unverified src={sdk._san_src(src)}"
        if trig != prev_trig:
            rec += f" !{trig}" if trig else " !-"
            prev_trig = trig
        recs.append(rec + " " + sdk._escape_body(body))
    out = "\n".join(recs) + ("\n" if recs else "")
    core = sdk.from_md(text, src)
    stats = {"source_chars": len(text), "stripped_chars": len(out),
             "core_chars": len(core), "records": len(recs),
             "stripped_ratio": round(len(out) / len(text), 3) if text else 0,
             "core_ratio": round(len(core) / len(text), 3) if text else 0,
             "lossy": True}
    return out, stats


# ------------------------------------------------------------ ids and merge
def hash_id(body, kind="f"):
    """Deterministic content id: same record, same id, any machine.
    Random ids are rejected: they make merges and diffs meaningless."""
    return "h" + hashlib.sha256(
        f"{kind}\0{' '.join(str(body).split())}".encode()).hexdigest()[:12]


def assign_hash_ids(recs):
    """Copy of recs with missing/positional ids replaced by hash ids.
    Explicit non-numeric ids are kept. Collisions (same kind+body)
    get -2, -3 suffixes in input order, deterministically."""
    out, used = [], set()
    for r in sdk._materialize(recs):
        r = dict(r)
        if not r["id"] or r["id"].isdigit():
            base = hash_id(r["body"], r["kind"])
            rid, k = base, 2
            while rid in used:
                rid = f"{base}-{k}"
                k += 1
            r["id"] = rid
        used.add(r["id"])
        out.append(r)
    return out


def merge_records(a, b, on_conflict="report"):
    """Merge two record lists. Identical id+body dedupes; same id,
    different body is a conflict: 'report' keeps the left copy and
    lists the conflict, 'rename-hash' keeps both under a hash id.
    Nothing is ever silently overwritten. Returns (merged, report)."""
    if on_conflict not in ("report", "rename-hash"):
        raise ValueError("on_conflict must be 'report' or 'rename-hash'")
    merged, by_id, report = [], {}, {"deduped": [], "conflicts": [],
                                     "renamed": []}
    for r in list(sdk._materialize(a)) + list(sdk._materialize(b)):
        r = dict(r)
        prev = by_id.get(r["id"])
        if prev is None:
            by_id[r["id"]] = r
            merged.append(r)
        elif " ".join(prev["body"].split()) == " ".join(r["body"].split()):
            report["deduped"].append(r["id"])
        elif on_conflict == "rename-hash":
            new_id = hash_id(r["body"], r["kind"])
            k = 2
            while new_id in by_id:
                new_id = f"{hash_id(r['body'], r['kind'])}-{k}"
                k += 1
            report["renamed"].append({"from": r["id"], "to": new_id})
            r["id"] = new_id
            by_id[new_id] = r
            merged.append(r)
        else:
            report["conflicts"].append(
                {"id": r["id"], "kept": prev["body"][:120],
                 "dropped": r["body"][:120]})
    return merged, report


# ------------------------------------------------------------ grammar/lint
_ALIAS_TOKEN = re.compile(r"(?:^|\s)(sup|review)=|(?:^|\s)trust=(?:0|1|\.)"
                          r"|(?:^|\s)tier=L[1-4](?:\s|$)")
_SWALLOWED = re.compile(
    r"^(valid_from|valid_until|owner|author|status|priority|namespace)="
    r"(\S+)\s+")


def migrate_grammar(text):
    """(text_or_None, report). Canonicalises alias spellings via core
    fmt; capri/3 is routed to tooling/capri.py migrate (a real legacy
    profile with its own migrator); capri/2/unknown versions and
    invalid input are refused, never guessed at."""
    head = text.lstrip("\ufeff").splitlines()[:1]
    m = re.match(r"#capri/(\S+)", head[0]) if head else None
    if m and m.group(1) != "1":
        if m.group(1) == "3":
            return None, {"action": "route",
                          "why": "capri/3 legacy index: run "
                                 "tooling/capri.py migrate FILE"}
        return None, {"action": "refuse",
                      "why": f"unsupported #capri/{m.group(1)}; no "
                             f"migrator exists and guessing would "
                             f"misread records"}
    errs = [e for e in sdk.validate(text) if not e.startswith("expired ")]
    if errs:
        return None, {"action": "refuse", "why": "; ".join(errs)}
    out = sdk.fmt(text)
    return out, {"action": "canonicalised" if out != text else "already-canonical",
                 "aliases_present": bool(_ALIAS_TOKEN.search(text)),
                 "changed": out != text}


def lint_fields(text):
    """Leading valid_from=/owner=/... tokens: frozen capri/1 has no
    such fields, so the parser leaves them in the body and validate()
    stays silent. Flag each with the honest alternatives."""
    out = []
    for r in sdk.parse(text):
        m = _SWALLOWED.match(r["body"])
        if m:
            out.append({"id": r["id"], "field": m.group(1),
                        "value": m.group(2),
                        "why": f"{m.group(1)}= is not capri/1 metadata; "
                               f"it is body text and filters nothing. "
                               f"Use exp=/rev=/src=, or carry it as a "
                               f"JSON field for temporal_filter()"})
    return out


def temporal_filter(recs, today=None, owner=None, include_future=False):
    """Honour valid_from/owner/review dict keys (JSON-carried) without
    a grammar change: future valid_from excluded unless asked, owner
    mismatch excluded when owner= given, review-due kept but flagged
    via the returned second list. Returns (kept, review_due_ids)."""
    today = sdk._today_str(today)
    kept, due = [], []
    for r in sdk._materialize(recs):
        vf = r.get("valid_from")
        if vf and not include_future and str(vf) > today:
            continue
        if owner is not None and r.get("owner") not in (None, owner):
            continue
        if r.get("rev") and sdk._valid_date(str(r["rev"])) \
                and str(r["rev"]) < today:
            due.append(r["id"])
        kept.append(r)
    return kept, due


# ------------------------------------------------------------- AGENTS export
_KIND_TITLE = {"g": "Gates (never break)", "r": "Rules",
               "s": "Skills", "d": "Decisions", "f": "Facts",
               "t": "State", "p": "Pointers", "q": "Open questions"}


def export_agents_md(recs, title="Agent rules", today=None):
    """capri records -> AGENTS.md/CLAUDE.md-shaped markdown.
    Gates first, expired/failed/unknown-ev excluded (fail-closed),
    ev/exp kept as trailing annotations so the export does not
    launder evidence. Import back with from_md/convert_md_stripped;
    annotations are prose on re-import, not metadata (documented)."""
    today = sdk._today_str(today)
    groups = {}
    for r in sdk._materialize(recs):
        ev = r.get("ev")
        if ev == "failed" or (ev is not None and ev not in EV):
            continue
        if "exp" in r and (not sdk._valid_date(r["exp"])
                           or r["exp"] < today):
            continue
        groups.setdefault(r["kind"], []).append(r)
    lines = [f"# {title}", "",
             "<!-- exported from .capri; edit the .capri source, "
             "not this file -->", ""]
    for kind in "grsdf tpq".replace(" ", ""):
        if kind not in groups:
            continue
        lines += [f"## {_KIND_TITLE[kind]}", ""]
        for r in groups[kind]:
            ann = f" [ev={r.get('ev', 'unverified')}"
            if r.get("exp"):
                ann += f" exp={r['exp']}"
            if r.get("src"):
                ann += f" src={r['src']}"
            lines.append(f"- {' '.join(r['body'].split())}{ann}]")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


# ------------------------------------------------------------------- cache
class QueryCache:
    """Bounded LRU over core query() on a fixed record set / Index.
    Key includes every parameter that can change the answer
    (including today); a different record set needs a new cache.
    stats() makes hit rate measurable instead of assumed."""

    def __init__(self, recs, max_entries=128):
        if not isinstance(max_entries, int) or max_entries < 1:
            raise ValueError("max_entries must be a positive int")
        self._recs = recs if isinstance(recs, sdk.Index) \
            else sdk.index(sdk._materialize(recs))
        self._max = max_entries
        self._cache = OrderedDict()
        self.hits = self.misses = 0

    def query(self, q, top=5, **kw):
        key = (q, top, tuple(sorted((k, repr(v)) for k, v in kw.items())),
               kw.get("today") or date.today().isoformat())
        if key in self._cache:
            self.hits += 1
            self._cache.move_to_end(key)
            return list(self._cache[key])
        self.misses += 1
        out = sdk.query(self._recs, q, top=top, **kw)
        self._cache[key] = list(out)
        while len(self._cache) > self._max:
            self._cache.popitem(last=False)
        return list(out)

    def stats(self):
        total = self.hits + self.misses
        return {"hits": self.hits, "misses": self.misses,
                "hit_rate": round(self.hits / total, 3) if total else 0.0,
                "entries": len(self._cache), "max_entries": self._max}


# --------------------------------------------------------------------- CLI
def _read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def _write_atomic(path, text):
    d = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".capri-g-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _emit(obj, as_json, human):
    print(json.dumps(obj, indent=2, ensure_ascii=False) if as_json else human)


_LINT_WHY = {
    "secret": "credential in a knowledge file gets copied into every "
              "agent slice; rotate first, then remove",
    "duplicate-id": "by-id lookup keeps one copy, query returns all",
    "swallowed-field": "not capri/1 metadata; filters nothing",
    "validate": "core schema error; fmt/prune refuse this file",
}


def lint_text(text, path="<text>", today=None):
    """validate + secrets + duplicate-why + swallowed fields, each
    finding carrying why it matters. [] means clean."""
    out = []
    for e in sdk.validate(text, today=today):
        out.append({"path": path, "code": "validate", "message": e,
                    "why": _LINT_WHY["validate"]})
    for f in scan_secrets(text, path):
        out.append({"path": path, "code": "secret", "line": f["line"],
                    "message": f["message"], "why": _LINT_WHY["secret"]})
    for g in explain_duplicate_ids(text):
        out.append({"path": path, "code": "duplicate-id",
                    "message": f"@{g['id']} x{len(g['occurrences'])} at "
                               f"lines {[o['line'] for o in g['occurrences']]}"
                               f"{' (identical body)' if g['identical_body'] else ' (bodies differ)'}",
                    "why": g["why"]})
    for f in lint_fields(text):
        out.append({"path": path, "code": "swallowed-field",
                    "message": f"@{f['id']} {f['field']}={f['value']}",
                    "why": f["why"]})
    return out


def stats_text(text, today=None):
    today = sdk._today_str(today)
    recs = sdk.parse(text)
    ids = Counter(r["id"] for r in recs)
    return {
        "records": len(recs), "chars": len(text),
        "est_tokens": max(1, round(len(text) / 4)) if text else 0,
        "kinds": dict(Counter(r["kind"] for r in recs)),
        "evidence": dict(Counter(r.get("ev", "unverified") for r in recs)),
        "expired": sum(1 for r in recs if r.get("exp")
                       and sdk._valid_date(r["exp"]) and r["exp"] < today),
        "failed": sum(1 for r in recs if r.get("ev") == "failed"),
        "unknown_ev": sum(1 for r in recs
                          if r.get("ev") is not None and r["ev"] not in EV),
        "duplicate_ids": sorted(i for i, n in ids.items() if n > 1),
        "secrets": len(scan_secrets(text)),
        "errors": sdk.validate(text, today=today),
    }


def diff_records(a_text, b_text):
    """Record-level diff by id. Duplicate ids in either side are
    reported, not silently collapsed."""
    def by_id(text):
        out, dup = {}, []
        for r in sdk.parse(text):
            if r["id"] in out:
                dup.append(r["id"])
            out[r["id"]] = r
        return out, sorted(set(dup))
    a, dup_a = by_id(a_text)
    b, dup_b = by_id(b_text)
    changed = []
    for rid in sorted(a.keys() & b.keys()):
        fields = [k for k in sorted(set(a[rid]) | set(b[rid]))
                  if k != "verbatim" and a[rid].get(k) != b[rid].get(k)]
        if fields:
            changed.append({"id": rid, "fields": fields,
                            "before": a[rid]["body"][:120],
                            "after": b[rid]["body"][:120]})
    return {"added": sorted(b.keys() - a.keys()),
            "removed": sorted(a.keys() - b.keys()),
            "changed": changed,
            "unchanged": len(a.keys() & b.keys()) - len(changed),
            "duplicate_ids": {"a": dup_a, "b": dup_b}}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="capri-lane-g", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("scan-secrets", help="pre-commit entry: exit 1 on findings")
    p.add_argument("paths", nargs="+"); p.add_argument("--json", action="store_true")
    p = sub.add_parser("init", help="create a starter .capri (refuses overwrite)")
    p.add_argument("path")
    p = sub.add_parser("add", help="append a validated record")
    p.add_argument("path"); p.add_argument("body")
    p.add_argument("--kind", default="f"); p.add_argument("--ev", default="unverified")
    p.add_argument("--id", dest="rid"); p.add_argument("--hash-id", action="store_true")
    p.add_argument("--triggers", default="")
    p = sub.add_parser("lint", help="validate+secrets+duplicates+fields, with why")
    p.add_argument("paths", nargs="+"); p.add_argument("--json", action="store_true")
    p = sub.add_parser("fix", help="canonicalise aliases/format; --check shows diff")
    p.add_argument("path"); p.add_argument("--check", action="store_true")
    p.add_argument("--write", action="store_true")
    p = sub.add_parser("why", help="why a record does/does not surface")
    p.add_argument("path"); p.add_argument("query"); p.add_argument("--id", dest="rid")
    p.add_argument("--min-score", type=float, default=0.0)
    p = sub.add_parser("diff", help="record-level diff; exit 1 when different")
    p.add_argument("a"); p.add_argument("b"); p.add_argument("--json", action="store_true")
    p = sub.add_parser("stats", help="counts, expiry, duplicates, secrets")
    p.add_argument("paths", nargs="+"); p.add_argument("--json", action="store_true")
    p = sub.add_parser("checksum", help="sha256 lines for release files")
    p.add_argument("paths", nargs="+")
    p = sub.add_parser("export-agents", help="AGENTS.md/CLAUDE.md export to stdout")
    p.add_argument("path"); p.add_argument("--title", default="Agent rules")
    a = ap.parse_args(argv)
    try:
        return _run(a)
    except FileNotFoundError as e:
        print(f"error: no such file: {e.filename}", file=sys.stderr); return 2
    except (OSError, ValueError, UnicodeDecodeError) as e:
        print(f"error: {e}", file=sys.stderr); return 2


def _run(a):
    if a.cmd == "scan-secrets":
        findings = [f for p in a.paths for f in scan_secrets(_read(p), p)]
        _emit(findings, a.json, "\n".join(
            f"{f['path']}:{f['line']}:{f['col']} {f['kind']} "
            f"fp={f['fingerprint']} {f['message']}" for f in findings)
            or "no secret-shaped values")
        return 1 if findings else 0
    if a.cmd == "init":
        if os.path.exists(a.path):
            print(f"error: refusing to overwrite {a.path}", file=sys.stderr)
            return 2
        text = ("#capri/1\n"
                "@1 g ev=unverified !example Replace this gate with a real one\n"
                "@2 f ev=unverified !example Replace this fact; add exp= "
                "for anything time-sensitive\n")
        _write_atomic(a.path, text)
        print(f"created {a.path} (validate: {sdk.validate(text) or 'clean'})")
        return 0
    if a.cmd == "add":
        text = _read(a.path) if os.path.exists(a.path) else ""
        recs = sdk.parse(text) if text.strip() else []
        rid = a.rid or (hash_id(a.body, a.kind) if a.hash_id else
                        str(max([int(r["id"]) for r in recs
                                 if r["id"].isdigit()], default=0) + 1))
        if any(r["id"] == rid for r in recs):
            print(f"error: id @{rid} already exists; pick another or "
                  f"--hash-id", file=sys.stderr)
            return 2
        line = f"@{rid} {a.kind} ev={a.ev}"
        if a.triggers:
            line += f" !{a.triggers}"
        line += " " + sdk._escape_body(" ".join(a.body.split()))
        new = text.rstrip("\n") + ("\n" if text.strip() else "") + line + "\n"
        errs = [e for e in sdk.validate(new) if not e.startswith("expired ")]
        if errs:
            print(f"error: refusing to add invalid record: {'; '.join(errs)}",
                  file=sys.stderr)
            return 2
        if scan_secrets(line):
            print("error: refusing to add secret-shaped value",
                  file=sys.stderr)
            return 2
        _write_atomic(a.path, new)
        print(f"added @{rid} to {a.path}")
        return 0
    if a.cmd == "lint":
        findings = [f for p in a.paths for f in lint_text(_read(p), p)]
        _emit(findings, a.json, "\n".join(
            f"{f['path']} [{f['code']}] {f['message']} -- why: {f['why']}"
            for f in findings) or "clean")
        return 1 if findings else 0
    if a.cmd == "fix":
        text = _read(a.path)
        out, report = migrate_grammar(text)
        if out is None:
            print(f"error: cannot fix: {report['why']}", file=sys.stderr)
            return 2
        if a.check:
            print(f"{'needs fix' if report['changed'] else 'clean'}: "
                  f"{a.path} ({report['action']})")
            return 1 if report["changed"] else 0
        if a.write:
            if report["changed"]:
                _write_atomic(a.path, out)
            print(f"{'wrote' if report['changed'] else 'unchanged'}: {a.path}")
            return 0
        sys.stdout.write(out)
        return 0
    if a.cmd == "why":
        recs = sdk.parse(_read(a.path))
        targets = [r for r in recs if r["id"] == a.rid] if a.rid else recs
        if a.rid and not targets:
            print(f"error: no record @{a.rid}", file=sys.stderr)
            return 2
        hits = {h["id"]: h for h in query_filtered(
            recs, a.query, top=1000, min_score=a.min_score)}
        for r in targets:
            reasons = why_excluded(r, a.query, min_score=a.min_score)
            if r["id"] in hits and not reasons:
                h = hits[r["id"]]
                print(f"@{r['id']} surfaces: score={h['score']} "
                      f"bm25={h['bm25']} trigger={h['trigger']} "
                      f"coverage={h['coverage']}")
            else:
                print(f"@{r['id']} hidden: {'; '.join(reasons) or 'ranked below top-k / budget'}")
        return 0
    if a.cmd == "diff":
        d = diff_records(_read(a.a), _read(a.b))
        _emit(d, a.json,
              "\n".join([f"+ @{i}" for i in d["added"]]
                        + [f"- @{i}" for i in d["removed"]]
                        + [f"~ @{c['id']} fields={c['fields']}"
                           for c in d["changed"]]
                        + [f"unchanged={d['unchanged']}"]))
        return 1 if (d["added"] or d["removed"] or d["changed"]) else 0
    if a.cmd == "stats":
        out = {p: stats_text(_read(p)) for p in a.paths}
        _emit(out, a.json, "\n".join(
            f"{p}: records={s['records']} kinds={s['kinds']} "
            f"ev={s['evidence']} expired={s['expired']} "
            f"dup={s['duplicate_ids']} secrets={s['secrets']} "
            f"est_tokens={s['est_tokens']}" for p, s in out.items()))
        return 0
    if a.cmd == "checksum":
        for p in a.paths:
            with open(p, "rb") as fh:
                print(f"{hashlib.sha256(fh.read()).hexdigest()}  {p}")
        return 0
    if a.cmd == "export-agents":
        sys.stdout.write(export_agents_md(
            sdk.parse(_read(a.path)), title=a.title))
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
