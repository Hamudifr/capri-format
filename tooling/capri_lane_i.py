#!/usr/bin/env python3
"""Lane I tooling over the frozen capri/1 core (capri_sdk).

Five measurable priorities, everything else dispositioned in LANE-I.md.
Opt-in tooling only: no grammar change, core imported never modified,
stdlib only, Python 3.9 compatible syntax.

1. check_merge_markers(): git conflict markers as a gate. `=======`
   counts only inside an open conflict, so markdown setext headings
   and ===verbatim=== blocks never false-positive. Unterminated
   conflicts are findings too.
2. audit(): maintenance/metrics counts in one JSON-able dict --
   records, gates, validate() violations, expired, review-due,
   stale (=expired union review-due), dead src= file pointers
   (URLs and bare ids skipped, :line/#frag stripped), bytes and
   est_tokens (chars/4, labelled an estimate, never a tokenizer).
3. query_plural(): plural/singular query expansion via the core
   synonyms parameter (half weight). Core query('rules') misses a
   record that only says 'rule'; this closes that without stemming
   the index or touching ranking.
4. Proposal queue: propose() appends to a JSONL queue under an
   O_EXCL lockfile, deduped by content hash, citation (src)
   required, record must parse as exactly one capri/1 record.
   decide() enforces a second reviewer (reviewer != proposer) and
   rewrites atomically. Nothing is ever auto-applied to a .capri
   file; approval is a status, not a write.
5. lint_proposed_fields(): applies=/unless=/why=/example=/
   severity=/requires=/conflicts= leading tokens are silently
   swallowed into the body by frozen capri/1 (verified: validate()
   is silent). Count attempts, flag bad severity values and
   dangling requires/conflicts id refs, so a v0.2 field decision
   has usage evidence instead of opinion. namespace= already
   errors in core (META_LIKE); scope= is the namespace mechanism.

CLI: markers|audit|lint-fields|propose|queue|decide, --json where
it helps. Exit codes: 0 ok, 1 findings/refused decision,
2 usage/IO. No tracebacks for expected errors.
"""
import argparse, hashlib, json, os, re, sys, tempfile, time
from contextlib import contextmanager
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import capri_sdk as sdk

# ---------------------------------------------------------- 1. markers
_MARK = re.compile(r"^(<{7}|\|{7}|>{7})(?:\s|$)")
_SEP = re.compile(r"^={7}\s*$")


def check_merge_markers(text, path="<text>"):
    """Conflict-marker findings [{path,line,marker}]. A separator
    line outside an open conflict is prose (setext heading), not a
    finding; a conflict never closed by >>>>>>> is one."""
    if not isinstance(text, str):
        raise TypeError("text must be str")
    out, open_at = [], None
    for ln, line in enumerate(text.splitlines(), 1):
        m = _MARK.match(line)
        if m:
            out.append({"path": path, "line": ln, "marker": m.group(1)})
            if m.group(1).startswith("<"):
                open_at = ln
            elif m.group(1).startswith(">"):
                open_at = None
        elif open_at is not None and _SEP.match(line):
            out.append({"path": path, "line": ln, "marker": "======="})
    if open_at is not None:
        out.append({"path": path, "line": open_at,
                    "marker": "unterminated-conflict"})
    return out


# ------------------------------------------------------------ 2. audit
_SRC_EXT = (".py", ".md", ".capri", ".capri3", ".toml", ".json",
            ".yaml", ".yml", ".txt", ".ts", ".js", ".rs", ".go")
_ISO = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _src_file(src):
    """Filesystem path named by a src= value, or None when it is a
    URL / bare id / message reference we cannot check on disk."""
    if "://" in src:
        return None
    p = src.split("#", 1)[0]
    p = re.sub(r":\d+$", "", p)
    if "/" not in p and not p.endswith(_SRC_EXT):
        return None
    return p


def audit(text, root=".", today=None):
    """Counts, not scores. dead_src lists {id,src} whose file does
    not exist under root (or as given). Parse failure is reported
    as a violation with zeroed counts, never raised."""
    if not isinstance(text, str):
        raise TypeError("text must be str")
    today = today or date.today().isoformat()
    if not _ISO.match(today):
        raise ValueError("today must be YYYY-MM-DD")
    out = {"records": 0, "gates": 0, "by_kind": {}, "violations": [],
           "expired": [], "review_due": [], "stale": 0,
           "dead_src": [], "bytes": len(text.encode("utf-8")),
           "est_tokens": (len(text) + 3) // 4,
           "est_tokens_note": "chars/4 estimate, not a tokenizer"}
    try:
        recs = sdk.parse(text)
    except ValueError as e:
        out["violations"] = ["parse: %s" % e]
        return out
    out["records"] = len(recs)
    out["violations"] = sdk.validate(text, today=today)
    for r in recs:
        out["by_kind"][r["kind"]] = out["by_kind"].get(r["kind"], 0) + 1
        if r["kind"] == "g":
            out["gates"] += 1
        if r.get("exp") and _ISO.match(r["exp"]) and r["exp"] < today:
            out["expired"].append(r["id"])
        if r.get("rev") and _ISO.match(r["rev"]) and r["rev"] < today:
            out["review_due"].append(r["id"])
        f = _src_file(r["src"]) if r.get("src") else None
        if f and not (os.path.exists(os.path.join(root, f))
                      or os.path.exists(f)):
            out["dead_src"].append({"id": r["id"], "src": r["src"]})
    out["stale"] = len(set(out["expired"]) | set(out["review_due"]))
    return out


# ----------------------------------------------------------- 3. plural
def plural_variants(term):
    """Singular/plural neighbours of one lowercase alpha term.
    Deliberately small English rules; irregulars (child/children)
    belong in caller synonyms, not guessed here."""
    t = term.lower()
    if not t.isalpha() or len(t) < 3:
        return []
    out = set()
    if t.endswith("ies") and len(t) > 4:
        out.add(t[:-3] + "y")
    if t.endswith(("ses", "xes", "zes", "ches", "shes")):
        out.add(t[:-2])
    if t.endswith("s") and not t.endswith(("ss", "us", "is")):
        out.add(t[:-1])
    out.add(t + "s")
    if t.endswith(("s", "x", "z", "ch", "sh")):
        out.add(t + "es")
    if t.endswith("y") and t[-2] not in "aeiou":
        out.add(t[:-1] + "ies")
    out.discard(t)
    return sorted(out)


def query_plural(recs, q, top=None, **kw):
    """sdk.query with plural variants merged into synonyms (caller
    synonyms preserved and extended, never replaced)."""
    syn = dict(kw.pop("synonyms", None) or {})
    for term in re.findall(r"[^\W\d_]+", q.lower(), re.UNICODE):
        variants = plural_variants(term)
        if variants:
            merged = list(syn.get(term, []))
            if isinstance(merged, str):
                merged = [merged]
            syn[term] = merged + [v for v in variants if v not in merged]
    return sdk.query(recs, q, top=top, synonyms=syn or None, **kw)


# ------------------------------------------- 4. proposal queue + lock
@contextmanager
def file_lock(path, timeout=5.0):
    """O_EXCL lockfile; raises TimeoutError instead of corrupting a
    shared queue. A lock older than 60s is treated as crashed-owner
    debris and broken once."""
    lock = path + ".lock"
    deadline = time.time() + timeout
    while True:
        try:
            fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            os.write(fd, str(os.getpid()).encode())
            os.close(fd)
            break
        except FileExistsError:
            try:
                if time.time() - os.path.getmtime(lock) > 60:
                    os.unlink(lock)
                    continue
            except OSError:
                pass
            if time.time() >= deadline:
                raise TimeoutError("queue locked: %s" % lock)
            time.sleep(0.02)
    try:
        yield
    finally:
        try:
            os.unlink(lock)
        except OSError:
            pass


def _read_queue(path):
    if not os.path.exists(path):
        return []
    rows = []
    with open(path, encoding="utf-8") as fh:
        for ln, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except ValueError:
                raise ValueError("bad queue JSON at %s:%d" % (path, ln))
    return rows


def propose(queue_path, record_line, src, proposer=""):
    """Queue one proposed record. Citation required; the line must
    parse as exactly one record and validate clean. Identical
    pending proposals dedupe to the existing entry. Returns the
    entry dict plus deduped: bool. Never writes any .capri file."""
    if not src or not str(src).strip():
        raise ValueError("citation required: src must be non-empty")
    recs = sdk.parse(record_line)
    if len(recs) != 1:
        raise ValueError("proposal must be exactly one record")
    errs = sdk.validate(record_line)
    if errs:
        raise ValueError("proposal does not validate: %s" % "; ".join(errs))
    pid = hashlib.sha256(
        (record_line.strip() + "\n" + str(src)).encode("utf-8")
    ).hexdigest()[:12]
    with file_lock(queue_path):
        rows = _read_queue(queue_path)
        for row in rows:
            if row.get("id") == pid and row.get("status") == "pending":
                return dict(row, deduped=True)
        entry = {"id": pid, "status": "pending",
                 "record": record_line.strip(), "src": str(src),
                 "proposer": proposer or "",
                 "proposed_on": date.today().isoformat()}
        with open(queue_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        return dict(entry, deduped=False)


def list_queue(queue_path, status=None):
    rows = _read_queue(queue_path)
    return [r for r in rows if status is None or r.get("status") == status]


def decide(queue_path, pid, decision, reviewer):
    """Approve/reject a pending proposal. Second-reviewer rule:
    reviewer must be named and differ from the proposer. Rewrites
    the queue atomically (tempfile + os.replace) under the lock."""
    if decision not in ("approved", "rejected"):
        raise ValueError("decision must be approved|rejected")
    if not reviewer or not str(reviewer).strip():
        raise ValueError("reviewer required")
    with file_lock(queue_path):
        rows = _read_queue(queue_path)
        hit = None
        for row in rows:
            if row.get("id") == pid:
                hit = row
                break
        if hit is None:
            raise ValueError("unknown proposal %s" % pid)
        if hit.get("status") != "pending":
            raise ValueError("proposal %s already %s"
                             % (pid, hit.get("status")))
        if hit.get("proposer") and hit["proposer"] == reviewer:
            raise ValueError("second reviewer required: proposer "
                             "cannot decide own proposal")
        hit["status"] = decision
        hit["reviewer"] = reviewer
        hit["decided_on"] = date.today().isoformat()
        d = os.path.dirname(os.path.abspath(queue_path))
        fd, tmp = tempfile.mkstemp(dir=d, prefix=".capri-i-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                for row in rows:
                    fh.write(json.dumps(row, ensure_ascii=False) + "\n")
            os.replace(tmp, queue_path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        return dict(hit)


# ------------------------------------------------- 5. proposed fields
PROPOSED_FIELDS = ("applies", "unless", "why", "example",
                   "severity", "requires", "conflicts")
_SEVERITIES = {"low", "med", "medium", "high", "critical"}
_FIELD_TOK = re.compile(r"^([a-z]+)=(\S+)$")


def lint_proposed_fields(text):
    """Findings for proposed-field tokens swallowed into bodies.
    Each: {id, field, value, issue} where issue is
    swallowed-into-body | bad-severity | dangling-ref. Only the
    leading token run of a body is scanned (that is where authors
    put metadata); field= later in prose is prose. ISO exp/rev
    shape is core validate()'s job and is not duplicated here."""
    recs = sdk.parse(text)
    ids = {r["id"] for r in recs}
    out = []
    for r in recs:
        for tok in r["body"].split():
            m = _FIELD_TOK.match(tok)
            if not m or m.group(1) not in PROPOSED_FIELDS:
                break
            field, value = m.group(1), m.group(2)
            issue = "swallowed-into-body"
            if field == "severity" and value.lower() not in _SEVERITIES:
                issue = "bad-severity"
            if field in ("requires", "conflicts"):
                refs = [v for v in value.split(",") if v]
                if any(v not in ids for v in refs):
                    issue = "dangling-ref"
            out.append({"id": r["id"], "field": field,
                        "value": value, "issue": issue})
    return out


# ----------------------------------------------------------------- CLI
def _emit(obj, as_json, lines):
    if as_json:
        print(json.dumps(obj, ensure_ascii=False, indent=1))
    else:
        for line in lines:
            print(line)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="capri_lane_i")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("markers", "audit", "lint-fields"):
        p = sub.add_parser(name)
        p.add_argument("files", nargs="+")
        p.add_argument("--json", action="store_true")
        if name == "audit":
            p.add_argument("--root", default=".")
            p.add_argument("--today", default=None)
    p = sub.add_parser("propose")
    p.add_argument("queue"); p.add_argument("record")
    p.add_argument("--src", required=True)
    p.add_argument("--proposer", default="")
    p.add_argument("--json", action="store_true")
    p = sub.add_parser("queue")
    p.add_argument("queue"); p.add_argument("--status", default=None)
    p.add_argument("--json", action="store_true")
    p = sub.add_parser("decide")
    p.add_argument("queue"); p.add_argument("id")
    p.add_argument("decision", choices=("approved", "rejected"))
    p.add_argument("--reviewer", required=True)
    p.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    try:
        if args.cmd in ("markers", "audit", "lint-fields"):
            findings, reports = [], {}
            for path in args.files:
                with open(path, encoding="utf-8") as fh:
                    text = fh.read()
                if args.cmd == "markers":
                    findings += check_merge_markers(text, path)
                elif args.cmd == "lint-fields":
                    findings += [dict(f, path=path)
                                 for f in lint_proposed_fields(text)]
                else:
                    reports[path] = audit(text, root=args.root,
                                          today=args.today)
            if args.cmd == "audit":
                bad = any(r["violations"] or r["dead_src"]
                          for r in reports.values())
                _emit(reports, args.json,
                      ["%s records=%d gates=%d stale=%d dead_src=%d "
                       "violations=%d est_tokens=%d"
                       % (p, r["records"], r["gates"], r["stale"],
                          len(r["dead_src"]), len(r["violations"]),
                          r["est_tokens"])
                       for p, r in reports.items()])
                return 1 if bad else 0
            _emit(findings, args.json,
                  ["%s:%s %s" % (f["path"], f.get("line", f.get("id")),
                                 f.get("marker") or
                                 "%s=%s %s" % (f["field"], f["value"],
                                               f["issue"]))
                   for f in findings] or ["clean"])
            return 1 if findings else 0
        if args.cmd == "propose":
            entry = propose(args.queue, args.record, args.src,
                            proposer=args.proposer)
            _emit(entry, args.json,
                  ["%s %s%s" % (entry["id"], entry["status"],
                                 " (deduped)" if entry["deduped"] else "")])
            return 0
        if args.cmd == "queue":
            rows = list_queue(args.queue, status=args.status)
            _emit(rows, args.json,
                  ["%s %s %s" % (r["id"], r["status"], r["record"])
                   for r in rows] or ["empty"])
            return 0
        if args.cmd == "decide":
            entry = decide(args.queue, args.id, args.decision,
                           reviewer=args.reviewer)
            _emit(entry, args.json,
                  ["%s %s by %s" % (entry["id"], entry["status"],
                                     entry["reviewer"])])
            return 0
    except (OSError, ValueError, TimeoutError) as e:
        print("error: %s" % e, file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    sys.exit(main())
