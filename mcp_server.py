"""Tiny MCP-style stdio server: query / validate / get / propose (all
read-only). No-match abstains.

Query buckets are evidence-honest: ``hits`` is clean verified only,
``reported_hits`` is reported (never bucketed as verified; it clears
abstention but status is REPORTED_ONLY and no_verified_rules stays
true), and everything else matching lands in ``unverified_hits`` with
per-record warnings. Records that are not clean -- duplicate id/meta,
bad kind/evidence/conf/trust/tier/expiry, trust=external, expired,
failed, header-inherited ev/trust -- are never served as verified.
Abstention is decided over the whole match set, not the display slice:
the search runs wider than the slice (and rescues bucket hits past the
core top cap), and ``total``/``totals``/``truncated`` say how much was
not shown. Parse/validate findings are surfaced as ``warnings`` (with
``errors``/``*_total``) in query and get instead of being dropped.
Get returns status OK only for a clean current record; expired/failed/
invalid/superseded/untrusted records are found but abstain.

JSON-RPC robustness: malformed JSON, unknown methods/tools and bad
arguments return JSON-RPC error objects; the process never dies on a
single bad line. Paths are .capri-only regular files under the workspace
root (no FIFOs/devices/symlinks, so a path can never block or leak a
non-capri file); non-standard JSON constants (NaN/Infinity), duplicate
object keys, absurd nesting and lone surrogates are parse errors, never
echoed back (a surrogate would crash UTF-8 output). Output JSON uses
compact separators.
"""
import hashlib
import json
import math
import os
import re
import stat
import sys
from collections import Counter, OrderedDict
from datetime import date
from pathlib import Path

import capri_sdk as sdk

_KIND_ENUM = sorted(sdk.KINDS)
SERVER_VERSION = "0.1.2"  # keep in sync: tests/test_lane_b.py
# Extension match is case-insensitive (.CAPRI == .capri), in the schema
# exactly as in _load(); character classes, not (?i), for JSON Schema.
_PATH_SCHEMA = {"type": "string", "minLength": 1, "maxLength": 4096,
                "pattern": r"\.[cC][aA][pP][rR][iI]$",
                "description": "Workspace-relative .capri regular file"}
# Every tool is read-only (propose never writes): say so, or MCP clients
# must assume destructive/open-world defaults.
_ANNOTATIONS = {"readOnlyHint": True, "destructiveHint": False,
                "idempotentHint": True, "openWorldHint": False}
_TEXT_SCHEMA = {"type": "string", "maxLength": sdk.MAX_TEXT}
_ONE_SOURCE = {"oneOf": [{"required": ["path"]}, {"required": ["text"]}]}

TOOLS = [
    {"name": "capri_query",
     "description": "Query a .capri file by path (preferred; saves context) or inline text; "
                    "hits=clean verified only, reported_hits separate (status REPORTED_ONLY, "
                    "no_verified_rules), other matches in unverified_hits with warnings; "
                    "abstains unless a clean verified/reported record matches anywhere "
                    "(not just the shown slice); total/totals/truncated + validation "
                    "warnings/errors included",
     "annotations": _ANNOTATIONS,
     "inputSchema": {"type": "object",
                     "properties": {"path": _PATH_SCHEMA,
                                    "text": _TEXT_SCHEMA,
                                    "q": {"type": "string", "minLength": 1,
                                          "maxLength": 10000}},
                     "required": ["q"], "additionalProperties": False,
                     **_ONE_SOURCE}},
    {"name": "capri_validate",
     "description": "Validate a .capri file by path or inline text",
     "annotations": _ANNOTATIONS,
     "inputSchema": {"type": "object",
                     "properties": {"path": _PATH_SCHEMA, "text": _TEXT_SCHEMA},
                     "required": [], "additionalProperties": False,
                     **_ONE_SOURCE}},
    {"name": "capri_get",
     "description": "Get one record by id from a .capri file by path or inline "
                    "text; NOT_FOUND (abstain) when absent; status OK only for a "
                    "clean current record (EXPIRED/FAILED/INVALID/SUPERSEDED/"
                    "UNTRUSTED abstain), warnings/errors surface validation "
                    "findings, total/truncated report duplicate ids",
     "annotations": _ANNOTATIONS,
     "inputSchema": {"type": "object",
                     "properties": {"path": _PATH_SCHEMA,
                                    "text": _TEXT_SCHEMA,
                                    "id": {"type": "string", "minLength": 1,
                                           "maxLength": 128}},
                     "required": ["id"], "additionalProperties": False,
                     **_ONE_SOURCE}},
    {"name": "capri_propose",
     "description": "Propose a record (never writes); evidence is always unverified",
     "annotations": _ANNOTATIONS,
     "inputSchema": {"type": "object",
                     "properties": {"kind": {"type": "string", "enum": _KIND_ENUM},
                                    "body": {"type": "string", "minLength": 1,
                                             "maxLength": sdk.MAX_LINE}},
                     "required": ["kind", "body"],
                     "additionalProperties": False}},
]

# JSON-RPC 2.0 error codes
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603

SUPPORTED_PROTOCOLS = ("2025-06-18", "2025-03-26", "2024-11-05")
_ALLOWED_ARGS = {"capri_query": {"path", "text", "q"},
                 "capri_validate": {"path", "text"},
                 "capri_get": {"path", "text", "id"},
                 "capri_propose": {"kind", "body"}}
# Bounded cache of decoded file text keyed by (dev, ino, mtime_ns,
# ctime_ns, size) of the opened fd. The key alone is NOT trusted:
# ctime is creation time on Windows (never changes on rewrite) and
# timestamp granularity is coarse on some filesystems / older Python
# (3.9 CI), so a same-size rewrite with restored mtime can collide
# with the old key. Every hit is therefore hash-verified against the
# bytes just read; a digest mismatch is a miss and the fresh bytes
# win. Values are (text, byte_len, sha256_hex) so the cache is
# byte-bounded as well as count-bounded; an entry larger than the
# byte bound is never cached.
_CACHE_MAX = 32
_CACHE_MAX_BYTES = 8 * 1024 * 1024
_cache = OrderedDict()
# Records shown per query bucket; abstention/totals use the full match
# set, this only bounds the slice returned to the caller.
_DISPLAY_TOP = 3
# Validation findings shown in query/get (full count in *_total).
_WARNINGS_MAX = 100
_SURROGATE = re.compile(r"[\ud800-\udfff]")


def _cache_bytes():
    total = 0
    for v in _cache.values():
        if isinstance(v, tuple) and len(v) >= 2 and isinstance(v[1], int):
            total += v[1]
        elif isinstance(v, str):  # tolerate a plain-text entry
            total += len(v.encode("utf-8", "surrogatepass"))
    return total


def _has_surrogate(s):
    return isinstance(s, str) and bool(_SURROGATE.search(s))


def _reject_surrogates(obj, what="input"):
    """Fail closed on lone surrogates anywhere in obj (iterative, so
    nesting cannot recurse; container ids guard against cycles)."""
    stack, seen = [obj], set()
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            if _SURROGATE.search(cur):
                raise ValueError(f"{what} contains lone surrogates")
        elif isinstance(cur, (dict, list, tuple)):
            if id(cur) in seen:
                continue
            seen.add(id(cur))
            stack.extend(cur.keys() if isinstance(cur, dict) else cur)
            if isinstance(cur, dict):
                stack.extend(cur.values())


def _reject_constant(name):
    raise ValueError(f"non-standard JSON constant: {name}")


def _no_dup_keys(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"duplicate JSON key: {k}")
        obj[k] = v
    return obj


def _loads(line):
    req = json.loads(line, parse_constant=_reject_constant,
                     object_pairs_hook=_no_dup_keys)
    # "\ud800" is legal JSON text but not a legal Unicode string: it
    # cannot be encoded back to UTF-8, so reject the whole request
    # (id included) instead of echoing it and crashing on output.
    _reject_surrogates(req, "request")
    return req


def _dumps(obj):
    out = json.dumps(obj, ensure_ascii=False, allow_nan=False,
                     separators=(",", ":"))
    if _SURROGATE.search(out):  # fail closed, never emit unencodable text
        raise ValueError("output contains lone surrogates")
    return out


def _load(a):
    """Exactly one of path (.capri regular file, workspace-scoped) / text."""
    has_path, has_text = "path" in a, "text" in a
    if has_path == has_text:
        raise ValueError("exactly one of path or text required")
    if has_text:
        if not isinstance(a["text"], str):
            raise ValueError("text must be a string")
        if len(a["text"]) > sdk.MAX_TEXT:
            raise ValueError("text too large")
        return a["text"]
    path = a["path"]
    if not isinstance(path, str) or not path or len(path) > 4096:
        raise ValueError("path must be a non-empty string")
    if not path.lower().endswith(".capri"):
        raise ValueError("path must be a .capri file")
    root = Path(os.environ.get("CAPRI_MCP_ROOT", os.getcwd())).resolve()
    fd = _open_under_root(root, path)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("path is not a regular file")
        if st.st_size > sdk.MAX_TEXT:
            raise ValueError("file too large")
        # ctime in the key helps on POSIX (utime cannot restore it),
        # but it is creation time on Windows and coarse-grained on
        # some filesystems, so the hit below is hash-verified.
        key = (st.st_dev, st.st_ino, st.st_mtime_ns, st.st_ctime_ns,
               st.st_size)
        hit = _cache.get(key)
        chunks, total = [], 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > sdk.MAX_TEXT:
                raise ValueError("file too large")
            chunks.append(chunk)
        st2 = os.fstat(fd)
        if (st2.st_dev, st2.st_ino, st2.st_mtime_ns, st2.st_ctime_ns,
                st2.st_size) != key or total != st.st_size:
            # Never serve or cache a torn snapshot of a file that changed
            # mid-read; caller retries against the new version.
            raise ValueError("file changed during read; retry")
    except OSError:
        raise ValueError("cannot read path") from None
    finally:
        os.close(fd)
    data = b"".join(chunks)
    digest = hashlib.sha256(data).hexdigest()
    if (isinstance(hit, tuple) and len(hit) >= 3
            and hit[1] == len(data) and hit[2] == digest):
        _cache.move_to_end(key)
        return hit[0]
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("file is not valid UTF-8") from None
    if len(data) <= _CACHE_MAX_BYTES:  # oversize: serve, never cache
        _cache[key] = (text, len(data), digest)
        _cache.move_to_end(key)
        while len(_cache) > _CACHE_MAX or _cache_bytes() > _CACHE_MAX_BYTES:
            _cache.popitem(last=False)
    return text


def _open_under_root(root, path):
    """Open path under root with no symlink race: walk component by
    component with dir_fd + O_NOFOLLOW, so neither the final file nor
    any intermediate directory can be swapped for a symlink escaping
    the root between a check and the open (there is no check-then-open
    gap: the walk itself is the check)."""
    p = Path(path)
    if p.is_absolute():
        try:
            rel = p.relative_to(root)
        except ValueError:
            try:  # e.g. /tmp vs /private/tmp prefix alias
                rel = p.resolve().relative_to(root)
            except ValueError:
                raise ValueError("path outside workspace root") from None
    else:
        rel = p
    parts = [x for x in rel.parts if x not in ("", ".")]
    if not parts or any(x == ".." for x in parts):
        raise ValueError("path outside workspace root")
    if os.name != "posix" or not hasattr(os, "O_NOFOLLOW"):
        # Windows has no dir_fd/O_NOFOLLOW walk. Resolve containment,
        # refuse any symlink/reparse component, then verify the opened
        # file is the same inode that was checked (swap detection).
        try:
            cur = Path(root)
            for part in parts:
                cur = cur / part
                if cur.is_symlink():
                    raise ValueError("cannot read path")
            target = cur.resolve()
            target.relative_to(Path(root).resolve())
            before = target.stat()
            if not stat.S_ISREG(before.st_mode):
                raise ValueError("cannot read path")
            fd = os.open(target, os.O_RDONLY |
                         getattr(os, "O_BINARY", 0))
            try:
                after = os.fstat(fd)
                if (after.st_dev, after.st_ino) != (before.st_dev,
                                                    before.st_ino):
                    raise ValueError("cannot read path")
            except BaseException:
                os.close(fd)
                raise
            return fd
        except ValueError:
            raise
        except OSError:
            raise ValueError("cannot read path") from None
    nofollow = os.O_NOFOLLOW
    nonblock = getattr(os, "O_NONBLOCK", 0)
    try:
        cur = os.open(root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    except OSError:
        raise ValueError("cannot read path") from None
    try:
        for part in parts[:-1]:
            nxt = os.open(part, os.O_RDONLY | nofollow | nonblock |
                          getattr(os, "O_DIRECTORY", 0), dir_fd=cur)
            os.close(cur)
            cur = nxt
        return os.open(parts[-1], os.O_RDONLY | nofollow | nonblock,
                       dir_fd=cur)
    except OSError:
        raise ValueError("cannot read path") from None
    finally:
        os.close(cur)

_KINDS = set(getattr(sdk, "KINDS", set("rgstpfdq")))
_EV = set(getattr(sdk, "EV", {"verified", "reported", "inferred",
                              "unverified", "waived", "failed"}))
_TRUST = {"system", "repo", "user", "external"}
_TIERS = {"hot", "warm", "cold", "L1", "L2", "L3", "L4"}
_META_RE = re.compile(
    r"^(ev|exp|src|conf|trust|scope|sup|supersedes|rev|review|tier|cost)"
    r"=(\S+)$")
_REC_RE = re.compile(r"^@(\S+)\s+([a-z])\s+(.*)$")
_TRIG_RE = re.compile(r"^!([\w\-,\u0300-\u036f]+|-)$")
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]*$")
_REF_RE = re.compile(r"^\^\d+$")
_META_ALIAS = {"sup": "supersedes", "review": "rev"}
# Flags that keep a record out of the clean verified/reported buckets:
# it is still shown (labelled, in unverified_hits / get warnings), but
# never served clean. Prefix match, so duplicate-meta:ev etc. count.
_DISQUALIFYING = ("duplicate-id", "duplicate-meta", "bad-", "empty-body",
                  "untrusted-policy", "trust:external",
                  "unauthorized-supersedes", "expired:", "evidence:failed")


def _valid_date(s):
    fn = getattr(sdk, "_valid_date", None)
    if fn is not None:
        try:
            return bool(fn(s))
        except Exception:
            pass
    if not isinstance(s, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", s):
        return False
    try:
        date.fromisoformat(s)
        return True
    except ValueError:
        return False


def _conf_ok(v):
    """Float conf/trust-numeric value in 0..1, else None."""
    fn = getattr(sdk, "_conf_value", None)
    if fn is not None:
        try:
            return fn(v)
        except Exception:
            pass
    if isinstance(v, bool):
        return None
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    return f if math.isfinite(f) and 0 <= f <= 1 else None


def _raw_scan(text):
    """(header ev/trust tokens, [(explicit meta keys, duplicate keys)])
    with one row per record line, aligned with sdk.parse() order.
    Explicit-vs-inherited is the only way to tell a record's own ev=
    from a header default mass-applied to it."""
    header, rows = {}, []
    verb = verb_done = header_seen = False
    body = text[1:] if text.startswith("\ufeff") else text
    for raw in body.split("\n"):
        if verb:
            if raw in ("===end===", "===end===\r"):
                verb, verb_done = False, True
            continue
        if raw in ("===verbatim===", "===verbatim===\r"):
            verb = True
            continue
        ln = raw[:-1] if raw.endswith("\r") else raw
        if re.match(r"^#capri/1(?=\s|$)", ln):
            if rows or verb_done or header_seen:
                continue  # misplaced/duplicate header: core ignores it
            header_seen = True
            for tok in ln.split()[1:]:
                if "=" in tok:
                    k, v = tok.split("=", 1)
                    if k in ("ev", "trust") and k not in header:
                        header[k] = v
            continue
        if not ln.strip() or ln.startswith("#"):
            continue
        m = _REC_RE.match(ln)
        if not m:
            continue
        explicit, dups, seen, seen_raw = set(), [], set(), set()
        for tok in m.group(3).split():  # leading meta tokens only
            mm = _META_RE.match(tok)
            if mm:
                raw_k, v = mm.group(1), mm.group(2)
                k = _META_ALIAS.get(raw_k, raw_k)
                if k == "trust" and _conf_ok(v) is not None:
                    k = "conf"  # trust=<0..1> is the conf alias
                if k in seen or raw_k in seen_raw:
                    dups.append(k)
                else:
                    seen.add(k)
                    seen_raw.add(raw_k)
                    explicit.add(k)
            elif _TRIG_RE.match(tok):
                if "!" in seen:
                    dups.append("!")
                else:
                    seen.add("!")
                    explicit.add("!")
            else:
                break  # body starts; never scan it for metadata
        rows.append((explicit, dups))
    return header, rows


def _dedup(items):
    return list(dict.fromkeys(items))


def _analyze(text):
    """Parse + validate + per-record flags. Header ev/trust defaults are
    stripped from records that did not set them explicitly (guard: core
    may already reject header ev/trust, then this is a no-op and the
    validate error is surfaced instead)."""
    recs = sdk.parse(text)
    try:
        errors = [str(e) for e in sdk.validate(text)]
    except Exception:
        errors = ["validation unavailable"]
    header, rows = _raw_scan(text)
    aligned = len(rows) == len(recs)
    flags = [[] for _ in recs]

    def flag(i, f):
        if f not in flags[i]:
            flags[i].append(f)

    extra = []
    if aligned and header:
        for i, r in enumerate(recs):
            explicit = rows[i][0]
            hev = header.get("ev")
            if hev in _EV and hev != "unverified" \
                    and "ev" not in explicit and r.get("ev") == hev:
                r["ev"] = "unverified"
                flag(i, "header-ev-ignored")
            htrust = header.get("trust")
            if htrust in _TRUST and "trust" not in explicit \
                    and r.get("trust") == htrust:
                del r["trust"]
                flag(i, "header-trust-ignored")
            elif htrust is not None and _conf_ok(htrust) is not None \
                    and "conf" not in explicit and "trust" not in explicit \
                    and r.get("conf") == _conf_ok(htrust):
                del r["conf"]
                flag(i, "header-trust-ignored")
        if any(f.startswith("header-") for fl in flags for f in fl):
            extra.append("header ev/trust defaults ignored "
                         "(per-record only)")
    if aligned:
        for i, (_explicit, dups) in enumerate(rows):
            for d in dups:
                flag(i, f"duplicate-meta:{d}")
    # Belt: any duplicate-meta validate reports that the scan missed
    # (or could not align) still flags every record with that id.
    for e in errors:
        m = re.match(r"^duplicate meta (\S+) @(\S+)$", e)
        if m:
            for i, r in enumerate(recs):
                if r["id"] == m.group(2):
                    flag(i, f"duplicate-meta:{m.group(1)}")
    counts = Counter(r["id"] for r in recs)
    superseded_auth = set()
    fn = getattr(sdk, "_superseded_ids", None)
    if fn is not None:
        try:
            superseded_auth = set(fn(recs))
        except Exception:
            superseded_auth = set()
    can_sup = getattr(sdk, "_can_supersede", None)
    by_id = {}
    for r in recs:
        by_id.setdefault(r["id"], r)
    claimers = {}  # superseded id -> indices claiming to supersede it
    for i, r in enumerate(recs):
        for t in str(r.get("supersedes", "")).split(","):
            if t:
                claimers.setdefault(t, []).append(i)
    today = date.today().isoformat()
    for i, r in enumerate(recs):
        ev = r.get("ev") or "unverified"
        if "ev" in r and r["ev"] not in _EV:
            flag(i, "bad-evidence")
        elif ev in ("unverified", "inferred", "waived", "failed"):
            flag(i, f"evidence:{ev}")
        if counts[r["id"]] > 1:
            flag(i, "duplicate-id")
        if not _ID_RE.match(str(r["id"])):
            flag(i, "bad-id")
        if r.get("kind") not in _KINDS:
            flag(i, "bad-kind")
        if "trust" in r:
            if r["trust"] not in _TRUST:
                flag(i, "bad-trust")
            elif r["trust"] == "external":
                flag(i, "trust:external")
                if r.get("kind") in ("g", "r"):
                    flag(i, "untrusted-policy")
        if "conf" in r and _conf_ok(r["conf"]) is None:
            flag(i, "bad-conf")
        if "tier" in r and r["tier"] not in _TIERS:
            flag(i, "bad-tier")
        if "exp" in r:
            if not _valid_date(r["exp"]):
                flag(i, "bad-expiry")
            elif r["exp"] < today:
                flag(i, f"expired:{r['exp']}")
        if "rev" in r and not _valid_date(r["rev"]):
            flag(i, "bad-review-date")
        body = r.get("body") or ""
        if not body:
            flag(i, "empty-body")
        elif _REF_RE.match(body):
            flag(i, "bad-ref")
        if any(j != i for j in claimers.get(r["id"], ())):
            flag(i, "superseded")
        if r.get("supersedes"):
            for t in str(r["supersedes"]).split(","):
                tgt = by_id.get(t)
                if not t or t == r["id"] or tgt is None:
                    flag(i, "bad-supersedes")
                elif can_sup is not None:
                    try:
                        if not can_sup(r, tgt):
                            flag(i, "unauthorized-supersedes")
                    except Exception:
                        pass
    return {"recs": recs, "flags": flags, "errors": errors,
            "warnings": _dedup(errors + extra),
            "superseded_auth": superseded_auth}


def _bucket(r, flags_i):
    if any(f.startswith(_DISQUALIFYING) for f in flags_i):
        return "unverified"
    if r.get("ev") == "verified":
        return "verified"
    if r.get("ev") == "reported":
        return "reported"
    return "unverified"


def _warnings(r, recs=None, flags_i=None):
    """Per-record caution flags, evidence/expiry first; state a caller
    must not mistake for a verified current rule."""
    if flags_i is None:
        flags_i = []
        ev = r.get("ev") or "unverified"
        if ev in ("unverified", "inferred", "waived", "failed"):
            flags_i.append(f"evidence:{ev}")
        exp = r.get("exp")
        if exp and _valid_date(exp) and exp < date.today().isoformat():
            flags_i.append(f"expired:{exp}")
        if recs and any(x is not r and r["id"] in
                        str(x.get("supersedes", "")).split(",")
                        for x in recs):
            flags_i.append("superseded")
        if recs and sum(1 for x in recs if x["id"] == r["id"]) > 1:
            flags_i.append("duplicate-id")
    head = [f for f in flags_i if f.startswith(("evidence:", "expired:"))
            or f in ("superseded", "duplicate-id")]
    return _dedup(head + [f for f in flags_i if f not in head])


def _fmt(r, recs=None, flags_i=None):
    out = {"id": r["id"], "kind": r["kind"], "body": r["body"],
           "ev": r.get("ev") or "unverified",
           "warnings": _warnings(r, recs, flags_i)}
    if "trust" in r:
        out["trust"] = r["trust"]
    if "conf" in r:
        out["conf"] = r["conf"]
    try:  # evidence-capped confidence, so conf=0.99 unverified is not 0.99
        conf = sdk.confidence(r)
        if flags_i and any(f.startswith(_DISQUALIFYING) for f in flags_i):
            conf = min(conf, 0.4)  # not clean: never confidence 1.0
        out["confidence"] = conf
    except Exception:
        pass
    if "tier" in r:
        out["tier"] = r["tier"]
    for k in ("triggers", "neg", "exp", "rev", "src", "scope",
              "supersedes", "cost"):
        if r.get(k):
            out[k] = r[k]
    return out


def _surface(analysis, extra_warnings=()):
    """Capped validation warnings/errors + full counts for query/get."""
    warnings = _dedup(list(extra_warnings) + analysis["warnings"])
    errors = analysis["errors"]
    return {"warnings": warnings[:_WARNINGS_MAX],
            "warnings_total": len(warnings),
            "errors": errors[:_WARNINGS_MAX],
            "errors_total": len(errors)}


def _copies(analysis, indices):
    """Record copies for subset/chunk queries: supersedes stripped
    (global authorized-superseded already excluded, so a subset query
    cannot retire -- or un-retire -- anyone) and index-tagged."""
    recs, auth = analysis["recs"], analysis["superseded_auth"]
    out = []
    for i in indices:
        if recs[i]["id"] in auth:
            continue
        c = dict(recs[i])
        c.pop("supersedes", None)
        c["_mcp_idx"] = i
        out.append(c)
    return out


def _accounting(payload, body_chars):
    """Delivered-size accounting for an MCP payload: JSON chars as sent
    (compact separators, as _dumps emits), body chars for comparison,
    and a ceil(chars/4) token estimate -- an estimate, not a tokenizer.
    The accounting object itself is excluded (self-reference)."""
    chars = len(_dumps(payload))
    return {"payload_chars": chars, "body_chars": body_chars,
            "est_tokens": sdk.est_tokens(chars),
            "estimate": "ceil(chars/4), not a tokenizer",
            "excludes": "this accounting object and JSON-RPC envelope"}


def _query_result(text, q):
    analysis = _analyze(text)
    recs, flags = analysis["recs"], analysis["flags"]
    cap = max(1, int(getattr(sdk, "MAX_TOP", 1000) or 1000))
    # Search wider than the display slice: abstention must not flip
    # just because unverified hits crowded the top-_DISPLAY_TOP.
    hits_all = sdk.query(recs, q, top=cap, evidence_tier=False,
                         min_score_frac=0)
    by_obj = {id(r): i for i, r in enumerate(recs)}
    by_key = {}
    for i, r in enumerate(recs):
        by_key.setdefault((r["id"], r.get("kind"), r.get("body")),
                          []).append(i)
    buckets = {"verified": [], "reported": [], "unverified": []}
    for h in hits_all:
        i = by_obj.get(id(h))
        if i is None:  # core copied the record: match on identity fields
            queue = by_key.get((h.get("id"), h.get("kind"),
                                h.get("body")), [])
            i = queue.pop(0) if queue else None
        if i is None:
            continue
        b = _bucket(recs[i], flags[i])
        if i not in buckets[b]:
            buckets[b].append(i)
    if len(hits_all) < cap:
        totals = {b: len(v) for b, v in buckets.items()}
    else:
        # Possibly truncated at the core cap: count exactly by chunking
        # (each chunk query returns all its matches), then rescue any
        # bucket whose display slice is short -- a verified record past
        # the cap must still clear abstention and be shown.
        totals = {b: 0 for b in buckets}
        copies = _copies(analysis, range(len(recs)))
        for s in range(0, len(copies), cap):
            for h in sdk.query(copies[s:s + cap], q, top=cap,
                               evidence_tier=False, min_score_frac=0):
                totals[_bucket(recs[h["_mcp_idx"]],
                               flags[h["_mcp_idx"]])] += 1
        for b in buckets:
            if totals[b] > len(buckets[b]) \
                    and len(buckets[b]) < _DISPLAY_TOP:
                subset = _copies(analysis,
                                 [i for i in range(len(recs))
                                  if _bucket(recs[i], flags[i]) == b])
                for h in sdk.query(subset, q, evidence_tier=False,
                                   min_score_frac=0,
                                   top=_DISPLAY_TOP + len(buckets[b])):
                    i = h["_mcp_idx"]
                    if i not in buckets[b]:
                        buckets[b].append(i)
                    if len(buckets[b]) >= _DISPLAY_TOP:
                        break
    shown = {b: v[:_DISPLAY_TOP] for b, v in buckets.items()}
    total = sum(totals.values())
    truncated = any(totals[b] > len(shown[b]) for b in buckets)
    extra_warnings = []
    if totals["verified"]:
        abstain, no_verified, status = False, False, "OK"
    elif totals["reported"]:
        # Reported clears abstention but is not verified: say so.
        abstain, no_verified, status = False, True, "REPORTED_ONLY"
    elif total:
        abstain, no_verified, status = True, True, "NO_VERIFIED_RULES"
    else:
        # Only expired/failed/superseded/external-gate/bad-evidence
        # matches still mean "no current verified rule", not "nothing
        # there". Probe copies with the fail-closed filters neutralised
        # (trust stripped, bad ev downgraded); probe hits are never
        # served, they only choose the status.
        probe_recs = []
        for r in recs:
            c = dict(r)
            c.pop("trust", None)
            if c.get("ev") is not None and c["ev"] not in _EV:
                c["ev"] = "unverified"
            probe_recs.append(c)
        try:
            probe = sdk.query(probe_recs, q, top=1, include_expired=True,
                              include_failed=True, include_superseded=True)
        except TypeError:
            probe = sdk.query(probe_recs, q, top=1)
        abstain, no_verified = True, True
        status = "NO_VERIFIED_RULES" if probe else "NO_MATCH"
        if probe:  # say why the match was not served (validate alone
            # does not flag e.g. ev=failed)
            i = {id(c): n for n, c in enumerate(probe_recs)}.get(
                id(probe[0]))
            if i is not None and flags[i]:
                extra_warnings.append(
                    f"matching record @{recs[i]['id']} not served "
                    f"clean: {', '.join(flags[i])}")
    fmt = lambda idxs: [_fmt(recs[i], recs, flags[i]) for i in idxs]
    hits = {"hits": fmt(shown["verified"]),
            "reported_hits": fmt(shown["reported"]),
            "unverified_hits": fmt(shown["unverified"])}
    shown_recs = [recs[i] for b in shown.values() for i in b]
    return {"abstain": abstain, "no_verified_rules": no_verified,
            "status": status, **hits,
            "total": total, "totals": totals, "truncated": truncated,
            "delivered": _accounting(
                hits, sum(len(r["body"]) for r in shown_recs)),
            **_surface(analysis, extra_warnings)}


def _get_result(text, rid):
    analysis = _analyze(text)
    recs, flags = analysis["recs"], analysis["flags"]
    found = [i for i, r in enumerate(recs) if r["id"] == rid]
    if not found:
        return {"found": False, "abstain": True, "status": "NOT_FOUND",
                "record": None, "total": 0, "truncated": False,
                **_surface(analysis)}
    i, r, fl = found[0], recs[found[0]], flags[found[0]]
    rec = _fmt(r, recs, fl)
    invalid = any(f.startswith(("duplicate-id", "duplicate-meta", "bad-",
                                 "empty-body", "untrusted-policy",
                                 "unauthorized-supersedes")) for f in fl)
    if r.get("ev") == "failed":
        status = "FAILED"
    elif any(f.startswith("expired:") for f in fl):
        status = "EXPIRED"
    elif invalid:
        status = "INVALID"
    elif r.get("trust") == "external":
        status = "UNTRUSTED"
    elif r["id"] in analysis["superseded_auth"]:
        status = "SUPERSEDED"
    else:
        status = "OK"
    return {"found": True, "abstain": status != "OK", "status": status,
            "record": rec, "total": len(found),
            "truncated": len(found) > 1,
            "delivered": _accounting(rec, len(r["body"])),
            **_surface(analysis, rec["warnings"])}


def call(name, a):
    if not isinstance(name, str) or name not in _ALLOWED_ARGS:
        # Never echo a non-string / surrogate-bearing name back.
        raise ValueError("unknown tool" if _has_surrogate(name)
                         or not isinstance(name, str)
                         else f"unknown tool: {name}")
    if not isinstance(a, dict):
        raise ValueError("arguments must be an object")
    _reject_surrogates(a, "arguments")
    extra = set(a) - _ALLOWED_ARGS[name]
    if extra:
        raise ValueError(f"unknown argument(s): {', '.join(sorted(extra))}")
    if name == "capri_query":
        if not isinstance(a.get("q"), str) or not a["q"].strip():
            raise ValueError("q must be a non-empty string")
        if len(a["q"]) > 10000:
            raise ValueError("q too large")
        return _query_result(_load(a), a["q"])
    if name == "capri_validate":
        text = _load(a)
        errors = sdk.validate(text)
        try:  # warnings = lint findings that are not errors
            warnings = [w for w in sdk.lint(text) if w not in errors]
        except Exception:
            warnings = []
        return {"errors": errors, "warnings": warnings}
    if name == "capri_get":
        rid = a.get("id")
        if isinstance(rid, bool) or not isinstance(rid, (str, int)) \
                or not str(rid).strip() or len(str(rid)) > 128:
            raise ValueError("id must be a non-empty string")
        return _get_result(_load(a), str(rid))
    # capri_propose
    if not isinstance(a.get("body"), str) or not isinstance(a.get("kind"), str):
        raise ValueError("kind and body must be strings")
    body = " ".join(a["body"].split())
    kind = a["kind"]
    if kind not in sdk.KINDS:
        raise ValueError(f"bad kind: {kind}")
    if not body:
        raise ValueError("body must be non-empty")
    proposal = f"@new {kind} ev=unverified {sdk._escape_body(body)}"
    if len(proposal) > sdk.MAX_LINE:
        raise ValueError("proposal exceeds MAX_LINE")
    return {"proposal": proposal, "written": False}


def _error(req_id, code, message):
    # Messages/ids must always be UTF-8 encodable: strip surrogates
    # rather than echoing them into an output that cannot be printed.
    if _has_surrogate(req_id):
        req_id = None
    message = _SURROGATE.sub("\ufffd", str(message))
    return {"jsonrpc": "2.0", "id": req_id,
            "error": {"code": code, "message": message}}


def _valid_id(req_id):
    if req_id is None:
        return True
    if isinstance(req_id, str):
        return not _has_surrogate(req_id)
    if isinstance(req_id, bool):
        return False
    if isinstance(req_id, int):
        return abs(req_id) <= 2 ** 53
    if isinstance(req_id, float):  # integral + finite only; NaN never echoes
        return math.isfinite(req_id) and req_id.is_integer() \
            and abs(req_id) <= 2 ** 53
    return False


def _params(req):
    params = req.get("params", {})
    if not isinstance(params, dict):
        raise ValueError("params must be an object")
    return params


def handle(line):
    """One input line -> one response dict (or None for notifications)."""
    try:
        req = _loads(line)
    except RecursionError:
        return _error(None, PARSE_ERROR, "JSON nested too deeply")
    except (ValueError, TypeError) as e:
        return _error(None, PARSE_ERROR, f"parse error: {e}")
    if not isinstance(req, dict):
        return _error(None, INVALID_REQUEST, "request must be an object")
    method = req.get("method")
    req_id = req.get("id")
    if "id" in req and not _valid_id(req_id):
        return _error(None, INVALID_REQUEST,
                      "id must be a string, finite integral number, or null")
    if req.get("jsonrpc") != "2.0":  # required, exact: no 1.0/missing
        return _error(req_id if "id" in req else None, INVALID_REQUEST,
                      "jsonrpc must be 2.0")
    if "id" not in req:  # JSON-RPC notification: never respond
        if isinstance(method, str):
            return None
        return _error(None, INVALID_REQUEST, "method must be a string")
    if not isinstance(method, str):
        return _error(req_id, INVALID_REQUEST, "method must be a string")
    try:
        if method == "tools/list":
            _params(req)
            out = {"tools": TOOLS}
        elif method == "tools/call":
            params = _params(req)
            name = params.get("name")
            if not isinstance(name, str) or name not in _ALLOWED_ARGS:
                return _error(req_id, METHOD_NOT_FOUND,
                              f"unknown tool: {name!r}"[:200])
            arguments = params.get("arguments", {})
            if not isinstance(arguments, dict):
                return _error(req_id, INVALID_PARAMS,
                              "arguments must be an object")
            result = call(name, arguments)
            out = {"content": [{"type": "text", "text": _dumps(result)}],
                   "structuredContent": result, "isError": False}
        elif method == "ping":
            _params(req)
            out = {}
        elif method == "initialize":
            params = _params(req)
            pv = params.get("protocolVersion", SUPPORTED_PROTOCOLS[0])
            if not isinstance(pv, str):
                return _error(req_id, INVALID_PARAMS,
                              "protocolVersion must be a string")
            for key in ("capabilities", "clientInfo"):
                if key in params and not isinstance(params[key], dict):
                    return _error(req_id, INVALID_PARAMS,
                                  f"{key} must be an object")
            ci = params.get("clientInfo") or {}
            for key in ("name", "version"):
                if key in ci and not isinstance(ci[key], str):
                    return _error(req_id, INVALID_PARAMS,
                                  f"clientInfo.{key} must be a string")
            # Negotiate: echo a supported version, else offer our newest
            # (never echo an arbitrary/unknown version back as agreed).
            agreed = pv if pv in SUPPORTED_PROTOCOLS else SUPPORTED_PROTOCOLS[0]
            out = {"protocolVersion": agreed,
                   "capabilities": {"tools": {"listChanged": False}},
                   "serverInfo": {"name": "capri", "version": SERVER_VERSION}}
        else:
            return _error(req_id, METHOD_NOT_FOUND,
                          f"unknown method: {method}"[:200])
    except KeyError as e:
        return _error(req_id, INVALID_PARAMS, f"missing argument: {e}")
    except (ValueError, TypeError) as e:
        return _error(req_id, INVALID_PARAMS, str(e))
    except RecursionError:
        return _error(req_id, INVALID_PARAMS, "arguments nested too deeply")
    except Exception:  # server must survive; never leak internals/paths
        return _error(req_id, INTERNAL_ERROR, "internal error")
    return {"jsonrpc": "2.0", "id": req_id, "result": out}


def selftest():
    assert call("capri_query",
                {"text": "@1 f Alpha beta gamma\n", "q": "zzzqqq"})["abstain"]
    assert not call("capri_query",
                    {"text": "@1 f ev=verified Alpha beta gamma\n",
                     "q": "alpha"})["abstain"]
    # unverified-only hit abstains, hit still shown with its evidence
    r = call("capri_query", {"text": "@1 f Alpha beta gamma\n", "q": "alpha"})
    assert r["abstain"] and r["status"] == "NO_VERIFIED_RULES"
    assert r["unverified_hits"][0]["ev"] == "unverified" and r["hits"] == []
    assert call("capri_propose", {"kind": "f", "body": "x\ny"})["written"] is False
    r = handle("{not json")
    assert r["error"]["code"] == PARSE_ERROR and r["id"] is None
    r = handle('{"jsonrpc":"2.0","id":NaN,"method":"ping"}')
    assert r["error"]["code"] == PARSE_ERROR
    r = handle('{"jsonrpc":"2.0","id":1,"id":2,"method":"ping"}')
    assert r["error"]["code"] == PARSE_ERROR
    r = handle(json.dumps({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                           "params": {"name": "nope", "arguments": {}}}))
    assert r["error"]["code"] == METHOD_NOT_FOUND and r["id"] == 7
    assert handle(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "bogus"}))["error"]["code"] == METHOD_NOT_FOUND
    r = handle(json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                           "params": {"name": "capri_query", "arguments": {}}}))
    assert r["error"]["code"] == INVALID_PARAMS and r["id"] == 2
    assert handle("[1,2]")["error"]["code"] == INVALID_REQUEST
    r = handle(json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}))
    assert len(r["result"]["tools"]) == 4
    assert all(t["annotations"]["readOnlyHint"] for t in r["result"]["tools"])
    assert handle(json.dumps({"jsonrpc": "2.0",
                              "method": "notifications/initialized"})) is None
    assert handle(json.dumps({"jsonrpc": "2.0", "id": 4, "method": "capri_query",
                              "params": {}}))["error"]["code"] == METHOD_NOT_FOUND
    r = handle(json.dumps({"jsonrpc": "2.0", "id": 5, "method": "tools/call",
                           "params": {"name": "capri_propose",
                                      "arguments": {"kind": "x", "body": "hi"}}}))
    assert r["error"]["code"] == INVALID_PARAMS
    r = handle(json.dumps({"jsonrpc": "2.0", "id": 6, "method": "initialize", "params": []}))
    assert r["error"]["code"] == INVALID_PARAMS
    assert handle('{"id": 8, "method": "ping"}')["error"]["code"] == INVALID_REQUEST
    assert handle('{"jsonrpc": "1.0", "id": 8, "method": "ping"}')["error"]["code"] == INVALID_REQUEST
    r = call("capri_get", {"text": "@7 f ev=verified Alpha\n", "id": "7"})
    assert r["found"] and r["record"]["body"] == "Alpha"
    assert call("capri_get", {"text": "@7 f Alpha\n", "id": "9"})["status"] == "NOT_FOUND"
    # reported is its own bucket, never verified
    r = call("capri_query", {"text": "@1 f ev=reported Alpha beta\n",
                             "q": "alpha"})
    assert r["hits"] == [] and r["reported_hits"][0]["ev"] == "reported"
    assert r["status"] == "REPORTED_ONLY" and r["no_verified_rules"]
    assert not r["abstain"] and r["total"] == 1 and not r["truncated"]
    # verified past the display slice still clears abstention
    crowd = "".join(f"@{i} f ev=unverified !alpha alpha alpha alpha {i}\n"
                    for i in range(1, 11))
    crowd += "@99 f ev=verified alpha " + "word " * 40 + "\n"
    r = call("capri_query", {"text": crowd, "q": "alpha"})
    assert not r["abstain"] and [h["id"] for h in r["hits"]] == ["99"]
    assert r["total"] == 11 and r["truncated"]
    assert r["totals"] == {"verified": 1, "reported": 0, "unverified": 10}
    # duplicate meta / external gate / bad kind never served clean
    for text in ("@1 f ev=verified ev=unverified Alpha\n",
                 "@1 g ev=verified trust=external Alpha gate\n",
                 "@1 x ev=verified Alpha\n"):
        r = call("capri_query", {"text": text, "q": "alpha"})
        assert r["abstain"] and r["hits"] == [] and r["warnings"], text
    # header ev/trust do not mass-apply
    r = call("capri_query",
             {"text": "#capri/1 ev=verified trust=system\n@1 f Alpha\n",
              "q": "alpha"})
    assert r["abstain"] and r["hits"] == []
    assert any("header" in w for w in r["warnings"])
    # get expired/failed is found but not OK
    for text, status in (("@1 f ev=verified exp=2020-01-01 Alpha\n",
                          "EXPIRED"),
                         ("@1 f ev=failed Alpha\n", "FAILED")):
        r = call("capri_get", {"text": text, "id": "1"})
        assert r["found"] and r["abstain"] and r["status"] == status
    # trust/conf/tier surfaced, confidence evidence-capped
    r = call("capri_query",
             {"text": "@1 f ev=verified trust=repo conf=0.7 tier=warm Alpha\n",
              "q": "alpha"})
    h = r["hits"][0]
    assert (h["trust"], h["conf"], h["tier"], h["confidence"]) == \
        ("repo", 0.7, "warm", 0.7)
    # lone surrogates fail closed, never crash output
    r = handle('{"jsonrpc":"2.0","id":"\\ud800","method":"ping"}')
    assert r["error"]["code"] == PARSE_ERROR
    assert _dumps(r).encode("utf-8")
    assert _dumps({"a": 1, "b": [1, 2]}) == '{"a":1,"b":[1,2]}'
    print("mcp selftest PASS")


def main():
    if "--selftest" in sys.argv:
        selftest()
        return
    while True:
        try:
            raw = sys.stdin.buffer.readline(sdk.MAX_TEXT + 2)
        except (OSError, ValueError):
            return
        if not raw:
            return
        if len(raw) > sdk.MAX_TEXT and not raw.endswith(b"\n"):
            # oversize line: drain to newline, answer parse error, stay alive
            while raw and not raw.endswith(b"\n"):
                raw = sys.stdin.buffer.readline(sdk.MAX_TEXT + 2)
            resp = _error(None, PARSE_ERROR, "line too large")
        else:
            try:
                line = raw.decode("utf-8")
            except UnicodeDecodeError:
                resp = _error(None, PARSE_ERROR, "line is not valid UTF-8")
            else:
                if not line.strip():
                    continue
                resp = handle(line)
        if resp is not None:
            try:
                line_out = _dumps(resp)
            except ValueError:  # unencodable output: fail closed, stay alive
                line_out = _dumps(_error(None, INTERNAL_ERROR,
                                         "internal error"))
            try:
                # bytes out: text stdout is cp1252 on Windows and would
                # raise/die on non-ASCII record bodies in the result
                sys.stdout.buffer.write(line_out.encode("utf-8") + b"\n")
                sys.stdout.buffer.flush()
            except (BrokenPipeError, OSError, UnicodeEncodeError):
                return


if __name__ == "__main__":
    main()
