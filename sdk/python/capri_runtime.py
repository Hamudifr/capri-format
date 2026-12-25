#!/usr/bin/env python3
"""Capri runtime (micro) — .capri/1 + budget/tiers/trust/supersedes/scope/JSONL.

MIT License, copyright (c) 2026 Hamudifr. See ../../LICENSE.
Stdlib only. No network. Telemetry sidecar stores hashes/ids only, never bodies.

Semantics mirror the core SDK (../../capri_sdk.py) where feasible: strict
header (tab ok, first/once, known fields, eol/sha), compact trigger
inheritance under a #capri/1 header, negative triggers (!email,-spam) and
query negation (-term), escaped leading body tokens, byte-exact verbatim
(\\===end=== escape, unterminated/multiple blocks are errors), duplicate
meta is an error (first wins), meta-like unknown fields stay in the body.
SDK extensions: #include, #defaults, budget tiers, cost/scope/tier fields.
Single-char terms/triggers match (stopwords excepted); matching folds
NFC + casefold + Nd digits -> ASCII, mirroring ../ts; numeric grammar
(conf/cost/date/ref) is ASCII digits only, as in TS. Scope is a glob
(`*`/`?` within a segment, `**` across segments, concrete scope = prefix,
parent + global records visible under a descendant query);
default cost = 24 + body length in Unicode code points (not bytes).
"""
from __future__ import annotations
import hashlib, json, math, re, time, unicodedata
from collections import Counter, deque
from dataclasses import dataclass, field, asdict
from datetime import date
from pathlib import Path

KINDS = set("rgstpfdq")
EVIDENCE = {"verified": 1.0, "reported": 0.8, "inferred": 0.6,
            "unverified": 0.4, "waived": 0.2, "failed": 0.0}
TIERS = {"hot": 0, "warm": 1, "cold": 2}
BUDGET_TIERS = {"tiny": 500, "small": 2000, "medium": 8000, "large": 32000}
MAX_BYTES, MAX_TEXT, MAX_LINE = 5_000_000, 10_000_000, 100_000
MAX_RECORDS, MAX_INCLUDE_DEPTH = 100_000, 8
TRUST_TIERS = {"system", "repo", "user", "external"}
_SECRET = re.compile(r"(AKIA[0-9A-Z]{16}|-----BEGIN|ghp_[A-Za-z0-9]{20,}|"
                     r"(?i:api[_-]?key|secret|password|token)\s*[:=]\s*\S+)")
_TOKEN = re.compile(r"[^\W_]+", re.UNICODE)  # single-char terms match too
_STOP = set("the a an and or of to in is are for on with without when what how this that it be as at by from der die das und oder ist im am ein eine mit für von zu den dem des".split())
_META_LIKE = {"confidence","expires","expiry","evidence","source","trigger","triggers","priority","prio","author","namespace","supersede","authority","status","sensitivity","hash","lang","valid_until","until"}
_FIELDS = {"ev", "exp", "src", "conf", "trust", "scope", "supersedes", "sup", "tier", "cost", "rev", "review"}
_TIER_ALIAS = {"L1": "hot", "L2": "warm", "L3": "warm", "L4": "cold"}
_REC = re.compile(r"^@(\S+)\s+([a-z])\s+(.*)$")
_FIELD = re.compile(r"^(ev|exp|src|conf|trust|scope|sup|supersedes|rev|review|tier|cost)=(\S+)$")
_FIELDLIKE = re.compile(r"^[a-z][a-z0-9_]*=\S+$")
_TRIG = re.compile(r"^!([\w\-äöüß,]+|-)$", re.UNICODE)
_REF = re.compile(r"^\^([0-9]+)$")  # ASCII digits only, TS parity:
_FLOAT = re.compile(r"^-?([0-9]+(\.[0-9]*)?|\.[0-9]+)([eE][+-]?[0-9]+)?$")
_INT = re.compile(r"^-?[0-9]+$")  # Python \d/float()/int() accept e.g. ٣
_SCOPE_SEG = re.compile(r"[\w.*?-]+", re.UNICODE)
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]*")
_HEADER_FIELDS = {"src", "ev", "exp", "conf", "trust", "scope", "tier", "cost", "rev"}


def _valid_date(s) -> bool:
    if not isinstance(s, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", s):
        return False
    try:
        date.fromisoformat(s)  # rejects year 0000, month 13, Feb 30, ...
        return True
    except ValueError:
        return False


# Matching fold (stored text/ids/scopes stay exact): NFC + casefold +
# Nd digits -> ASCII value. Zero-starts table shared with ../ts so both
# SDKs fold exactly the same digits (newer-Unicode Nd left exact).
_ND_ZERO = (0x30,0x660,0x6f0,0x7c0,0x966,0x9e6,0xa66,0xae6,0xb66,0xbe6,
            0xc66,0xce6,0xd66,0xde6,0xe50,0xed0,0xf20,0x1040,0x1090,0x17e0,
            0x1810,0x1946,0x19d0,0x1a80,0x1a90,0x1b50,0x1bb0,0x1c40,0x1c50,
            0xa620,0xa8d0,0xa900,0xa9d0,0xa9f0,0xaa50,0xabf0,0xff10,0x104a0,
            0x10d30,0x11066,0x110f0,0x11136,0x111d0,0x112f0,0x11450,0x114d0,
            0x11650,0x116c0,0x11730,0x118e0,0x11950,0x11c50,0x11d50,0x11da0,
            0x11f50,0x16a60,0x16ac0,0x16b50,0x1d7ce,0x1d7d8,0x1d7e2,0x1d7ec,
            0x1d7f6,0x1e140,0x1e2f0,0x1e4f0,0x1e950,0x1fbf0)
_ND_FOLD = {z + i: str(i) for z in _ND_ZERO for i in range(10)}


def _fold(s: str) -> str:
    s = unicodedata.normalize("NFC", s).casefold()
    return unicodedata.normalize("NFC", s).translate(_ND_FOLD)


def _tokens(s: str) -> list[str]:
    return [t for t in _TOKEN.findall(_fold(s)) if t not in _STOP]


def _default_cost(body: str) -> int:
    """Default cost: 24 + body length in Unicode code points.

    Code points, not UTF-8 bytes, not UTF-16 code units, not grapheme
    clusters: "café \U0001f600" is 6 code points -> cost 30 in every SDK.
    Python len(str) already counts code points; TS/Go/Rust count explicitly.
    """
    return len(body) + 24


def _valid_scope(s) -> bool:
    """Scope glob shape (core parity): `/`-joined segments of word chars,
    `.`, `-`, `*`, `?`; `**` only as a whole segment; no empty/`.`/`..`
    segment; <=200 code points, <=32 segments."""
    if not isinstance(s, str) or not s or len(s) > 200:
        return False
    segs = s.split("/")
    if len(segs) > 32:
        return False
    return all(seg and seg not in (".", "..")
               and ("**" not in seg or seg == "**")
               and _SCOPE_SEG.fullmatch(seg) for seg in segs)


def _seg_match(pat: str, seg: str) -> bool:
    """`*` = any run, `?` = one code point, within one segment. DP, O(n*m)."""
    dp = [True] + [False] * len(seg)
    for pc in pat:
        ndp = [dp[0] and pc == "*"]
        for j, sc in enumerate(seg, 1):
            ndp.append(dp[j] if pc == "*" else
                       dp[j - 1] and (pc == "?" or pc == sc))
            if pc == "*":
                ndp[j] = ndp[j] or ndp[j - 1]
        dp = ndp
    return dp[-1]


def _seg_overlap(p: str, q: str) -> bool:
    """Do two segment globs share a string? DP over code points."""
    dp = [True] + [all(c == "*" for c in q[:j]) for j in range(1, len(q) + 1)]
    for i, pc in enumerate(p, 1):
        ndp = [all(c == "*" for c in p[:i])] + [False] * len(q)
        for j, qc in enumerate(q, 1):
            ndp[j] = (dp[j] or ndp[j - 1]) if pc == "*" or qc == "*" else \
                dp[j - 1] and (pc == "?" or qc == "?" or pc == qc)
        dp = ndp
    return dp[-1]


def _scope_overlap(a: str, b: str) -> bool:
    """True if some concrete scope matches both globs `a` and `b`."""
    if not (_valid_scope(a) and _valid_scope(b)):
        return a == b
    p, q = a.split("/"), b.split("/")
    dp = [all(s == "**" for s in q[:j]) for j in range(len(q) + 1)]
    for i, ps in enumerate(p, 1):
        ndp = [all(s == "**" for s in p[:i])] + [False] * len(q)
        for j, qs in enumerate(q, 1):
            if ps == "**" or qs == "**":
                ndp[j] = dp[j] or ndp[j - 1]
            else:
                ndp[j] = dp[j - 1] and _seg_overlap(ps, qs)
        dp = ndp
    return dp[-1]


def _scope_covers(pat: str, other: str) -> bool:
    """True if every concrete scope matching `other` also matches `pat`.

    A concrete `pat` also covers its descendants (legacy prefix rule:
    scope `repo` covers `repo/capri`); a glob `pat` covers exactly what
    it matches (`repo/*` does not cover `repo/capri/sub`, `repo/**` does).
    """
    if pat == "global":
        return True
    if not (_valid_scope(pat) and _valid_scope(other)):
        return pat == other
    p = pat.split("/")
    if "*" not in pat and "?" not in pat:
        p = p + ["**"]
    q = other.split("/")
    # dp over (p index, q index) from the end; ** in q needs ** in p
    dp = [all(s == "**" for s in p[i:]) for i in range(len(p) + 1)]
    for j in range(len(q) - 1, -1, -1):
        ndp = [False] * (len(p) + 1)
        for i in range(len(p) - 1, -1, -1):
            if p[i] == "**":
                ndp[i] = dp[i] or ndp[i + 1]  # ** eats one segment, or none
            elif q[j] == "**":
                ndp[i] = False
            else:
                seg_ok = _seg_match(p[i], q[j]) if ("*" not in q[j]
                          and "?" not in q[j]) else p[i] in ("*", q[j])
                ndp[i] = seg_ok and dp[i + 1]
        dp = ndp
    return dp[0]


def _scope_visible(query_scope: str, record_scope: str) -> bool:
    """Record visible under a query scope: `global` always; a parent
    record scope (record `repo`, query `repo/capri`) applies to its
    descendants, and a descendant record is visible from its parent
    query (concrete query = prefix, so `repo` sees `repo/capri`);
    glob record scopes match/overlap the query. Siblings stay hidden."""
    return (record_scope == "global"
            or _scope_overlap(record_scope, query_scope)
            or _scope_covers(query_scope, record_scope)
            or _scope_covers(record_scope, query_scope))


def _strict_float(s: str):
    if not _FLOAT.fullmatch(s):
        return None
    v = float(s)
    return v if math.isfinite(v) else None


def _needs_escape(tok: str) -> bool:
    """Leading body token that would be re-read as metadata/trigger/ref."""
    while True:
        if _FIELD.match(tok) or _TRIG.match(tok) or _REF.match(tok):
            return True
        if _FIELDLIKE.match(tok) and tok.split("=", 1)[0] in _META_LIKE:
            return True
        if tok.startswith("\\"):
            tok = tok[1:]
            continue
        return False


def _issue(level, code, msg, rid=None, line=0):
    return {"level": level, "code": code, "message": msg, "id": rid, "line": line}


def _split_triggers(parts: list[str]):
    trig, neg = [], []
    for p in parts:
        if not p:
            continue
        if p.startswith("-") and len(p) > 1:
            neg.append(p[1:])
        elif p != "-":
            trig.append(p)
    return trig, neg


@dataclass
class Record:
    id: str
    kind: str
    body: str
    ev: str = "unverified"
    exp: str | None = None
    src: str | None = None
    trust: float = 0.5
    scope: str = "global"
    supersedes: list[str] = field(default_factory=list)
    tier: str = "warm"
    cost: int = 0            # est. code points; explicit 0/negative kept
    triggers: list[str] = field(default_factory=list)
    neg: list[str] = field(default_factory=list)
    trust_tier: str | None = None
    rev: str | None = None
    line: int = 0
    source: str = ""

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Record":
        if not isinstance(d, dict):
            raise ValueError("record must be an object")
        d = dict(d)
        # aliases: conf (wins over numeric trust, as in core), sup, review;
        # trust=<keyword> is the core trust tier, trust=<number> is conf;
        # trustTier (TS spelling) and trust_tier both read. Conflicting
        # spellings, or an unknown tier, fail closed: silently dropping
        # `external` would let an untrusted gate supersede.
        _tiers = [d[k] for k in ("trust_tier", "trustTier")
                  if d.get(k) is not None]
        if len(_tiers) > 1 and _tiers[0] != _tiers[1]:
            raise ValueError("conflicting trust_tier/trustTier")
        if _tiers:
            d["trust_tier"] = _tiers[0]
        d.pop("trustTier", None)
        if isinstance(d.get("trust"), str) and d.get("trust_tier") is not None \
                and d["trust_tier"] != d["trust"]:
            raise ValueError("conflicting trust/trust_tier")
        if "conf" in d:
            if not isinstance(d.get("trust"), str):
                d["trust"] = d["conf"]  # explicit conf wins over numeric trust
            else:
                # trust=<keyword> is the trust tier; conf is separate
                d.setdefault("trust_tier", d.pop("trust"))
                d["trust"] = d["conf"]
            del d["conf"]
        if "sup" in d:
            d.setdefault("supersedes", d.pop("sup"))
            d.pop("sup", None)
        if "review" in d:
            d.setdefault("rev", d.pop("review"))
            d.pop("review", None)
        if isinstance(d.get("trust"), str):
            if d["trust"] in TRUST_TIERS:
                d.setdefault("trust_tier", d.pop("trust"))
            else:
                raise ValueError(f"bad trust {d['trust']!r}")
        known = {k: d[k] for k in d if k in cls.__dataclass_fields__}
        for req in ("id", "kind", "body"):
            if req not in known or not isinstance(known[req], str):
                raise ValueError(f"{req} must be a string")
        # non-nullable string fields: null is an error, absent is a default
        for f in ("ev", "scope", "tier"):
            if f in known and not isinstance(known[f], str):
                raise ValueError(f"{f} must be a string")
        for f in ("exp", "src", "rev", "trust_tier"):
            if known.get(f) is not None and not isinstance(known[f], str):
                raise ValueError(f"{f} must be a string or null")
        if known.get("trust_tier") is not None \
                and known["trust_tier"] not in TRUST_TIERS:
            raise ValueError(f"bad trust tier {known['trust_tier']!r}")
        if "source" in known and not isinstance(known["source"], str):
            raise ValueError("source must be a string")
        if "line" in known:
            v = known["line"]
            if isinstance(v, float) and v.is_integer() and abs(v) <= 10**15:
                known["line"] = int(v)
            if isinstance(known["line"], bool) \
                    or not isinstance(known["line"], int) or known["line"] < 0:
                raise ValueError("line must be a non-negative integer")
        for lst in ("supersedes", "triggers", "neg"):
            v = known.get(lst)
            if lst in known and v is None:
                raise ValueError(f"{lst} must be a list of strings, not null")
            if isinstance(v, str):
                known[lst] = [x for x in v.split(",") if x]
            elif v is not None and not (isinstance(v, list)
                                        and all(isinstance(x, str) for x in v)):
                raise ValueError(f"{lst} must be a list of strings")
        if "trust" in known:
            v = known["trust"]
            if isinstance(v, bool) or not isinstance(v, (int, float)) \
                    or not math.isfinite(v):
                raise ValueError(f"trust must be a finite number, got {v!r}")
            known["trust"] = float(v)
        if "cost" in known:
            v = known["cost"]
            if isinstance(v, float) and v.is_integer() and abs(v) <= 10**15:
                known["cost"] = int(v)
            elif isinstance(v, bool) or not isinstance(v, int) or abs(v) > 10**15:
                raise ValueError("cost must be an integer")
        if "tier" in known:
            known["tier"] = _TIER_ALIAS.get(known["tier"], known["tier"])
        r = cls(**known)
        # explicit cost (incl. 0/negative) preserved; missing gets estimate
        if "cost" not in known:
            r.cost = _default_cost(r.body)
        r.supersedes = list(r.supersedes or [])
        trig, neg = _split_triggers(list(r.triggers or []))
        r.triggers = trig
        r.neg = [x[1:] if x.startswith("-") and len(x) > 1 else x
                 for x in (r.neg or [])] + neg
        return r

    def render(self) -> str:
        p = [f"@{self.id}", self.kind, f"ev={self.ev}"]
        if self.exp: p.append(f"exp={self.exp}")
        if self.src: p.append(f"src={self.src}")
        p += [f"conf={self.trust:g}", f"scope={self.scope}"]
        if self.trust_tier: p.append(f"trust={self.trust_tier}")
        if self.supersedes: p.append("supersedes=" + ",".join(self.supersedes))
        p.append(f"tier={self.tier}")
        p.append(f"cost={self.cost}")
        if self.rev: p.append(f"rev={self.rev}")
        trig = list(self.triggers) + ["-" + n for n in self.neg]
        p.append("!" + ",".join(trig) if trig else "!-")  # !- stops inheritance
        body = " ".join(str(self.body).split())
        first = body.split(None, 1)[0] if body else ""
        if first and _needs_escape(first):
            body = "\\" + body
        return " ".join(p) + " " + body


def _convert_field(k: str, v: str, issues: list, rid, line: int):
    """(canonical_key, typed_value) or (None, None) after recording an issue."""
    if k in ("conf", "trust"):
        if k == "trust" and v in TRUST_TIERS:
            return "trust_tier", v
        f = _strict_float(v)
        if f is None:
            issues.append(_issue("error", "trust", f"bad trust {v!r}", rid, line))
            return None, None
        return "trust", f
    if k == "cost":
        if not _INT.fullmatch(v) or len(v.lstrip('-')) > 16 or abs(int(v)) > 10**15:
            issues.append(_issue("error", "cost", f"bad cost {v!r}", rid, line))
            return None, None
        return "cost", int(v)
    if k in ("supersedes", "sup"):
        parts = v.split(",")
        if "" in parts:
            issues.append(_issue("error", "supersedes",
                                 "empty supersedes entry", rid, line))
        return "supersedes", [x for x in parts if x]
    if k == "tier":
        return "tier", _TIER_ALIAS.get(v, v)
    if k == "review":
        return "rev", v
    return k, v


def _parse_header_tokens(toks, allowed, issues, line):
    """Typed defaults from k=v tokens; bad/duplicate/unknown -> issue, skipped.
    Returns (defaults, eol, sha)."""
    defaults, eol, sha, seen = {}, None, None, set()
    for tok in toks:
        if "=" not in tok:
            issues.append(_issue("error", "header", f"bad header token {tok}", line=line))
            continue
        k, v = tok.split("=", 1)
        if k in seen:
            issues.append(_issue("error", "header", f"duplicate header field {k}", line=line))
            continue
        seen.add(k)
        if not v:
            issues.append(_issue("error", "header", f"empty header field {k}", line=line))
            continue
        if k == "eol" and "eol" in allowed:
            if v in ("0", "1"):
                eol = int(v)
            else:
                issues.append(_issue("error", "header", f"bad eol {v}", line=line))
            continue
        if k == "sha" and "sha" in allowed:
            if re.fullmatch(r"[0-9a-f]{12}", v):
                sha = v
            else:
                issues.append(_issue("error", "header", f"bad sha {v}", line=line))
            continue
        if k in ("ev", "trust"):
            # Spec + core parity: evidence/trust are per-record only. A
            # header/#defaults line must not stamp ev=verified or
            # trust=system onto every record it carries.
            issues.append(_issue("error", "header",
                                 f"header cannot set {k} (per-record only)",
                                 line=line))
            continue
        if k not in allowed:
            issues.append(_issue("error", "header", f"bad header field {k}", line=line))
            continue
        ck, cv = _convert_field(k, v, issues, None, line)
        if ck is not None:
            defaults[ck] = cv
    return defaults, eol, sha


def parse_text(text: str, source: str = "<text>", defaults: dict | None = None):
    """Return (records, verbatim_blocks, issues, includes). Includes not resolved here."""
    if not isinstance(text, str):
        raise TypeError("capri text must be str")
    records, verbatim, issues, includes = [], [], [], []
    if len(text) > MAX_TEXT:
        return [], [], [_issue("error", "limit", f"input too large > {MAX_TEXT} chars")], []
    defaults = dict(defaults or {})
    for _k in ("ev", "trust_tier"):
        if _k in defaults:  # per-record only, as in header/#defaults
            issues.append(_issue("error", "header",
                                 f"defaults cannot set {_k} (per-record only)"))
            del defaults[_k]
    # caller-supplied defaults are typed values keyed by canonical field
    cost_explicit: list[bool] = []
    compact = False
    header_seen = False
    eol, hsha = 0, None
    prev_trig: list[str] = []
    prev_neg: list[str] = []
    verb: list[str] | None = None
    verb_discard = False
    verb_done = False
    limit_reported = False
    lines = text.split("\n")  # \n only: CRLF stays byte-exact in verbatim
    for idx, raw in enumerate(lines):
        ln = idx + 1
        if len(raw) > MAX_LINE:
            issues.append(_issue("error", "limit", f"line too large > {MAX_LINE} chars", line=ln))
            if verb is None:
                continue
        if verb is not None:
            if raw in ("===end===", "===end===\r"):
                if not verb_discard:
                    verbatim.append("\n".join(verb) + ("\n" if eol else ""))
                    verb_done = True
                verb = None
                continue
            verb.append(raw[1:] if re.match(r"^\\+===end===\r?$", raw) else raw)
            continue
        if raw in ("===verbatim===", "===verbatim===\r"):
            verb, verb_discard = [], verb_done
            if verb_done:
                issues.append(_issue("error", "verbatim", "multiple verbatim blocks", line=ln))
            continue
        s = raw[:-1] if raw.endswith("\r") else raw
        if re.match(r"#capri/1(?=\s|$)", s):
            if records or verb_done:
                issues.append(_issue("error", "header", "misplaced header", line=ln))
                continue
            if header_seen:
                issues.append(_issue("error", "header", "duplicate header", line=ln))
                continue
            header_seen, compact = True, True
            d, e, h = _parse_header_tokens(
                s.split()[1:], _HEADER_FIELDS | {"eol", "sha"}, issues, ln)
            defaults.update(d)
            if e is not None: eol = e
            if h is not None: hsha = h
            continue
        if s.startswith("#capri/"):
            issues.append(_issue("error", "version",
                                 f"unsupported format version {s.split()[0]}", line=ln))
            continue
        if re.match(r"#defaults(?=\s|$)", s):
            d, _, _ = _parse_header_tokens(
                s.split()[1:], _HEADER_FIELDS | {"supersedes", "sup"}, issues, ln)
            defaults.update(d)
            continue
        if re.match(r"#include(?=\s|$)", s):
            rest = s[len("#include"):].strip()
            if len(rest) >= 2 and rest[0] == rest[-1] == '"':
                rest = rest[1:-1]
            if rest:
                includes.append(rest)
            else:
                issues.append(_issue("error", "include", "empty #include", line=ln))
            continue
        if not s.strip() or s.startswith("#"):
            continue
        m = _REC.match(s)
        if not m:
            issues.append(_issue("error", "parse", "unparsed line", line=ln))
            continue
        rid, kind, rest = m.group(1), m.group(2), m.group(3)
        explicit: dict = {}
        seen: set[str] = set()
        trig_seen = False
        trig, neg = [], []
        pos = 0
        for tm in re.finditer(r"\S+", rest):
            tok = tm.group(0)
            if tok.startswith("\\") and _needs_escape(tok[1:]):
                pos = tm.start() + 1
                break  # escaped body token, not metadata
            fm = _FIELD.match(tok)
            if fm:
                k, v = fm.group(1), fm.group(2)
                canon = ("trust_tier" if k == "trust" and v in TRUST_TIERS
                         else "trust" if k in ("conf", "trust")
                         else "supersedes" if k in ("sup", "supersedes")
                         else "rev" if k in ("rev", "review") else k)
                if canon in seen:
                    issues.append(_issue("error", "duplicate-field",
                                         f"duplicate meta {canon}", rid, ln))
                else:
                    seen.add(canon)
                    ck, cv = _convert_field(k, v, issues, rid, ln)
                    if ck is not None:
                        explicit[ck] = cv
            elif _FIELDLIKE.match(tok) and tok.split("=", 1)[0] in _META_LIKE:
                k = tok.split("=", 1)[0]
                issues.append(_issue("error", "unknown-field",
                                     f"unknown field {k}", rid, ln))
                if _SECRET.search(tok):
                    issues.append(_issue("warn", "secret-like",
                                         "field looks secret-like (redacted)", rid, ln))
                pos = tm.start()
                break  # never silently drop the token from the body
            elif _FIELDLIKE.match(tok):
                pos = tm.start()
                break  # body text like timeout=30 is body, as in core
            elif _TRIG.match(tok):
                if trig_seen:
                    issues.append(_issue("error", "duplicate-field",
                                         "duplicate meta !", rid, ln))
                else:
                    trig_seen = True
                    inner = tok[1:]
                    trig, neg = ([], []) if inner == "-" else \
                        _split_triggers(inner.split(","))
            else:
                pos = tm.start()
                break
            pos = tm.end()
        body = rest[pos:].strip()
        rec = Record(id=rid, kind=kind, body=body, line=ln, source=source)
        for k, v in defaults.items():
            setattr(rec, k, list(v) if isinstance(v, list) else v)
        for k, v in explicit.items():
            setattr(rec, k, v)
        if trig_seen:
            rec.triggers, rec.neg = trig, neg
            prev_trig, prev_neg = list(trig), list(neg)
        elif compact:
            rec.triggers, rec.neg = list(prev_trig), list(prev_neg)
        explicit_cost = "cost" in explicit or "cost" in defaults
        if not explicit_cost:
            rec.cost = _default_cost(body)
        if len(records) >= MAX_RECORDS:
            if not limit_reported:
                limit_reported = True
                issues.append(_issue("error", "limit", "too many records", line=ln))
            continue
        records.append(rec)
        cost_explicit.append(explicit_cost)
    if verb is not None:
        issues.append(_issue("error", "verbatim", "unterminated verbatim block"))
    if hsha and (not verbatim
                 or hashlib.sha256(verbatim[0].encode()).hexdigest()[:12] != hsha):
        issues.append(_issue("error", "src-drift", "verbatim hash mismatch"))
    if verbatim:  # compact ^<n> refs resolve against the first block
        vlines = verbatim[0].split("\n")
        if eol and vlines and vlines[-1] == "":
            vlines = vlines[:-1]
        for rec, was_explicit in zip(records, cost_explicit):
            m = _REF.match(rec.body)
            if m and len(m.group(1)) <= 9 and int(m.group(1)) < len(vlines):
                rec.body = vlines[int(m.group(1))].strip().lstrip("-* ").strip()
                if not was_explicit:
                    rec.cost = _default_cost(rec.body)
    return records, verbatim, issues, includes


def _check_surrogates(obj) -> None:
    if isinstance(obj, str):
        if any(0xD800 <= ord(c) <= 0xDFFF for c in obj):
            raise ValueError("lone surrogate in JSON string")
    elif isinstance(obj, dict):
        for k, v in obj.items():
            _check_surrogates(k); _check_surrogates(v)
    elif isinstance(obj, list):
        for v in obj:
            _check_surrogates(v)


def _reject_constant(x):
    raise ValueError(f"invalid JSON constant {x}")


def parse_jsonl(text: str, source: str = "<jsonl>"):
    records, issues = [], []
    if len(text) > MAX_TEXT:
        return [], [_issue("error", "limit", f"input too large > {MAX_TEXT} chars")]
    for ln, line in enumerate(text.split("\n"), 1):
        if not line.strip():
            continue
        if len(line) > MAX_LINE:
            issues.append(_issue("error", "limit", "line too large", line=ln))
            continue
        try:
            obj = json.loads(line, parse_constant=_reject_constant)
            _check_surrogates(obj)
            r = Record.from_dict(obj)
            r.line, r.source = ln, source
            records.append(r)
            if len(records) > MAX_RECORDS:
                records.pop()
                issues.append(_issue("error", "limit", "too many records", line=ln))
                break
        except Exception as e:  # noqa: BLE001 - reported as issue, not raised
            issues.append(_issue("error", "jsonl", str(e), line=ln))
    return records, issues


def _graph(records):
    ids = {r.id for r in records}
    graph: dict[str, list[str]] = {i: [] for i in ids}
    seen_edges = set()
    for r in records:
        for t in r.supersedes:
            if t in ids and t != r.id and (r.id, t) not in seen_edges:
                seen_edges.add((r.id, t))
                graph[r.id].append(t)
    return graph


def _cyclic_nodes(graph: dict[str, list[str]]) -> set[str]:
    """Nodes in a supersedes SCC of size > 1. Iterative Kosaraju, O(N+E)."""
    visited, order = set(), []
    for start in graph:
        if start in visited:
            continue
        stack = [(start, 0)]
        visited.add(start)
        while stack:
            node, i = stack[-1]
            if i < len(graph[node]):
                stack[-1] = (node, i + 1)
                nxt = graph[node][i]
                if nxt not in visited:
                    visited.add(nxt)
                    stack.append((nxt, 0))
            else:
                order.append(node)
                stack.pop()
    rev: dict[str, list[str]] = {i: [] for i in graph}
    for a, bs in graph.items():
        for b in bs:
            rev[b].append(a)
    cyclic, assigned = set(), set()
    for start in reversed(order):
        if start in assigned:
            continue
        comp, stack = [], [start]
        assigned.add(start)
        while stack:
            node = stack.pop()
            comp.append(node)
            for nxt in rev[node]:
                if nxt not in assigned:
                    assigned.add(nxt)
                    stack.append(nxt)
        if len(comp) > 1:
            cyclic.update(comp)
    return cyclic


def _cycle_issues(records, graph) -> list[dict]:
    """Iterative DFS; one issue per back edge. No recursion, O(N+E)."""
    issues = []
    line_of = {}
    for r in records:
        line_of.setdefault(r.id, r.line)
    color: dict[str, int] = {}
    for start in graph:
        if color.get(start):
            continue
        path = [start]
        path_pos = {start: 0}
        color[start] = 1
        stack = [(start, 0)]
        while stack:
            node, i = stack[-1]
            if i < len(graph[node]):
                stack[-1] = (node, i + 1)
                nxt = graph[node][i]
                if color.get(nxt) == 1:
                    cyc = path[path_pos[nxt]:] + [nxt]
                    issues.append(_issue("error", "supersedes-cycle",
                                         "cycle: " + "->".join(cyc),
                                         node, line_of.get(node, 0)))
                elif not color.get(nxt):
                    color[nxt] = 1
                    path_pos[nxt] = len(path)
                    path.append(nxt)
                    stack.append((nxt, 0))
            else:
                color[node] = 2
                path.pop()
                del path_pos[node]
                stack.pop()
    return issues


def validate_records(records: list[Record], today: date | None = None) -> list[dict]:
    today = today or date.today()
    issues, seen = [], {}
    for r in records:
        if r.id in seen:
            issues.append(_issue("error", "dup-id", f"duplicate id {r.id}", r.id, r.line))
        seen[r.id] = r
        if not r.id or not _ID.fullmatch(r.id):
            issues.append(_issue("error", "id", "bad id", r.id, r.line))
        if r.kind not in KINDS:
            issues.append(_issue("error", "kind", f"unknown kind {r.kind}", r.id, r.line))
        if r.ev not in EVIDENCE:
            issues.append(_issue("error", "ev", f"unknown evidence {r.ev}", r.id, r.line))
        if r.tier not in TIERS:
            issues.append(_issue("error", "tier", f"unknown tier {r.tier}", r.id, r.line))
        if not isinstance(r.trust, (int, float)) or isinstance(r.trust, bool) \
                or not math.isfinite(r.trust) or not (0.0 <= r.trust <= 1.0):
            issues.append(_issue("error", "trust", "trust outside 0..1", r.id, r.line))
        if r.trust_tier is not None and r.trust_tier not in TRUST_TIERS:
            issues.append(_issue("error", "trust", f"bad trust tier {r.trust_tier}", r.id, r.line))
        if r.trust_tier == "external" and r.kind in ("g", "r"):
            issues.append(_issue("error", "trust", "untrusted policy", r.id, r.line))
        if not isinstance(r.cost, int) or isinstance(r.cost, bool) or r.cost <= 0:
            issues.append(_issue("error", "cost", "cost must be > 0", r.id, r.line))
        if _REF.match(r.body or ""):
            issues.append(_issue("error", "ref", f"bad ref {r.body}", r.id, r.line))
        elif not (r.body or "").strip():
            issues.append(_issue("error", "body", "empty body", r.id, r.line))
        if not _valid_scope(r.scope):
            issues.append(_issue("error", "scope", f"bad scope {r.scope!r}", r.id, r.line))
        if r.exp:
            if not _valid_date(r.exp):
                issues.append(_issue("error", "exp", f"bad exp {r.exp!r}", r.id, r.line))
            elif date.fromisoformat(r.exp) < today:
                issues.append(_issue("warn", "expired", f"expired {r.exp}", r.id, r.line))
        if r.rev and not _valid_date(r.rev):
            issues.append(_issue("error", "rev", f"bad rev {r.rev!r}", r.id, r.line))
        if r.ev == "verified" and not r.src:
            issues.append(_issue("warn", "src", "verified without src", r.id, r.line))
        if _SECRET.search(r.body or ""):
            issues.append(_issue("warn", "secret-like", "body looks secret-like (redacted)", r.id, r.line))
        for t in r.supersedes:
            if not t:
                issues.append(_issue("error", "supersedes", "empty supersedes entry", r.id, r.line))
            elif t == r.id:
                issues.append(_issue("error", "supersedes", "self-supersede", r.id, r.line))
        for t in list(r.triggers) + list(r.neg):
            if not t or not re.fullmatch(r"[\w\-äöüß]+", t, re.UNICODE):
                issues.append(_issue("error", "trigger", f"bad trigger {t!r}", r.id, r.line))
    ids = {r.id for r in records}
    for r in records:
        for t in r.supersedes:
            if t and t not in ids:
                issues.append(_issue("warn", "supersedes-missing",
                                     f"supersedes unknown {t}", r.id, r.line))
    issues.extend(_cycle_issues(records, _graph(records)))
    return issues


def _authorized_superseded(records, today, scope=None):
    """Mirror core: verified/reported only, evidence >= target, gate/rule
    only by same kind, unexpired superseder, scope-applicable, cycle-safe,
    external trust tier never retires. O(N+E)."""
    by = {r.id: r for r in records}
    cyclic = _cyclic_nodes(_graph(records))
    out = set()
    for r in records:
        # external (or unknown/bogus) trust tier never retires a record,
        # gates included; only system/repo/user/absent may supersede.
        if r.ev not in ("verified", "reported") \
                or r.trust_tier not in (None, "system", "repo", "user"):
            continue
        if r.exp and (not _valid_date(r.exp)
                      or date.fromisoformat(r.exp) < today):
            continue
        for t in r.supersedes:
            tgt = by.get(t)
            if tgt is None or t == r.id:
                continue
            if r.id in cyclic and t in cyclic:
                continue
            if EVIDENCE[r.ev] < EVIDENCE.get(tgt.ev, 0.0):
                continue
            if tgt.kind in ("g", "r") and r.kind != tgt.kind:
                continue
            if r.scope != "global" and tgt.scope != "global" \
                    and not _scope_covers(r.scope, tgt.scope):
                continue
            if r.scope != "global" and tgt.scope == "global" \
                    and not (scope and _scope_covers(r.scope, scope)):
                continue
            out.add(t)
    return out
class Capri:
    """Runtime over one .capri/.jsonl file (plus #include closure)."""

    def __init__(self, records, verbatim=None, parse_issues=None, path=None,
                 telemetry: bool | str | Path = False):
        self.records, self.verbatim = records, verbatim or []
        self.parse_issues, self.path = parse_issues or [], Path(path) if path else None
        self.by_id = {r.id: r for r in records}
        self.superseded_by: dict[str, list[str]] = {}
        for r in records:
            for t in r.supersedes:
                self.superseded_by.setdefault(t, []).append(r.id)
        if telemetry is True:
            self.telemetry_path = (self.path.with_suffix(self.path.suffix + ".telemetry.jsonl")
                                   if self.path else Path("capri.telemetry.jsonl"))
        elif telemetry:
            self.telemetry_path = Path(telemetry)
        else:
            self.telemetry_path = None

    # -- construction ------------------------------------------------------
    @classmethod
    def open(cls, path, telemetry=False) -> "Capri":
        p = Path(path).resolve()
        if not p.is_file():
            raise FileNotFoundError(str(p))
        records, verbatim, issues = cls._load(p, root=p.parent, depth=0, seen=set())
        return cls(records, verbatim, issues, path=p, telemetry=telemetry)

    @classmethod
    def _load(cls, p: Path, root: Path, depth: int, seen: set):
        if depth > MAX_INCLUDE_DEPTH:
            return [], [], [_issue("error", "include-depth", f"depth>{MAX_INCLUDE_DEPTH}")]
        if p in seen:
            return [], [], [_issue("error", "include-cycle", f"cycle at {p.name}")]
        seen = seen | {p}
        if p.stat().st_size > MAX_BYTES:
            return [], [], [_issue("error", "limit", f"{p.name} exceeds {MAX_BYTES} bytes")]
        try:
            text = p.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as e:
            return [], [], [_issue("error", "include-read", f"cannot read {p.name}: {e}")]
        if p.suffix == ".jsonl":
            recs, iss = parse_jsonl(text, source=p.name)
            return recs, [], iss
        recs, verb, iss, includes = parse_text(text, source=p.name)
        for inc in includes:
            target = (p.parent / inc).resolve()
            # opsec: includes must stay inside the entry file's tree
            if root not in target.parents and target.parent != root:
                iss.append(_issue("error", "include-escape", f"include escapes root: {inc}"))
                continue
            if not target.is_file():
                iss.append(_issue("error", "include-missing", f"include not found: {inc}"))
                continue
            r2, v2, i2 = cls._load(target, root, depth + 1, seen)
            recs, verb, iss = recs + r2, verb + v2, iss + i2
        return recs, verb, iss

    @classmethod
    def from_text(cls, text: str, telemetry=False) -> "Capri":
        recs, verb, iss, includes = parse_text(text)
        for inc in includes:  # no file tree here: never report a partial
            iss.append(_issue("error", "include-unresolved",  # file as ok
                              f"unresolved #include {inc} "
                              f"(use Capri.open to resolve includes)"))
        return cls(recs, verb, iss, telemetry=telemetry)

    @classmethod
    def from_jsonl(cls, text: str, telemetry=False) -> "Capri":
        recs, iss = parse_jsonl(text)
        return cls(recs, [], iss, telemetry=telemetry)

    # -- telemetry (sidecar; hashes/ids only, never query text or bodies) ---
    def _emit(self, event: str, **kw) -> None:
        if not self.telemetry_path:
            return
        row = {"ts": round(time.time(), 3), "event": event, **kw}
        with open(self.telemetry_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(row, separators=(",", ":")) + "\n")

    # -- core API ----------------------------------------------------------
    def validate(self) -> dict:
        issues = self.parse_issues + validate_records(self.records)
        out = {"ok": not any(i["level"] == "error" for i in issues),
               "errors": [i for i in issues if i["level"] == "error"],
               "warnings": [i for i in issues if i["level"] == "warn"],
               "records": len(self.records)}
        self._emit("validate", ok=out["ok"], errors=len(out["errors"]),
                   warnings=len(out["warnings"]), records=len(self.records))
        return out

    def retrieve(self, query: str, k: int = 10, budget: int | None = None,
                 budget_tier: str = "small", scope: str | None = None,
                 max_tier: str = "cold", include_superseded: bool = False,
                 include_expired: bool = False, include_failed: bool = False,
                 today: date | None = None) -> list[dict]:
        """BM25-lite + trigger boost, packed greedily (score/cost) into budget chars."""
        if not isinstance(query, str):
            raise TypeError("query must be str")
        if isinstance(k, bool) or not isinstance(k, int) or k < 0:
            raise ValueError("k must be a non-negative integer")
        if budget is not None and (isinstance(budget, bool)
                                   or not isinstance(budget, int) or budget < 0):
            raise ValueError("budget must be a non-negative integer")
        if budget_tier not in BUDGET_TIERS:
            raise ValueError(f"budget_tier must be one of {sorted(BUDGET_TIERS)}")
        if budget is None:
            budget = BUDGET_TIERS[budget_tier]
        max_tier = _TIER_ALIAS.get(max_tier, max_tier)
        if max_tier not in TIERS:
            raise ValueError(f"max_tier must be one of {sorted(TIERS)}")
        if scope is not None and not isinstance(scope, str):
            raise ValueError("scope must be a string")
        scope = scope.rstrip("/") or None if scope else None
        if scope is not None and not _valid_scope(scope):
            raise ValueError(f"bad scope {scope!r} (glob: */? per segment, "
                             "** across segments)")
        if today is not None and not isinstance(today, date):
            raise ValueError("today must be a date")
        today = today or date.today()
        if k == 0 or budget == 0:
            return []
        negq = {w for w in re.findall(r"(?:^|\s)-([^\W_]+)", _fold(query),
                                      re.UNICODE) if w not in _STOP}
        q = list(dict.fromkeys(t for t in _tokens(query) if t not in negq))
        if not q:
            return []
        qset = set(q)
        superseded = set() if include_superseded else \
            _authorized_superseded(self.records, today, scope)
        df: Counter = Counter()
        docs: list[tuple[Counter, set, set]] = []
        for r in self.records:
            counts = Counter(_tokens(r.body))
            trig_parts = {p for t in r.triggers
                          for p in _fold(t).split("-") if p}
            neg_parts = {p for t in r.neg
                         for p in _fold(t).split("-") if p}
            docs.append((counts, trig_parts, neg_parts))
            for t in set(counts) | trig_parts:
                df[t] += 1
        n = max(len(self.records), 1)
        scored = []
        for idx, r in enumerate(self.records):
            if TIERS.get(r.tier, 1) > TIERS[max_tier]:
                continue
            if scope and not _scope_visible(scope, r.scope or ""):
                continue
            if r.id in superseded:
                continue
            if r.ev not in EVIDENCE:
                continue  # unknown ev fails closed, no opt-in
            if r.ev == "failed" and not include_failed:
                continue
            if not include_expired and r.exp:
                if not _valid_date(r.exp) or date.fromisoformat(r.exp) < today:
                    continue  # invalid expiry fails closed
            counts, trig_parts, neg_parts = docs[idx]
            if neg_parts & qset:
                continue
            if negq and (negq & (set(counts) | trig_parts)):
                continue
            score = 0.0
            for t in q:
                tf = counts.get(t, 0)
                if tf:
                    idf = math.log(1 + (n - df[t] + 0.5) / (df[t] + 0.5))
                    score += idf * tf / (tf + 1.2)
                if t in trig_parts:
                    score += 1.5
            if score <= 0:
                continue
            trust = min(1.0, max(0.0, r.trust)) \
                if isinstance(r.trust, (int, float)) and math.isfinite(r.trust) else 0.5
            score *= (0.5 + 0.5 * trust) * EVIDENCE.get(r.ev, 0.0)
            score *= {"hot": 1.2, "warm": 1.0, "cold": 0.7}.get(r.tier, 1.0)
            scored.append((score, idx, r))
        eff = lambda r: max(r.cost, 1) if isinstance(r.cost, int) else 1
        picked, used = [], 0
        for score, idx, r in sorted(
                scored, key=lambda x: (x[2].kind != "g", -x[0] / eff(x[2]), x[1])):
            if len(picked) >= k:
                break
            if used + eff(r) > budget:
                continue  # nothing fits honestly; do not silently overflow
            picked.append((score, idx, r)); used += eff(r)
        picked.sort(key=lambda x: (x[2].kind != "g", -x[0], x[1]))
        out = [{"id": r.id, "kind": r.kind, "body": r.body, "ev": r.ev, "trust": r.trust,
                "scope": r.scope, "tier": r.tier, "cost": r.cost,
                "score": round(s, 4)} for s, _, r in picked]
        body_chars = sum(len(o["body"]) for o in out)
        line_chars = sum(len(r.render()) + 1 for _, _, r in picked)
        self._emit("retrieve",
                   query_hash=hashlib.sha256(
                       query.encode("utf-8", "surrogatepass")).hexdigest()[:16],
                   ids=[o["id"] for o in out], budget=budget, used=used,
                   scope=scope, body_chars=body_chars, line_chars=line_chars,
                   est_tokens=(line_chars + 3) // 4 if line_chars else 0)
        return out

    def assess(self, rid: str, today: date | None = None) -> dict:
        r = self._get(rid); today = today or date.today()
        fresh = 1.0
        if r.exp:
            if not _valid_date(r.exp):
                fresh = 0.0  # invalid expiry fails closed, as in retrieve/validate
            else:
                days = (date.fromisoformat(r.exp) - today).days
                fresh = 0.2 if days < 0 else min(1.0, 0.5 + days / 365)
        superseded = r.id in self.superseded_by
        score = EVIDENCE.get(r.ev, 0.0) * (0.4 + 0.6 * r.trust) * fresh
        if superseded:
            score *= 0.25
        grade = ("strong" if score >= 0.7 else "usable" if score >= 0.45
                 else "weak" if score >= 0.25 else "do-not-rely")
        return {"id": r.id, "score": round(score, 4), "grade": grade,
                "factors": {"evidence": r.ev, "trust": r.trust, "freshness": round(fresh, 3),
                            "exp_valid": (not r.exp) or _valid_date(r.exp),
                            "superseded_by": self.superseded_by.get(r.id, []),
                            "scope": r.scope, "tier": r.tier}}

    def explain(self, rid: str) -> str:
        r, a = self._get(rid), self.assess(rid)
        bits = [f"@{r.id} ({r.kind}) ev={r.ev} conf={r.trust:g} scope={r.scope} tier={r.tier}",
                f"assess={a['score']} ({a['grade']})", f"body: {r.body}"]
        if r.src: bits.append(f"src: {r.src}")
        if r.exp: bits.append(f"expires: {r.exp}")
        if r.supersedes: bits.append("supersedes: " + ", ".join(r.supersedes))
        if rid in self.superseded_by:
            auth = rid in _authorized_superseded(self.records, date.today())
            bits.append("superseded by: " + ", ".join(self.superseded_by[rid])
                        + (" (excluded from retrieve by default)" if auth
                           else " (not authorized to retire it)"))
        return "\n".join(bits)

    def trace(self, rid: str) -> dict:
        self._get(rid)
        ancestors, stack, seen = [], deque(self.by_id[rid].supersedes), set()
        while stack:
            cur = stack.popleft()
            if cur in seen:
                continue
            seen.add(cur); ancestors.append(cur)
            if cur in self.by_id:
                stack.extend(self.by_id[cur].supersedes)
        descendants, stack, seen2 = [], deque(self.superseded_by.get(rid, [])), set()
        while stack:
            cur = stack.popleft()
            if cur in seen2:
                continue
            seen2.add(cur); descendants.append(cur)
            stack.extend(self.superseded_by.get(cur, []))
        return {"id": rid, "supersedes_chain": ancestors, "superseded_by_chain": descendants}

    def compare(self, other: "Capri | str | Path") -> dict:
        o = other if isinstance(other, Capri) else Capri.open(other)
        mine, theirs = set(self.by_id), set(o.by_id)
        changed = []
        for rid in sorted(mine & theirs):
            a, b = self.by_id[rid], o.by_id[rid]
            diff = {f: [getattr(a, f), getattr(b, f)]
                    for f in ("kind", "ev", "trust", "trust_tier", "scope", "tier", "body",
                              "exp", "src", "supersedes", "triggers", "neg",
                              "cost", "rev")
                    if getattr(a, f) != getattr(b, f)}
            if diff:
                changed.append({"id": rid, "diff": diff})
        return {"only_mine": sorted(mine - theirs), "only_other": sorted(theirs - mine),
                "changed": changed,
                "counts": {"mine": len(mine), "other": len(theirs)}}

    def propose(self, candidate: dict) -> dict:
        """Build + check a candidate record. Never writes."""
        r = Record.from_dict(candidate)
        issues = validate_records(self.records + [r])
        mine = [i for i in issues if i["id"] == r.id]
        # file-level issues (no record id, e.g. supersedes cycle) also count:
        # a candidate that breaks the file is not acceptable
        file_level = [i for i in issues if not i["id"]]
        all_issues = mine + file_level
        return {"record": r.to_dict(), "line": r.render(), "issues": all_issues,
                "acceptable": not any(i["level"] == "error" for i in all_issues)}

    def review(self, proposal: dict) -> dict:
        """Review a propose() result (or raw candidate dict)."""
        p = proposal if "record" in proposal else self.propose(proposal)
        r = Record.from_dict(p["record"])
        reasons = [i["message"] for i in p.get("issues", []) if i["level"] == "error"]
        if r.ev == "verified" and not r.src:
            reasons.append("verified claim without src")
        if _SECRET.search(r.body):
            reasons.append("body looks secret-like")
        if r.id in self.by_id and not r.supersedes:
            reasons.append("id already exists and candidate supersedes nothing")
        verdict = "reject" if reasons else "approve"
        self._emit("review", id=r.id, verdict=verdict)
        return {"id": r.id, "verdict": verdict, "reasons": reasons, "line": p.get("line")}

    def export(self, fmt: str = "jsonl", path: str | Path | None = None) -> str:
        if fmt == "jsonl":
            out = "\n".join(json.dumps(r.to_dict(), separators=(",", ":"), allow_nan=False) for r in self.records) + "\n"
        elif fmt == "capri":
            out = "#capri/1\n" + "\n".join(r.render() for r in self.records) + "\n"
        elif fmt == "md":
            out = "\n".join(f"- **@{r.id}** ({r.kind}, {r.ev}, conf={r.trust:g}) {r.body}"
                            for r in self.records) + "\n"
        else:
            raise ValueError("fmt must be jsonl|capri|md")
        if path:
            Path(path).write_text(out, encoding="utf-8")
        self._emit("export", fmt=fmt, records=len(self.records), chars=len(out),
                   est_tokens=(len(out) + 3) // 4 if out else 0)
        return out

    def _get(self, rid: str) -> Record:
        if rid not in self.by_id:
            raise KeyError(f"unknown id {rid}")
        return self.by_id[rid]
