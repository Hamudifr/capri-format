#!/usr/bin/env python3
"""Capri runtime (micro) — .capri/1 + budget/tiers/trust/supersedes/scope/JSONL.

MIT License, copyright (c) 2026 Hamudifr. See ../../LICENSE.
Stdlib only. No network. Telemetry sidecar stores hashes/ids only, never bodies.
"""
from __future__ import annotations
import hashlib, json, math, re, time
from dataclasses import dataclass, field, asdict
from datetime import date
from pathlib import Path

KINDS = set("rgs tpfdq".replace(" ", ""))
EVIDENCE = {"verified": 1.0, "reported": 0.8, "inferred": 0.6,
            "unverified": 0.4, "waived": 0.2, "failed": 0.0}
TIERS = {"hot": 0, "warm": 1, "cold": 2}
BUDGET_TIERS = {"tiny": 500, "small": 2000, "medium": 8000, "large": 32000}
MAX_BYTES, MAX_RECORDS, MAX_INCLUDE_DEPTH = 5_000_000, 100_000, 8
_SECRET = re.compile(r"(AKIA[0-9A-Z]{16}|-----BEGIN|ghp_[A-Za-z0-9]{20,}|"
                     r"(?i:api[_-]?key|secret|password|token)\s*[:=]\s*\S+)")
_TOKEN = re.compile(r"[^\W_]{2,}", re.UNICODE)
_STOP = set("the a an and or of to in is are for on with without when what how this that it be as at by from der die das und oder ist im am ein eine mit für von zu den dem des".split())
_META_LIKE = {"confidence","expires","expiry","evidence","source","trigger","triggers","priority","prio","author","namespace","supersede","authority","status","sensitivity","hash","lang","valid_until","until","token","secret","password","api_key"}
_FIELDS = {"ev", "exp", "src", "conf", "trust", "scope", "supersedes", "sup", "tier", "cost", "rev", "review"}
_ALIAS = {"sup": "supersedes", "conf": "trust", "review": "rev"}
_TIER_ALIAS = {"L1": "hot", "L2": "warm", "L3": "warm", "L4": "cold"}


def _valid_date(s) -> bool:
    try:
        return bool(re.fullmatch(r"\d{4}-\d{2}-\d{2}", s or "")) and bool(date.fromisoformat(s))
    except ValueError:
        return False


def _tokens(s: str) -> list[str]:
    return [t for t in _TOKEN.findall(s.lower()) if t not in _STOP]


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
    cost: int = 0            # est. chars; 0 => len(body)+24 at parse
    triggers: list[str] = field(default_factory=list)
    rev: str | None = None
    line: int = 0
    source: str = ""

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Record":
        if not isinstance(d, dict):
            raise ValueError("record must be an object")
        known = {k: d[k] for k in d if k in cls.__dataclass_fields__}
        for req in ("id", "kind", "body"):
            if req not in known:
                raise ValueError(f"record missing {req}")
        for req in ("id", "kind", "body"):
            if not isinstance(known[req], str):
                raise ValueError(f"{req} must be a string")
        for opt in ("ev", "exp", "src", "scope", "tier", "rev"):
            if known.get(opt) is not None and not isinstance(known[opt], str):
                raise ValueError(f"{opt} must be a string or null")
        for lst in ("supersedes", "triggers"):
            v = known.get(lst)
            if isinstance(v, str):
                known[lst] = [x for x in v.split(",") if x]
            elif v is not None and not (isinstance(v, list)
                                        and all(isinstance(x, str) for x in v)):
                raise ValueError(f"{lst} must be a list of strings")
        if isinstance(known.get("trust"), bool) or isinstance(known.get("cost"), bool):
            raise ValueError("trust/cost must be numbers, not bool")
        if "cost" in known and known["cost"] is not None \
                and not isinstance(known["cost"], int):
            raise ValueError("cost must be an integer")
        r = cls(**known)
        if r.trust is None:
            raise ValueError("trust must be a number, not None")
        try:
            r.trust = float(r.trust)
            if r.trust != r.trust or r.trust in (float("inf"), float("-inf")):
                raise ValueError("trust must be finite")
        except (TypeError, ValueError):
            raise ValueError(f"trust must be a number, got {r.trust!r}") from None
        # explicit cost=0 is preserved (validate flags it); only a missing
        # cost gets the len(body)+24 estimate
        r.cost = int(r.cost) if "cost" in known and r.cost is not None else len(r.body) + 24
        r.supersedes, r.triggers = list(r.supersedes or []), list(r.triggers or [])
        return r

    def render(self) -> str:
        p = [f"@{self.id}", self.kind, f"ev={self.ev}"]
        if self.exp: p.append(f"exp={self.exp}")
        if self.src: p.append(f"src={self.src}")
        p += [f"conf={self.trust:g}", f"scope={self.scope}"]
        if self.supersedes: p.append("supersedes=" + ",".join(self.supersedes))
        p.append(f"tier={self.tier}")
        if self.cost: p.append(f"cost={self.cost}")
        if self.rev: p.append(f"rev={self.rev}")
        if self.triggers: p.append("!" + ",".join(self.triggers))
        body = " ".join(str(self.body).split())
        first = body.split(None, 1)[0] if body else ""
        if first and (re.fullmatch(r"(ev|exp|src|conf|trust|scope|sup|supersedes|rev|review|tier|cost)=\S+", first)
                      or re.fullmatch(r"![\w\-,]+", first)
                      or (re.fullmatch(r"[a-z][a-z0-9_]*=\S+", first)
                          and first.split("=", 1)[0] in _META_LIKE)):
            body = "\\" + body
        return " ".join(p) + " " + body


def _apply_kv(rec: Record, kv: dict, issues: list, line: int) -> None:
    for k, v in kv.items():
        k = _ALIAS.get(k, k)
        if k == "tier": v = _TIER_ALIAS.get(v, v)
        if k not in _FIELDS and k not in ("rev",):
            issues.append(_issue("error", "unknown-field", f"unknown field {k}", rec.id, line))
            if _SECRET.search(f"{k}={v}"): issues.append(_issue("warn", "secret-like", "field looks secret-like (redacted)", rec.id, line))
        elif k == "trust":
            try: rec.trust = float(v)
            except ValueError: issues.append(_issue("error", "trust", f"bad trust {v!r}", rec.id, line))
        elif k == "supersedes":
            rec.supersedes = [x for x in v.split(",") if x]
        elif k == "cost":
            try: rec.cost = int(v)
            except ValueError: issues.append(_issue("error", "cost", f"bad cost {v!r}", rec.id, line))
        else:
            setattr(rec, k, v)


def _issue(level, code, msg, rid=None, line=0):
    return {"level": level, "code": code, "message": msg, "id": rid, "line": line}


def parse_text(text: str, source: str = "<text>", defaults: dict | None = None):
    """Return (records, verbatim_blocks, issues, includes). Includes not resolved here."""
    records, verbatim, issues, includes = [], [], [], []
    defaults = dict(defaults or {})
    lines, i = text.splitlines(), 0
    while i < len(lines):
        raw, ln = lines[i], i + 1
        i += 1
        s = raw.strip()
        if not s:
            continue
        if s == "===verbatim===":
            block = []
            while i < len(lines) and lines[i].strip() != "===end===":
                block.append(lines[i]); i += 1
            i += 1  # skip ===end=== (or EOF)
            verbatim.append("\n".join(block)); continue
        if s.startswith("#capri/") and not re.match(r"#capri/1(?=\s|$)", s):
            issues.append(_issue("error", "version",
                                 f"unsupported format version {s.split()[0]}", line=ln))
            continue
        if re.match(r"#capri/1(?=\s|$)", s) or s.startswith("#defaults"):
            # header defaults merge; eol/sha are core compact-form fields,
            # not record defaults
            for tok in s.split()[1:]:
                if "=" in tok:
                    k, v = tok.split("=", 1)
                    if k not in ("eol", "sha"):
                        defaults[k] = v
            continue
        if s.startswith("#include"):
            parts = s.split(None, 1)
            if len(parts) == 2: includes.append(parts[1].strip().strip('"'))
            else: issues.append(_issue("error", "include", "empty #include", line=ln))
            continue
        if s.startswith("#"):
            continue
        if not s.startswith("@"):
            issues.append(_issue("error", "parse", "line does not start with @", line=ln)); continue
        toks = s.split()
        if len(toks) < 3:
            issues.append(_issue("error", "parse", "record needs @id kind body", line=ln)); continue
        rec = Record(id=toks[0][1:], kind=toks[1], body="", line=ln, source=source)
        _apply_kv(rec, defaults, issues, ln)
        j = 2
        while j < len(toks):
            tok = toks[j]
            if tok.startswith("\\") and re.fullmatch(
                    r"(ev|exp|src|conf|trust|scope|sup|supersedes|rev|review|tier|cost)=\S+|![\w\-,]+",
                    tok[1:]):
                toks[j] = tok[1:]; break  # escaped body token
            if tok == "!-" or re.fullmatch(r"![\w\-äöüß,]+", tok):
                rec.triggers = [] if tok == "!-" else [x for x in tok[1:].split(",") if x]
            elif re.fullmatch(r"[a-z][a-z0-9_]*=\S+", tok):
                k, v = tok.split("=", 1)
                if k in _FIELDS or k in _META_LIKE:
                    _apply_kv(rec, {k: v}, issues, ln)
                else:
                    break  # timeout=30 is body, as in core
            else:
                break
            j += 1
        rec.body = " ".join(toks[j:])
        if not rec.cost:
            rec.cost = len(rec.body) + 24
        records.append(rec)
        if len(records) > MAX_RECORDS:
            issues.append(_issue("error", "limit", "too many records", line=ln)); break
    if verbatim:  # compact ^<n> refs resolve against the first block
        vlines = verbatim[0].split("\n")
        for rec in records:
            m = re.fullmatch(r"\^(\d+)", rec.body)
            if m and int(m.group(1)) < len(vlines):
                rec.body = vlines[int(m.group(1))].strip().lstrip("-* ").strip()
                rec.cost = len(rec.body) + 24
    return records, verbatim, issues, includes


def parse_jsonl(text: str, source: str = "<jsonl>"):
    records, issues = [], []
    for ln, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            r = Record.from_dict(json.loads(line)); r.line, r.source = ln, source
            records.append(r)
        except Exception as e:  # noqa: BLE001 - reported as issue, not raised
            issues.append(_issue("error", "jsonl", str(e), line=ln))
    return records, issues


def validate_records(records: list[Record], today: date | None = None) -> list[dict]:
    today = today or date.today()
    issues, seen = [], {}
    for r in records:
        if r.id in seen:
            issues.append(_issue("error", "dup-id", f"duplicate id {r.id}", r.id, r.line))
        seen[r.id] = r
        if not r.id or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]*", r.id):
            issues.append(_issue("error", "id", "bad id", r.id, r.line))
        if r.kind not in KINDS:
            issues.append(_issue("error", "kind", f"unknown kind {r.kind}", r.id, r.line))
        if r.ev not in EVIDENCE:
            issues.append(_issue("error", "ev", f"unknown evidence {r.ev}", r.id, r.line))
        if r.tier not in TIERS:
            issues.append(_issue("error", "tier", f"unknown tier {r.tier}", r.id, r.line))
        if not (0.0 <= r.trust <= 1.0):
            issues.append(_issue("error", "trust", "trust outside 0..1", r.id, r.line))
        if r.cost <= 0:
            issues.append(_issue("error", "cost", "cost must be > 0", r.id, r.line))
        if not r.body.strip():
            issues.append(_issue("error", "body", "empty body", r.id, r.line))
        if not re.fullmatch(r"[\w.:/*-]+", r.scope or ""):
            issues.append(_issue("error", "scope", f"bad scope {r.scope!r}", r.id, r.line))
        if r.exp:
            try:
                if date.fromisoformat(r.exp) < today:
                    issues.append(_issue("warn", "expired", f"expired {r.exp}", r.id, r.line))
            except ValueError:
                issues.append(_issue("error", "exp", f"bad exp {r.exp!r}", r.id, r.line))
        if r.rev and not _valid_date(r.rev):
            issues.append(_issue("error", "rev", f"bad rev {r.rev!r}", r.id, r.line))
        if r.ev == "verified" and not r.src:
            issues.append(_issue("warn", "src", "verified without src", r.id, r.line))
        if _SECRET.search(r.body):
            issues.append(_issue("warn", "secret-like", "body looks secret-like (redacted)", r.id, r.line))
        if r.id in r.supersedes:
            issues.append(_issue("error", "supersedes", "self-supersede", r.id, r.line))
    for r in records:
        for t in r.supersedes:
            if t not in seen:
                issues.append(_issue("warn", "supersedes-missing", f"supersedes unknown {t}", r.id, r.line))
    # supersedes cycle detection (DFS, iterative)
    graph = {r.id: [t for t in r.supersedes if t in seen] for r in records}
    state: dict[str, int] = {}
    def visit(n, stack):
        state[n] = 1
        for m in graph.get(n, []):
            if state.get(m) == 1:
                issues.append(_issue("error", "supersedes-cycle",
                                     "cycle: " + "->".join(stack + [n, m]), n))
            elif state.get(m, 0) == 0:
                visit(m, stack + [n])
        state[n] = 2
    for n in graph:
        if state.get(n, 0) == 0:
            visit(n, [])
    return issues


def _authorized_superseded(records, today, scope=None):
    """Mirror core: verified/reported only, evidence >= target, gate/rule
    only by same kind, unexpired superseder, scope-applicable, cycle-safe."""
    by = {r.id: r for r in records}
    graph = {r.id: [t for t in r.supersedes if t in by and t != r.id]
             for r in records}
    cyclic = set()
    for start in graph:
        seen, stack = set(), list(graph[start])
        while stack:
            cur = stack.pop()
            if cur == start:
                cyclic.add(start); break
            if cur not in seen:
                seen.add(cur); stack.extend(graph.get(cur, []))
    out = set()
    for r in records:
        if r.ev not in ("verified", "reported"):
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
            if EVIDENCE[r.ev] < EVIDENCE.get(tgt.ev, 0.4):
                continue
            if tgt.kind in ("g", "r") and r.kind != tgt.kind:
                continue
            if r.scope != "global" and tgt.scope not in ("global", r.scope):
                continue
            if r.scope != "global" and tgt.scope == "global" and scope != r.scope:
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
        text = p.read_text(encoding="utf-8")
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
        recs, verb, iss, _ = parse_text(text)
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
                 include_expired: bool = False, today: date | None = None) -> list[dict]:
        """BM25-lite + trigger boost, packed greedily (score/cost) into budget chars."""
        if budget is None:
            if budget_tier not in BUDGET_TIERS:
                raise ValueError(f"budget_tier must be one of {sorted(BUDGET_TIERS)}")
            budget = BUDGET_TIERS[budget_tier]
        today = today or date.today()
        if k <= 0 or (budget is not None and budget < 0):
            return []
        if max_tier not in TIERS:
            raise ValueError(f"max_tier must be one of {sorted(TIERS)}")
        q = _tokens(query)
        if not q:
            return []
        df: dict[str, int] = {}
        docs = {}
        for r in self.records:
            toks = _tokens(r.body) + [t.lower() for t in r.triggers]
            docs[r.id] = toks
            for t in set(toks):
                df[t] = df.get(t, 0) + 1
        n = max(len(self.records), 1)
        scored = []
        for r in self.records:
            if TIERS.get(r.tier, 1) > TIERS[max_tier]:
                continue
            if scope and not (r.scope == scope or r.scope.startswith(scope.rstrip("/") + "/")
                              or r.scope == "global"):
                continue
            if not include_superseded and r.id in _authorized_superseded(
                    self.records, today, scope):
                continue
            if r.ev == "failed":
                continue
            if not include_expired and r.exp:
                try:
                    if date.fromisoformat(r.exp) < today:
                        continue
                except ValueError:
                    continue  # invalid expiry fails closed
            toks, score = docs[r.id], 0.0
            for t in q:
                tf = toks.count(t)
                if tf:
                    idf = math.log(1 + (n - df.get(t, 0) + 0.5) / (df.get(t, 0) + 0.5))
                    score += idf * tf / (tf + 1.2)
                if t in [x.lower() for x in r.triggers]:
                    score += 1.5
            if score <= 0:
                continue
            score *= (0.5 + 0.5 * r.trust) * EVIDENCE.get(r.ev, 0.4)
            score *= {"hot": 1.2, "warm": 1.0, "cold": 0.7}.get(r.tier, 1.0)
            scored.append((score, r))
        # budget packing: value density first, then present by score
        picked, used = [], 0
        for score, r in sorted(scored, key=lambda x: (x[1].kind != "g", -x[0] / max(x[1].cost, 1))):
            if len(picked) >= k:
                break
            if used + r.cost > budget and picked:
                continue
            if used + r.cost > budget and not picked and budget < r.cost:
                continue  # nothing fits honestly; do not silently overflow
            picked.append((score, r)); used += r.cost
        picked.sort(key=lambda x: (x[1].kind != "g", -x[0]))
        out = [{"id": r.id, "kind": r.kind, "body": r.body, "ev": r.ev, "trust": r.trust,
                "scope": r.scope, "tier": r.tier, "cost": r.cost,
                "score": round(s, 4)} for s, r in picked]
        self._emit("retrieve",
                   query_hash=hashlib.sha256(query.encode()).hexdigest()[:16],
                   ids=[o["id"] for o in out], budget=budget, used=used, scope=scope)
        return out

    def assess(self, rid: str, today: date | None = None) -> dict:
        r = self._get(rid); today = today or date.today()
        fresh = 1.0
        if r.exp:
            try:
                days = (date.fromisoformat(r.exp) - today).days
                fresh = 0.2 if days < 0 else min(1.0, 0.5 + days / 365)
            except ValueError:
                fresh = 0.0  # invalid expiry fails closed, as in retrieve/validate
        superseded = r.id in self.superseded_by
        score = EVIDENCE.get(r.ev, 0.4) * (0.4 + 0.6 * r.trust) * fresh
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
            bits.append("superseded by: " + ", ".join(self.superseded_by[rid])
                        + " (excluded from retrieve by default)")
        return "\n".join(bits)

    def trace(self, rid: str) -> dict:
        self._get(rid)
        ancestors, stack, seen = [], list(self.by_id[rid].supersedes), set()
        while stack:
            cur = stack.pop(0)
            if cur in seen:
                continue
            seen.add(cur); ancestors.append(cur)
            if cur in self.by_id:
                stack.extend(self.by_id[cur].supersedes)
        descendants, stack, seen2 = [], list(self.superseded_by.get(rid, [])), set()
        while stack:
            cur = stack.pop(0)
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
                    for f in ("kind", "ev", "trust", "scope", "tier", "body", "exp",
                              "src", "supersedes", "triggers", "cost")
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
            out = "\n".join(json.dumps(r.to_dict(), separators=(",", ":")) for r in self.records) + "\n"
        elif fmt == "capri":
            out = "#capri/1\n" + "\n".join(r.render() for r in self.records) + "\n"
        elif fmt == "md":
            out = "\n".join(f"- **@{r.id}** ({r.kind}, {r.ev}, conf={r.trust:g}) {r.body}"
                            for r in self.records) + "\n"
        else:
            raise ValueError("fmt must be jsonl|capri|md")
        if path:
            Path(path).write_text(out, encoding="utf-8")
        self._emit("export", fmt=fmt, records=len(self.records), chars=len(out))
        return out

    def _get(self, rid: str) -> Record:
        if rid not in self.by_id:
            raise KeyError(f"unknown id {rid}")
        return self.by_id[rid]
