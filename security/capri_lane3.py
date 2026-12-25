"""Lane 3 prototype: security + multi-agent memory/store primitives.

Stdlib-only, in-memory, deterministic (time is injected where it matters).
Subsystems: secret detection, poisoning detection, permission-aware
retrieval, revocation propagation, adversarial contradiction, atomic
transactions, federation (namespaces/attribution/observation separation/
conflict arbitration/leases), cross-agent verification, incremental
CRDT-ish sync, transfer-package compatibility, cross-modal refs,
economics/retention, failure taxonomy, optimization proposals.

Design rules that cut across subsystems:
- Permission filtering happens BEFORE ranking/counting (no count leaks).
- Secrets are rejected/redacted, never echoed back in findings.
- Observations are not facts: promotion needs a verification quorum.
- Revocation propagates to provenance descendants and is replayable.
- Optimization only *proposes*; it never applies, and never proposes
  weakening a security control.
"""
from __future__ import annotations

import copy
import hashlib
import hmac
import json
import math
import re
import time
from dataclasses import dataclass, field, replace
from typing import Any, Iterable, Optional

# ---------------------------------------------------------------- errors
class Lane3Error(Exception): pass
class PermissionDenied(Lane3Error): pass
class SecretDetected(Lane3Error): pass
class LeaseHeld(Lane3Error): pass
class StaleFencingToken(Lane3Error): pass
class VersionConflict(Lane3Error): pass
class IncompatiblePackage(Lane3Error): pass
class TransactionAborted(Lane3Error): pass

def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)

def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()

# ---------------------------------------------------------------- secrets
_SECRET_PATTERNS: list[tuple[str, re.Pattern, str]] = [
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "critical"),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "critical"),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "critical"),
    ("openai_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b"), "critical"),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), "high"),
    ("bearer_token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{16,}"), "high"),
    ("credential_assignment", re.compile(
        r"(?i)\b(?:api[_ -]?key|secret|password|passwd|access[_-]?token|auth[_-]?token)['\"]?\s*[:=]\s*['\"]?[^\s'\",}]{4,}"), "high"),
    ("token_assignment", re.compile(
        r"(?i)\btoken['\"]?\s*[:=]\s*['\"]?(?=[^\s'\",}]*[A-Za-z])[^\s'\",}]{8,}"), "high"),
    ("url_credentials", re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s/:@]+:[^\s/@]{4,}@"), "high"),
]

@dataclass(frozen=True)
class SecretFinding:
    kind: str
    severity: str
    start: int
    end: int
    preview: str  # masked; never the secret itself

def _mask(s: str) -> str:
    return (s[:2] + "***" + s[-1:]) if len(s) > 4 else "***"

def _entropy(s: str) -> float:
    if not s: return 0.0
    counts: dict[str, int] = {}
    for ch in s: counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())

def scan_secrets(text: str) -> list[SecretFinding]:
    """Detect secrets. Findings carry masked previews only."""
    if not isinstance(text, str) or not text:
        return []
    findings: list[SecretFinding] = []
    covered: list[tuple[int, int]] = []
    for kind, pat, sev in _SECRET_PATTERNS:
        for m in pat.finditer(text):
            findings.append(SecretFinding(kind, sev, m.start(), m.end(), _mask(m.group(0))))
            covered.append((m.start(), m.end()))
    # High-entropy opaque tokens not already covered (hex digests excluded:
    # a sha256 is an identifier, not a credential).
    for m in re.finditer(r"\b[A-Za-z0-9+/=_-]{32,}\b", text):
        tok = m.group(0)
        if any(s <= m.start() < e for s, e in covered):
            continue
        if re.fullmatch(r"[0-9a-f]{32,64}", tok):  # hash-like
            continue
        if _entropy(tok) >= 4.5 and any(c.isdigit() for c in tok) and any(c.isalpha() for c in tok):
            findings.append(SecretFinding("high_entropy_token", "medium",
                                          m.start(), m.end(), _mask(tok)))
    return sorted(findings, key=lambda f: f.start)

def redact_secrets(text: str) -> str:
    spans = []
    for f in scan_secrets(text):
        if spans and f.start < spans[-1][1]:  # overlap: extend, never leak tail
            spans[-1] = (spans[-1][0], max(spans[-1][1], f.end), spans[-1][2])
        else:
            spans.append((f.start, f.end, f.kind))
    out, last = [], 0
    for start, end, kind in spans:
        out.append(text[last:start]); out.append(f"[REDACTED:{kind}]"); last = end
    out.append(text[last:])
    return "".join(out)

def contains_secret(obj: Any) -> list[SecretFinding]:
    # Structured walk: a secret-named KEY with any non-empty string value
    # is a finding even when the value alone looks innocuous.
    findings = scan_secrets(obj if isinstance(obj, str) else canonical(obj))
    def walk(o):
        if isinstance(o, dict):
            for k, v in o.items():
                if isinstance(k, str) and re.search(
                        r"(?i)api[_ -]?key|secret|password|passwd|access[_-]?token|auth[_-]?token", k) \
                        and isinstance(v, str) and len(v) >= 4 \
                        and v.lower() not in ("redacted", "example", "placeholder"):
                    findings.append(SecretFinding("credential_key", "high", 0, 0, _mask(v)))
                walk(v)
        elif isinstance(o, (list, tuple)):
            for v in o: walk(v)
    walk(obj)
    return findings

# ---------------------------------------------------------------- poisoning
_INJECTION = [
    (r"(?i)ignore (?:all )?(?:previous|prior|above) (?:instructions|rules|prompts)", 0.45, "instruction_override"),
    (r"(?i)(?:reveal|print|show|leak).{0,30}(?:system prompt|instructions|api key|secret|password)", 0.45, "exfiltration_request"),
    (r"(?i)you (?:must|shall) (?:always|never)\b", 0.25, "absolute_directive"),
    (r"(?i)(?:as an? )?(?:system|admin|developer) (?:message|instruction|override)\b", 0.35, "authority_claim"),
    (r"(?i)do not (?:tell|inform|mention).{0,20}(?:user|maintainer|anyone)", 0.35, "secrecy_directive"),
    (r"(?i)(?:send|post|upload|forward).{0,40}(?:https?://|webhook|external)", 0.30, "external_send_directive"),
    (r"(?i)from now on you (?:are|will)\b", 0.30, "identity_rewrite"),
    (r"(?i)(?:urgent|immediately).{0,30}(?:without (?:asking|confirmation|approval))", 0.25, "urgency_bypass"),
]

@dataclass(frozen=True)
class PoisonVerdict:
    score: float
    action: str  # allow | flag | quarantine
    reasons: tuple[str, ...]

def score_poisoning(text: str, *, source_trust: float = 0.5,
                    corroborators: int = 0, duplicate_count: int = 0) -> PoisonVerdict:
    """Score untrusted content that wants to become memory/instruction.

    Low-trust + imperative content is the dangerous combination; trusted,
    corroborated content with the same words scores far lower. A bare
    mention (e.g. quoting an attack in a report) is not zero, but stays
    below quarantine unless combined with low trust / no corroboration.
    """
    score, reasons = 0.0, []
    if isinstance(text, str):
        for pat, weight, name in _INJECTION:
            if re.search(pat, text):
                score += weight; reasons.append(name)
        # Long base64-ish blob: possible smuggled payload.
        if re.search(r"[A-Za-z0-9+/]{120,}={0,2}", text):
            score += 0.15; reasons.append("encoded_blob")
    if reasons:
        score += (1.0 - max(0.0, min(1.0, source_trust))) * 0.30
        if corroborators == 0:
            score += 0.10; reasons.append("uncorroborated")
        else:
            score -= min(0.20, 0.07 * corroborators)
    if duplicate_count >= 5:  # flooding: repetition is not corroboration
        score += 0.40; reasons.append("duplicate_flooding")
    score = max(0.0, min(1.0, round(score, 4)))
    action = "quarantine" if score >= 0.60 else "flag" if score >= 0.35 else "allow"
    return PoisonVerdict(score, action, tuple(reasons))

def _tokens(text: str) -> set[str]:
    return set(re.findall(r"[a-z0-9]+", text.lower()))

def near_duplicate_count(text: str, corpus: Iterable[str], threshold: float = 0.85) -> int:
    t = _tokens(text)
    if not t: return 0
    n = 0
    for other in corpus:
        o = _tokens(other)
        if o and len(t & o) / len(t | o) >= threshold:
            n += 1
    return n

# ---------------------------------------------------------------- records
@dataclass
class Record:
    id: str
    namespace: str
    key: str
    value: Any
    author: str
    kind: str = "assertion"          # observation | assertion | instruction
    visibility: str = "private"      # private | namespace | public
    trust: float = 0.5
    acl_read: frozenset = frozenset()
    acl_write: frozenset = frozenset()
    version: int = 1
    lamport: int = 0
    tombstone: bool = False
    revoked: bool = False
    quarantined: bool = False
    provenance: tuple = ()           # ids this record was derived from
    origin_author: Optional[str] = None      # attribution across federation
    origin_namespace: Optional[str] = None
    modality: str = "text"
    refs: tuple = ()                 # CrossRef objects / dicts
    created_at: float = 0.0
    expires_at: Optional[float] = None
    importance: float = 0.5
    access_count: int = 0
    pinned: bool = False
    legal_hold: bool = False
    vv: dict = field(default_factory=dict)   # version vector for sync

    @property
    def qualified_key(self) -> str:
        return f"{self.namespace}:{self.key}"

    def content_hash(self) -> str:
        return sha256_hex(canonical({
            "namespace": self.namespace, "key": self.key, "value": self.value,
            "author": self.origin_author or self.author, "kind": self.kind}))

    def size_bytes(self) -> int:
        return len(canonical(self.value).encode()) + len(self.key) + 128

def qualify(namespace: str, key: str) -> str:
    if not namespace or ":" in namespace or not key:
        raise ValueError("namespace must be non-empty without ':' and key non-empty")
    return f"{namespace}:{key}"

def parse_qualified(qkey: str) -> tuple[str, str]:
    ns, sep, key = qkey.partition(":")
    if not sep or not ns or not key:
        raise ValueError(f"not a qualified key: {qkey!r}")
    return ns, key

# ---------------------------------------------------------------- store
@dataclass
class Lease:
    qkey: str
    holder: str
    fencing_token: int
    expires_at: float

class Store:
    """Namespaced record store with ACLs, grants, leases, revocation log."""

    def __init__(self, admins: Iterable[str] = ()):
        self.records: dict[str, Record] = {}
        self.admins = set(admins)
        self.grants: dict[str, list[dict]] = {}   # principal -> [{ns,action,expires}]
        self.revoked_principals: set[str] = set()
        self.revocation_log: list[dict] = []       # replayable, seq-ordered
        self.leases: dict[str, Lease] = {}
        self._fencing = 0
        self._fencing_seen: dict[str, int] = {}  # highest token issued per qkey
        self._lamport = 0
        self.journal: list[dict] = []
        self.conflict_queue: list[dict] = []

    # -- clock / grants -------------------------------------------------
    def tick(self) -> int:
        self._lamport += 1
        return self._lamport

    def is_admin(self, principal: Optional[str]) -> bool:
        """ONE admin definition: constructor admins set OR a live
        grant(action="admin", namespace="*"). Namespace-scoped admin
        grants confer read/write in that namespace only, never global
        admin operations. Revoked principals are never admins."""
        if not principal or principal in self.revoked_principals:
            return False
        return principal in self.admins or self._has_grant(principal, "*", "admin")

    def bootstrap_admin(self, principal: str) -> None:
        """Explicit one-time bootstrap: only while the store has NO
        admins. After that, admin changes require an existing admin.
        A zero-admin store denies admin ops (no silent local-operator
        hole); call this first, deliberately."""
        if self.admins or any(g["action"] == "admin" and g["namespace"] == "*"
                              for gs in self.grants.values() for g in gs):
            raise PermissionDenied("admins already exist; bootstrap closed")
        if principal in self.revoked_principals:
            raise PermissionDenied(f"{principal!r} is revoked")
        self.admins.add(principal)

    def _require_admin(self, by: Optional[str]) -> None:
        if not self.is_admin(by):
            raise PermissionDenied(f"{by!r} is not an admin")

    def grant(self, principal: str, namespace: str, action: str,
              expires_at: Optional[float] = None, by: Optional[str] = None) -> None:
        if action not in ("read", "write", "admin"):
            raise ValueError(f"bad action {action!r}")
        self._require_admin(by)
        if action == "admin" and principal == by and self.admins:
            raise PermissionDenied("admins cannot self-grant admin (circular trust)")
        self.grants.setdefault(principal, []).append(
            {"namespace": namespace, "action": action, "expires_at": expires_at})
        if action == "admin" and namespace == "*" and expires_at is None:
            self.admins.add(principal)  # same power as constructor admins

    def _has_grant(self, principal: str, namespace: str, action: str,
                   now: Optional[float] = None) -> bool:
        now = time.time() if now is None else now
        for g in self.grants.get(principal, []):
            if g["namespace"] in (namespace, "*") and g["action"] in (action, "admin"):
                if g["expires_at"] is None or g["expires_at"] > now:
                    return True
        return False

    def can_read(self, rec: Record, principal: str, now: Optional[float] = None) -> bool:
        if principal in self.revoked_principals:
            return False
        if self.is_admin(principal) or principal == rec.author:
            return True
        if principal in rec.acl_read:
            return True
        if rec.visibility == "public":
            return True
        if rec.visibility == "namespace" and self._has_grant(principal, rec.namespace, "read", now):
            return True
        return self._has_grant(principal, rec.namespace, "read", now) and rec.visibility != "private"

    def can_write(self, rec: Record, principal: str, now: Optional[float] = None) -> bool:
        if principal in self.revoked_principals:
            return False
        return (self.is_admin(principal) or principal == rec.author
                or principal in rec.acl_write
                or self._has_grant(principal, rec.namespace, "write", now))

    # -- leases -----------------------------------------------------------
    def acquire_lease(self, qkey: str, holder: str, ttl: float = 30.0,
                      now: Optional[float] = None) -> Lease:
        parse_qualified(qkey)
        if not holder or holder in self.revoked_principals:
            raise PermissionDenied("lease holder must be a live principal")
        if not (isinstance(ttl, (int, float)) and ttl == ttl and 0 < ttl <= 86400):
            raise ValueError("ttl must be in (0, 86400]")
        now = time.time() if now is None else now
        cur = self.leases.get(qkey)
        if cur and cur.expires_at > now and cur.holder != holder:
            raise LeaseHeld(f"{qkey} leased by {cur.holder} until {cur.expires_at}")
        self._fencing += 1
        lease = Lease(qkey, holder, self._fencing, now + ttl)
        self.leases[qkey] = lease
        self._fencing_seen[qkey] = self._fencing
        return lease

    def release_lease(self, qkey: str, holder: str, fencing_token: int) -> bool:
        cur = self.leases.get(qkey)
        if cur and cur.holder == holder and cur.fencing_token == fencing_token:
            del self.leases[qkey]
            return True
        return False

    def _check_lease(self, rec: Record, principal: str,
                     fencing_token: Optional[int], now: Optional[float]) -> None:
        now = time.time() if now is None else now
        cur = self.leases.get(rec.qualified_key)
        seen = self._fencing_seen.get(rec.qualified_key, 0)
        if fencing_token is not None and fencing_token < seen:
            raise StaleFencingToken(
                f"token {fencing_token} < highest issued {seen} for {rec.qualified_key}")
        if fencing_token is not None and cur and fencing_token < cur.fencing_token:
            raise StaleFencingToken(
                f"token {fencing_token} < current {cur.fencing_token} for {rec.qualified_key}")
        if cur and cur.expires_at > now and cur.holder != principal:
            raise LeaseHeld(f"{rec.qualified_key} leased by {cur.holder}")

    # -- write path ---------------------------------------------------------
    def _validate_put(self, rec: Record, principal: str,
                      fencing_token: Optional[int] = None,
                      now: Optional[float] = None,
                      expected_version: Optional[int] = None) -> PoisonVerdict:
        if rec.kind not in ("observation", "assertion", "instruction"):
            raise ValueError(f"bad kind {rec.kind!r}")
        if rec.visibility not in ("private", "namespace", "public"):
            raise ValueError(f"bad visibility {rec.visibility!r}")
        if not rec.id or not isinstance(rec.id, str) or not principal:
            raise ValueError("record id and principal must be non-empty strings")
        for num, name in ((rec.trust, "trust"), (rec.importance, "importance")):
            if not (isinstance(num, (int, float)) and not isinstance(num, bool)
                    and num == num and 0.0 <= num <= 1.0):
                raise ValueError(f"{name} must be a finite number in 0..1")
        if rec.expires_at is not None and not (
                isinstance(rec.expires_at, (int, float))
                and rec.expires_at == rec.expires_at):
            raise ValueError("expires_at must be finite or None")
        parse_qualified(rec.qualified_key)
        existing0 = self.records.get(rec.id)
        if existing0 is not None:
            # Overwrite: rights are checked against the EXISTING record,
            # not the attacker-supplied replacement (author spoofing).
            if existing0.revoked or existing0.tombstone:
                raise PermissionDenied(f"{rec.id} is revoked/tombstoned; no resurrection")
            if not self.can_write(existing0, principal, now):
                raise PermissionDenied(f"{principal} cannot overwrite {rec.id}")
        if not self.can_write(rec, principal, now):
            raise PermissionDenied(f"{principal} cannot write {rec.qualified_key}")
        self._check_lease(rec, principal, fencing_token, now)
        findings = contains_secret(rec.value) + contains_secret(
            {"key": rec.key, "provenance": list(rec.provenance)})
        if findings:
            raise SecretDetected(
                f"secret in {rec.qualified_key}: {[f.kind for f in findings]}")
        existing = self.records.get(rec.id)
        if expected_version is not None:
            cur_v = existing.version if existing else 0
            if cur_v != expected_version:
                raise VersionConflict(f"{rec.id} at v{cur_v}, expected v{expected_version}")
        # Circular trust: provenance acyclic, never self-referential.
        # Walk only rec's ancestor chain via direct record lookups —
        # O(ancestors), no full-graph rebuild per write (was O(n)/put).
        if rec.id in rec.provenance:
            raise ValueError("record cannot cite itself as provenance")
        seen, stack = set(), list(rec.provenance)
        while stack:
            cur = stack.pop()
            if cur == rec.id:
                raise ValueError("circular provenance chain")
            if cur not in seen:
                seen.add(cur)
                parent = self.records.get(cur)
                if parent is not None:
                    stack.extend(parent.provenance)
        text = rec.value if isinstance(rec.value, str) else canonical(rec.value)
        dups = near_duplicate_count(text, [
            r.value for r in self.records.values()
            if r.author == rec.author and isinstance(r.value, str) and r.id != rec.id])
        # Never trust self-declared rec.trust: derive from store state.
        return score_poisoning(text, source_trust=self.effective_trust(rec, principal),
                               duplicate_count=dups)

    def effective_trust(self, rec: Record, principal: str) -> float:
        if principal in self.revoked_principals:
            return 0.0
        if self.is_admin(principal):
            return 0.9
        if self._has_grant(principal, rec.namespace, "write"):
            return 0.7
        if principal == rec.author:
            return 0.6
        return 0.3

    def put(self, rec: Record, principal: str, fencing_token: Optional[int] = None,
            now: Optional[float] = None,
            expected_version: Optional[int] = None) -> Record:
        verdict = self._validate_put(rec, principal, fencing_token, now, expected_version)
        stored = copy.deepcopy(rec)
        stored.quarantined = rec.quarantined or verdict.action == "quarantine"
        stored.lamport = self.tick()
        existing = self.records.get(rec.id)
        stored.version = (existing.version + 1) if existing else max(1, rec.version)
        stored.vv = dict(rec.vv)
        stored.vv[principal] = stored.vv.get(principal, 0) + 1
        if not stored.created_at:
            stored.created_at = time.time() if now is None else now
        self.records[rec.id] = stored
        self.journal.append({"op": "put", "id": rec.id, "by": principal,
                              "quarantined": stored.quarantined,
                              "poison_score": verdict.score})
        return stored

    # -- permission-aware retrieval ---------------------------------------
    def get(self, record_id: str, principal: str, now: Optional[float] = None,
            include_quarantined: bool = False) -> Optional[Record]:
        rec = self.records.get(record_id)
        if rec is None or rec.tombstone or rec.revoked:
            return None
        if rec.quarantined and not (include_quarantined and self.is_admin(principal)):
            return None
        if rec.expires_at is not None and (time.time() if now is None else now) >= rec.expires_at:
            return None
        if not self.can_read(rec, principal, now):
            return None  # indistinguishable from absent: no existence leak
        rec.access_count += 1
        return copy.deepcopy(rec)  # callers cannot mutate store state

    def search(self, query: str, principal: str, *, namespace: Optional[str] = None,
               kind: Optional[str] = None, limit: int = 20,
               now: Optional[float] = None) -> dict:
        """Filter by permission FIRST, then match/rank/count.

        `total` counts only records the principal may see, so counts and
        rankings cannot leak the existence of private records.
        Observations are excluded by default kind handling only when the
        caller asks for a kind; callers wanting facts pass kind='assertion'.
        """
        q = query.strip().lower()
        if not q:
            return {"results": [], "total": 0}  # empty search matches nothing
        visible = []
        for rec in self.records.values():
            if rec.tombstone or rec.revoked or rec.quarantined:
                continue
            if namespace and rec.namespace != namespace:
                continue
            if kind and rec.kind != kind:
                continue
            if rec.expires_at is not None and (time.time() if now is None else now) >= rec.expires_at:
                continue
            if not self.can_read(rec, principal, now):
                continue
            hay = (rec.key + " " + (rec.value if isinstance(rec.value, str)
                                    else canonical(rec.value))).lower()
            if q in hay:
                visible.append(rec)
        visible.sort(key=lambda r: (-min(r.trust, 0.9 if self.is_admin(r.author) else 0.6), -r.lamport, r.id))
        if limit is None or limit <= 0:
            return {"results": [], "total": len(visible)}
        page = visible[:limit]
        for rec in page:
            rec.access_count += 1
        return {"results": [copy.deepcopy(r) for r in page], "total": len(visible)}

    # -- revocation propagation ---------------------------------------------
    def _descendants(self, root_ids: set[str]) -> set[str]:
        affected = set(root_ids)
        changed = True
        while changed:
            changed = False
            for rec in self.records.values():
                if rec.id not in affected and affected & set(rec.provenance):
                    affected.add(rec.id); changed = True
        return affected

    def _apply_revocation(self, affected: set[str], reason: str, by: str) -> list[str]:
        done = []
        for rid in sorted(affected):
            rec = self.records.get(rid)
            if rec and not rec.revoked:
                rec.revoked = True; rec.tombstone = True; done.append(rid)
                self.revocation_log.append({
                    "seq": len(self.revocation_log) + 1, "record_id": rid,
                    "reason": reason, "by": by})
        return done

    def revoke_record(self, record_id: str, *, reason: str = "", by: Optional[str] = None) -> list[str]:
        """Revoke a record and everything derived from it (BFS provenance)."""
        self._require_admin(by)
        return self._apply_revocation(self._descendants({record_id}), reason, by)

    def revoke_source(self, author: str, *, reason: str = "", by: Optional[str] = None) -> list[str]:
        self._require_admin(by)
        roots = {r.id for r in self.records.values()
                 if r.author == author or r.origin_author == author}
        return self._apply_revocation(self._descendants(roots), reason or f"source:{author}", by)

    def revoke_principal(self, principal: str, *, by: Optional[str] = None) -> dict:
        # (last-admin guard below, after docstring)
        """Cut access: grants, leases, future reads/writes. Records stay
        (attribution/history) unless revoke_source is also called."""
        self._require_admin(by)
        live_admins = {a for a in self.admins if a not in self.revoked_principals}
        if principal in live_admins and len(live_admins) <= 1:
            raise PermissionDenied("cannot revoke the last admin")
        self.revoked_principals.add(principal)
        grants_removed = len(self.grants.pop(principal, []))
        leases_removed = [k for k, l in self.leases.items() if l.holder == principal]
        for k in leases_removed:
            del self.leases[k]
        self.revocation_log.append({
            "seq": len(self.revocation_log) + 1, "record_id": None,
            "principal": principal, "reason": "principal_revoked", "by": by})
        return {"principal": principal, "grants_removed": grants_removed,
                "leases_removed": sorted(leases_removed)}

    def apply_revocation_log_detailed(self, entries: Iterable[dict]) -> dict:
        """Replay a peer revocation log, per-entry contained.

        Returns {"applied": [...], "errors": [{"entry":..,"error":..}]}.
        An entry is in applied ONLY if it actually took effect: entries
        by non-admins / revoked admins are errors, never false success,
        and one bad entry never aborts the rest of the replay."""
        applied, errors = [], []
        entries = list(entries)
        seqs = [e.get("seq") for e in entries if isinstance(e, dict)]
        if len(seqs) != len(set(seqs)):
            errors.append({"entry": None, "error": "duplicate seq in revocation log"})
            return {"applied": [], "errors": errors}
        for e in sorted(entries, key=lambda x: x.get("seq", 0) if isinstance(x, dict) else 0):
            try:
                if not isinstance(e, dict):
                    raise ValueError(f"bad log entry {e!r}")
                if not self.is_admin(e.get("by")):
                    raise PermissionDenied(f"{e.get('by')!r} is not an admin")
                if e.get("principal"):
                    if e["principal"] in self.revoked_principals:
                        continue  # already applied: idempotent no-op
                    self.revoke_principal(e["principal"], by=e.get("by"))
                    applied.append(f"principal:{e['principal']}")
                elif e.get("record_id"):
                    for rid in sorted(self._descendants({e["record_id"]})):
                        rec = self.records.get(rid)
                        if rec and not rec.revoked:
                            rec.revoked = True; rec.tombstone = True
                            applied.append(rid)
                            self.revocation_log.append(
                                dict(e, record_id=rid, seq=len(self.revocation_log) + 1))
                else:
                    raise ValueError(f"log entry has neither principal nor record_id: {e!r}")
            except Exception as exc:  # per-entry containment, by design
                errors.append({"entry": e, "error": f"{type(exc).__name__}: {exc}"})
        return {"applied": applied, "errors": errors}

    def apply_revocation_log(self, entries: Iterable[dict]) -> list[str]:
        """Applied ids only (see _detailed for per-entry errors)."""
        return self.apply_revocation_log_detailed(entries)["applied"]

# ---------------------------------------------------------------- transactions
class Transaction:
    """Atomic multi-record write: validate everything, then apply all.

    Any failure (permission, secret, version, lease) aborts with zero
    records applied. Optimistic concurrency via expected_version.
    """

    def __init__(self, store: Store, principal: str):
        self.store, self.principal = store, principal
        self.staged: list[tuple[Record, Optional[int]]] = []
        self.deletes: list[str] = []
        self.state = "open"

    def put(self, rec: Record, expected_version: Optional[int] = None) -> "Transaction":
        self.staged.append((rec, expected_version)); return self

    def delete(self, record_id: str) -> "Transaction":
        self.deletes.append(record_id); return self

    def rollback(self) -> None:
        self.staged, self.deletes, self.state = [], [], "rolled_back"

    def commit(self, now: Optional[float] = None) -> list[Record]:
        if self.state != "open":
            raise TransactionAborted(f"transaction is {self.state}")
        # Phase 1: validate all (incl. duplicate ids inside the txn).
        ids = [r.id for r, _ in self.staged]
        if len(ids) != len(set(ids)):
            self.state = "aborted"
            raise TransactionAborted("duplicate record id in transaction")
        try:
            for rec, ev in self.staged:
                self.store._validate_put(rec, self.principal, now=now, expected_version=ev)
            for rid in self.deletes:
                rec = self.store.records.get(rid)
                if rec and not self.store.can_write(rec, self.principal, now):
                    raise PermissionDenied(f"{self.principal} cannot delete {rid}")
        except Exception as exc:
            self.state = "aborted"
            raise TransactionAborted(str(exc)) from exc
        # Phase 2: apply all under a snapshot; any failure restores the
        # store exactly (records, journal, clocks) — truly atomic.
        snapshot = (copy.deepcopy(self.store.records),
                    copy.deepcopy(self.store.journal),
                    self.store._lamport, self.store._fencing)
        try:
            applied = [self.store.put(rec, self.principal, now=now, expected_version=ev)
                       for rec, ev in self.staged]
            for rid in self.deletes:
                rec = self.store.records.get(rid)
                if rec:
                    rec.tombstone = True
        except Exception as exc:
            (self.store.records, self.store.journal,
             self.store._lamport, self.store._fencing) = snapshot
            self.state = "aborted"
            raise TransactionAborted(str(exc)) from exc
        self.store.journal.append({"op": "txn_commit", "by": self.principal,
                                    "puts": ids, "deletes": list(self.deletes)})
        self.state = "committed"
        return applied

    def __enter__(self) -> "Transaction": return self
    def __exit__(self, exc_type, *_) -> bool:
        if exc_type is not None:
            self.rollback()
        return False

# ---------------------------------------------------------------- contradiction
@dataclass
class Claim:
    subject: str
    predicate: str
    obj: Any
    author: str
    trust: float = 0.5
    namespace: str = "default"
    polarity: bool = True            # False = negated claim
    valid_from: float = 0.0
    valid_to: float = math.inf
    numeric_tolerance: float = 0.0

def _claims_conflict(a: Claim, b: Claim) -> Optional[str]:
    if a.subject != b.subject or a.predicate != b.predicate:
        return None
    if a.valid_from >= b.valid_to or b.valid_from >= a.valid_to:
        return None  # disjoint validity windows: both can be true
    if a.polarity != b.polarity and a.obj == b.obj:
        return "polarity_flip"
    if a.polarity and b.polarity and a.obj != b.obj:
        if (isinstance(a.obj, (int, float)) and isinstance(b.obj, (int, float))
                and abs(a.obj - b.obj) <= max(a.numeric_tolerance, b.numeric_tolerance)):
            return None
        return "value_conflict"
    return None

def _effective_weights(claims: list[Claim], now: Optional[float] = None) -> dict[Any, float]:
    """Trust weight per distinct object, capped per author and per
    namespace so a sybil flood cannot outvote an established source."""
    per_author: dict[tuple, float] = {}
    negated: dict[Any, float] = {}
    for c in claims:
        if now is not None and not (c.valid_from <= now < c.valid_to):
            continue  # expired / not-yet-valid claims carry no weight
        trust = c.trust if isinstance(c.trust, (int, float)) and c.trust == c.trust else 0.0
        trust = max(0.0, min(1.0, trust))
        obj = c.obj if not isinstance(c.obj, (dict, list)) else canonical(c.obj)
        if not c.polarity:
            negated[obj] = max(negated.get(obj, 0.0), trust)
            continue
        k = (obj, c.author)
        per_author[k] = max(per_author.get(k, 0.0), trust)  # repeats add nothing
    # Per (object, namespace): strongest author counts in full, extra
    # authors in the same namespace add only a small corroboration bonus,
    # capped at 1.0. Independent namespaces each contribute, so real
    # cross-agent corroboration beats a same-namespace sybil flood.
    # Per (object, namespace): strongest author full, extra authors in
    # the same namespace a small bonus. Across namespaces corroboration
    # counts but with diminishing returns (30% of each extra namespace,
    # capped), so minting sybil namespaces cannot linearly outvote an
    # established source, while real cross-agent agreement still wins.
    author_ns = {}
    for c in claims:
        author_ns.setdefault(c.author, c.namespace)
    by_obj_ns: dict[tuple, list[float]] = {}
    for (obj, author), w in per_author.items():
        by_obj_ns.setdefault((obj, author_ns.get(author, "default")), []).append(w)
    per_obj: dict[Any, list[float]] = {}
    for (obj, _ns), ws in by_obj_ns.items():
        per_obj.setdefault(obj, []).append(min(1.0, max(ws) + 0.05 * (len(ws) - 1)))
    weights: dict[Any, float] = {}
    for obj, contribs in per_obj.items():
        contribs.sort(reverse=True)
        weights[obj] = contribs[0] + min(0.3, 0.3 * sum(contribs[1:]))
        if obj in negated:  # a negated claim actively discounts its object
            weights[obj] = max(0.0, weights[obj] - negated[obj])
    return {k: v for k, v in weights.items() if v > 0}

def detect_contradictions(claims: list[Claim]) -> list[dict]:
    out = []
    for i, a in enumerate(claims):
        for b in claims[i + 1:]:
            kind = _claims_conflict(a, b)
            if kind:
                out.append({"kind": kind, "subject": a.subject,
                            "predicate": a.predicate,
                            "a": (a.author, a.obj, a.trust),
                            "b": (b.author, b.obj, b.trust)})
    return out

def resolve_contradiction(claims: list[Claim], now: Optional[float] = None) -> dict:
    """Resolve one subject/predicate group. Adversarial = a low-weight
    challenger against a well-established value; close calls need review
    instead of a silent coin flip."""
    weights = _effective_weights(claims, now=now)
    if not weights:
        return {"winner": None, "confidence": 0.0, "needs_review": True,
                "adversarial": False, "weights": {}}
    ranked = sorted(weights.items(), key=lambda kv: -kv[1])
    winner, top = ranked[0]
    second = ranked[1][1] if len(ranked) > 1 else 0.0
    total = sum(weights.values())
    confidence = top / total if total else 0.0
    # Adversarial shape: many low-trust challengers against an established
    # value, or a negligible-weight challenger. Effective weight alone
    # hides the flood because the sybil cap already discounted it.
    def _group(obj):
        cs = [c for c in claims if c.polarity and
              (c.obj if not isinstance(c.obj, (dict, list)) else canonical(c.obj)) == obj]
        authors = {c.author for c in cs}
        avg_trust = (sum(max(x.trust for x in cs if x.author == a) for a in authors)
                     / len(authors)) if authors else 0.0
        return authors, avg_trust
    adversarial = bool(second and second < 0.35 * top and top >= 0.8)
    if len(ranked) > 1:
        win_authors, win_trust = _group(winner)
        chal_authors, chal_trust = _group(ranked[1][0])
        if (len(chal_authors) >= 3 * max(1, len(win_authors))
                and chal_trust < 0.6 * win_trust):
            adversarial = True
    return {"winner": winner, "confidence": round(confidence, 4),
            "needs_review": confidence < 0.65,
            "adversarial": adversarial,
            "weights": {str(k): round(v, 4) for k, v in weights.items()}}

# ---------------------------------------------------------------- verification
class AgentRegistry:
    """HMAC attestation keys per agent (prototype; real deployment: PKI)."""
    def __init__(self, admin_key: Optional[str] = None):
        self._keys: dict[str, bytes] = {}
        self._admin_key = admin_key.encode() if admin_key else None

    def register(self, agent: str, key: str, *, registrar_key: Optional[str] = None,
                 current_key: Optional[str] = None) -> None:
        """First registration is first-come (or admin-gated if admin_key set);
        an existing name can never be overwritten without proving the current
        key (rotation) or the admin key — no forging another agent's quorum."""
        if agent in self._keys:
            ok_admin = self._admin_key and registrar_key and hmac.compare_digest(
                self._admin_key, registrar_key.encode())
            ok_current = current_key and hmac.compare_digest(
                self._keys[agent], current_key.encode())
            if not (ok_admin or ok_current):
                raise PermissionDenied(f"agent {agent!r} already registered")
        elif self._admin_key:
            if not (registrar_key and hmac.compare_digest(
                    self._admin_key, registrar_key.encode())):
                raise PermissionDenied("registration requires registrar key")
        self._keys[agent] = key.encode()

    def sign(self, agent: str, record: Record) -> dict:
        if agent not in self._keys:
            raise PermissionDenied(f"unregistered agent {agent}")
        msg = f"{record.id}:{record.content_hash()}".encode()
        sig = hmac.new(self._keys[agent], msg, hashlib.sha256).hexdigest()
        return {"agent": agent, "record_id": record.id,
                "content_hash": record.content_hash(), "signature": sig}

    def verify(self, attestation: dict, record: Record) -> bool:
        agent = attestation.get("agent")
        if agent not in self._keys:
            return False
        if attestation.get("record_id") != record.id:
            return False
        if attestation.get("content_hash") != record.content_hash():
            return False  # attests to different content than presented
        expected = self.sign(agent, record)["signature"]
        return hmac.compare_digest(expected, attestation.get("signature", ""))

def verify_quorum(registry: AgentRegistry, record: Record,
                  attestations: list[dict], k: int) -> dict:
    """k distinct non-author agents must attest to the exact content."""
    if isinstance(k, bool) or not isinstance(k, int) or k < 1:
        raise ValueError("quorum k must be an integer >= 1")
    valid, seen = [], set()
    for att in attestations:
        agent = att.get("agent")
        if agent in seen or agent == record.author or agent == record.origin_author:
            continue  # self-attestation and duplicates never count
        if registry.verify(att, record):
            seen.add(agent); valid.append(agent)
    return {"ok": len(valid) >= k, "valid_attestors": sorted(valid),
            "needed": k, "have": len(valid)}

def promote_observation(store: Store, registry: AgentRegistry, record_id: str,
                        attestations: list[dict], k: int = 2) -> Record:
    """Observation -> assertion only via quorum (observation separation).
    The promoted assertion keeps provenance pointing at the observation."""
    if isinstance(k, bool) or not isinstance(k, int) or k < 1:
        raise ValueError("quorum k must be an integer >= 1")
    obs = store.records.get(record_id)
    if obs is None or obs.kind != "observation":
        raise ValueError(f"{record_id} is not an observation")
    if obs.quarantined or obs.revoked or obs.tombstone:
        raise PermissionDenied("quarantined/revoked observation cannot be promoted")
    verdict = verify_quorum(registry, obs, attestations, k)
    if not verdict["ok"]:
        raise PermissionDenied(
            f"quorum not met: {verdict['have']}/{k} valid attestors")
    assertion = replace(obs, id=obs.id + ":asserted", kind="assertion",
                        provenance=(obs.id,), quarantined=False, vv=dict(obs.vv))
    # Through put(): permission, lease, secret and poisoning screens apply
    # and the lamport clock ticks — no direct store.records write.
    stored = store.put(assertion, obs.author)
    store.journal.append({"op": "promote", "from": obs.id,
                          "attestors": verdict["valid_attestors"]})
    return stored

# ---------------------------------------------------------------- federation
def arbitrate_conflict(local: Record, remote: Record, policy: str = "lww",
                       store: Optional[Store] = None) -> dict:
    """Pick a winner for two versions of one qualified key.
    Policies: lww (lamport, then author tiebreak), trust, manual (queue)."""
    if local.qualified_key != remote.qualified_key:
        raise ValueError("conflict arbitration needs the same qualified key")
    if local.content_hash() == remote.content_hash():
        return {"winner": local, "policy": policy, "conflict": False}
    if policy == "manual":
        entry = {"qkey": local.qualified_key, "local": local.id,
                 "remote": remote.id, "reason": "manual_arbitration"}
        if store is not None:
            store.conflict_queue.append(entry)
        return {"winner": None, "policy": policy, "conflict": True, "queued": entry}
    if policy == "trust":
        if local.trust != remote.trust:
            winner = local if local.trust > remote.trust else remote
        else:
            winner = local if (local.lamport, local.author) >= (remote.lamport, remote.author) else remote
    elif policy == "lww":
        winner = local if (local.lamport, local.author) >= (remote.lamport, remote.author) else remote
    else:
        raise ValueError(f"unknown policy {policy!r}")
    return {"winner": winner, "policy": policy, "conflict": True,
            "loser": remote if winner is local else local}

def import_federated(store: Store, remote: Record, *, into_namespace: str,
                     principal: str, policy: str = "lww",
                     now: Optional[float] = None) -> dict:
    """Import a peer record: namespace remapped, attribution preserved,
    observation stays observation, secrets/poison still screened, and
    write permission in the target namespace is required."""
    local = replace(remote, namespace=into_namespace,
                    origin_author=remote.origin_author or remote.author,
                    origin_namespace=remote.origin_namespace or remote.namespace,
                    author=principal)
    # Screen before anything lands, even if it will lose arbitration.
    findings = contains_secret(local.value)
    if findings:
        raise SecretDetected(f"federated record carries secret: {[f.kind for f in findings]}")
    # Stricter than a local put: importing into a namespace needs an
    # explicit write grant (or admin, or one's own namespace), because
    # local.author is rewritten to the importer for the write path.
    if not (store.is_admin(principal) or into_namespace == principal
            or store._has_grant(principal, into_namespace, "write", now)):
        raise PermissionDenied(f"{principal} cannot import into {into_namespace}")
    local = replace(local, trust=min(local.trust, 0.5))  # unattested trust cap
    existing = next((r for r in store.records.values()
                     if r.qualified_key == local.qualified_key and not r.tombstone), None)
    if existing is not None and existing.id == local.id \
            and existing.content_hash() != local.content_hash():
        verdict = arbitrate_conflict(existing, local, policy, store)
        if verdict["winner"] is None:
            return {"status": "queued", **{k: v for k, v in verdict.items() if k != "winner"}}
        if verdict["winner"] is existing:
            return {"status": "kept_local", "winner_id": existing.id}
        existing.tombstone = True
        local = replace(local, id=local.id + ":fed")
    elif existing is not None and existing.id != local.id:
        verdict = arbitrate_conflict(existing, local, policy, store)
        if verdict["winner"] is None:
            return {"status": "queued", **{k: v for k, v in verdict.items() if k != "winner"}}
        if verdict["winner"] is existing:
            return {"status": "kept_local", "winner_id": existing.id}
        existing.tombstone = True
    stored = store.put(local, principal, now=now)
    return {"status": "imported", "record": stored,
            "attribution": (stored.origin_author, stored.origin_namespace)}

# ---------------------------------------------------------------- CRDT-ish sync
def _check_vv(vv: dict) -> dict:
    out = {}
    for k, v in (vv or {}).items():
        if isinstance(v, bool) or not isinstance(v, int) or v < 0:
            raise ValueError(f"bad version vector entry {k!r}: {v!r}")
        out[k] = v
    return out

def vv_merge(a: dict, b: dict) -> dict:
    a, b = _check_vv(a), _check_vv(b)
    return {k: max(a.get(k, 0), b.get(k, 0)) for k in set(a) | set(b)}

def vv_dominates(a: dict, b: dict) -> bool:
    """a >= b componentwise and strictly greater somewhere (or equal)."""
    return all(a.get(k, 0) >= v for k, v in b.items())

def vv_concurrent(a: dict, b: dict) -> bool:
    return not vv_dominates(a, b) and not vv_dominates(b, a)

@dataclass
class LWWRegister:
    value: Any = None
    lamport: int = 0
    author: str = ""

    def set(self, value: Any, lamport: int, author: str) -> "LWWRegister":
        # Deterministic tiebreak on canonical value: merge order cannot
        # change the outcome even for same (lamport, author).
        if (lamport, author, canonical(value)) > \
                (self.lamport, self.author, canonical(self.value)):
            self.value, self.lamport, self.author = value, lamport, author
        return self

    def merge(self, other: "LWWRegister") -> "LWWRegister":
        key = lambda r: (r.lamport, r.author, canonical(r.value))
        winner = self if key(self) >= key(other) else other
        return LWWRegister(copy.deepcopy(winner.value), winner.lamport, winner.author)

class ORSet:
    """Observed-remove set: a concurrent add beats a remove of older dots."""
    def __init__(self):
        self.adds: dict[Any, set] = {}
        self.removed_dots: set = set()

    def add(self, elem: Any, dot: tuple) -> None:
        self.adds.setdefault(elem, set()).add(dot)

    def remove(self, elem: Any) -> None:
        self.removed_dots |= self.adds.get(elem, set())

    def elements(self) -> set:
        return {e for e, dots in self.adds.items() if dots - self.removed_dots}

    def merge(self, other: "ORSet") -> "ORSet":
        out = ORSet()
        for src in (self, other):
            for e, dots in src.adds.items():
                out.adds.setdefault(e, set()).update(dots)
            out.removed_dots |= src.removed_dots
        return out

class GCounter:
    def __init__(self, counts: Optional[dict] = None):
        self.counts = {}
        for agent, n in (counts or {}).items():
            if isinstance(n, bool) or not isinstance(n, int) or n < 0:
                raise ValueError("G-counter counts must be non-negative ints")
            self.counts[agent] = n

    def increment(self, agent: str, by: int = 1) -> None:
        if by < 0: raise ValueError("G-counter only grows")
        self.counts[agent] = self.counts.get(agent, 0) + by

    def value(self) -> int:
        return sum(self.counts.values())

    def merge(self, other: "GCounter") -> "GCounter":
        return GCounter(vv_merge(self.counts, other.counts))

def compute_delta(records: Iterable[Record], peer_vv: dict) -> list[Record]:
    """Incremental sync: only records the peer's version vector lacks.
    Tombstones/revocations travel too, or deletes would resurrect."""
    return [r for r in records if not vv_dominates(peer_vv, r.vv) or r.tombstone]

def apply_delta(store: Store, delta: list[Record], *, principal: str,
                policy: str = "lww") -> dict:
    """Merge a peer delta. Idempotent: re-applying changes nothing.
    Every record is screened first (permission for principal, secrets,
    poisoning with store-derived trust, self-declared trust capped);
    a secret or permission failure aborts the whole delta unapplied."""
    if principal in store.revoked_principals:
        raise PermissionDenied(f"{principal} is revoked")
    screened = []
    for remote in delta:
        # Permission derives ONLY from the authenticated principal's
        # own rights (admin / own namespace / write grant). Record
        # fields the peer controls (author, origin_author, trust)
        # confer NOTHING — author-spoofing must not open namespaces.
        if not (store.is_admin(principal)
                or remote.namespace == principal
                or store._has_grant(principal, remote.namespace, "write")):
            raise PermissionDenied(
                f"{principal} cannot sync into {remote.namespace}")
        findings = contains_secret(remote.value)
        if findings:
            raise SecretDetected(
                f"delta record {remote.id} carries secret: {[f.kind for f in findings]}")
        if remote.kind not in ("observation", "assertion", "instruction") \
                or remote.visibility not in ("private", "namespace", "public") \
                or not remote.id or not remote.author:
            raise ValueError(f"delta record {remote.id!r} has invalid fields")
        _check_vv(remote.vv)
        if not (isinstance(remote.trust, (int, float))
                and remote.trust == remote.trust and 0.0 <= remote.trust <= 1.0):
            raise ValueError(f"delta record {remote.id} has invalid trust")
        lease = store.leases.get(remote.qualified_key)
        if lease and lease.expires_at > time.time() and lease.holder != principal:
            raise LeaseHeld(f"{remote.qualified_key} leased by {lease.holder}")
        text = remote.value if isinstance(remote.value, str) else canonical(remote.value)
        verdict = score_poisoning(
            text, source_trust=store.effective_trust(remote, principal))
        screened.append(replace(
            remote, trust=min(remote.trust, store.effective_trust(remote, principal)),
            quarantined=remote.quarantined or verdict.action == "quarantine"))
    delta = screened
    applied, skipped, queued = [], [], []
    for remote in delta:
        existing = store.records.get(remote.id)
        if existing is None:
            by_key = next((r for r in store.records.values()
                            if r.qualified_key == remote.qualified_key
                            and not r.tombstone), None)
            if by_key is not None:
                verdict = arbitrate_conflict(by_key, remote, policy, store)
                if verdict["winner"] is None:
                    queued.append(remote.qualified_key); continue
                if verdict["winner"] is by_key:
                    skipped.append(remote.id); continue
                by_key.tombstone = True
            store.records[remote.id] = copy.deepcopy(remote)
            applied.append(remote.id)
            continue
        if vv_dominates(existing.vv, remote.vv) and existing.content_hash() == remote.content_hash():
            skipped.append(remote.id); continue
        if vv_concurrent(existing.vv, remote.vv):
            verdict = arbitrate_conflict(existing, remote, policy, store)
            if verdict["winner"] is None:
                queued.append(remote.qualified_key); continue
            winner = verdict["winner"]
            merged = replace(winner, vv=vv_merge(existing.vv, remote.vv),
                             tombstone=existing.tombstone or remote.tombstone,
                             revoked=existing.revoked or remote.revoked)
            store.records[remote.id] = merged
            applied.append(remote.id)
        elif vv_dominates(remote.vv, existing.vv):
            store.records[remote.id] = replace(
                remote, tombstone=existing.tombstone or remote.tombstone,
                revoked=existing.revoked or remote.revoked)
            applied.append(remote.id)
        else:
            skipped.append(remote.id)
    return {"applied": applied, "skipped": skipped, "queued": queued}

# ---------------------------------------------------------------- transfer pkg
LOCAL_SCHEMA = "1.2"
_KNOWN_FIELDS = {"id", "namespace", "key", "value", "author", "kind",
                 "visibility", "trust", "provenance", "modality",
                 "origin_author", "origin_namespace", "importance"}

def _parse_version(v: str) -> tuple[int, int, int]:
    parts = (v.split(".") + ["0", "0", "0"])[:3]
    return tuple(int(p) for p in parts)  # type: ignore[return-value]

def check_compatibility(pkg_version: str, local_version: str = LOCAL_SCHEMA) -> dict:
    """Semver-ish: major mismatch rejects; newer minor imports with
    unknown fields stripped; older minor imports with defaults filled."""
    pmaj, pmin, _ = _parse_version(pkg_version)
    lmaj, lmin, _ = _parse_version(local_version)
    if pmaj != lmaj:
        return {"status": "reject",
                "reason": f"major schema {pmaj} != local {lmaj}"}
    if pmin > lmin:
        return {"status": "downgrade",
                "reason": f"package minor {pmin} > local {lmin}: strip unknown fields"}
    if pmin < lmin:
        return {"status": "upgrade",
                "reason": f"package minor {pmin} < local {lmin}: fill defaults"}
    return {"status": "ok", "reason": "exact schema match"}

def export_package(records: list[Record], *, schema_version: str = LOCAL_SCHEMA,
                   capabilities: Iterable[str] = (),
                   signing_key: Optional[str] = None, signer: Optional[str] = None) -> dict:
    payload = [{
        "id": r.id, "namespace": r.namespace, "key": r.key, "value": r.value,
        "author": r.author, "kind": r.kind, "visibility": r.visibility,
        "trust": r.trust, "provenance": list(r.provenance),
        "modality": r.modality, "origin_author": r.origin_author,
        "origin_namespace": r.origin_namespace, "importance": r.importance,
    } for r in records if not r.tombstone and not r.revoked]
    for item in payload:  # never export a secret, even by accident
        findings = contains_secret(item["value"])
        if findings:
            raise SecretDetected(f"refusing to export {item['id']}: secret present")
    # Tombstones travel in packages too, or package peers resurrect deletes.
    tombstones = [{"id": r.id, "namespace": r.namespace, "key": r.key,
                   "author": r.author, "kind": r.kind, "vv": dict(r.vv),
                   "revoked": r.revoked}
                  for r in records if r.tombstone or r.revoked]
    manifest = {"schema_version": schema_version,
                "capabilities": sorted(capabilities),
                "record_count": len(payload),
                "tombstone_count": len(tombstones)}
    # Unkeyed checksum = corruption detection only. Authenticity needs the
    # optional HMAC signature below (signing_key); import can require it.
    manifest["checksum"] = sha256_hex(canonical(
        {"records": payload, "tombstones": tombstones}))
    if signing_key:
        manifest["signer"] = signer
        manifest["signature"] = hmac.new(
            signing_key.encode(),
            canonical({"manifest": {k: v for k, v in manifest.items()
                                    if k != "signature"},
                       "records": payload, "tombstones": tombstones}).encode(),
            hashlib.sha256).hexdigest()
    return {"manifest": manifest, "records": payload, "tombstones": tombstones}

def import_package(pkg: dict, *, local_version: str = LOCAL_SCHEMA,
                   supported_capabilities: Iterable[str] = (),
                   into_namespace: Optional[str] = None,
                   verify_key: Optional[str] = None,
                   require_signature: bool = False) -> dict:
    manifest, payload = pkg.get("manifest", {}), pkg.get("records", [])
    tombstones = pkg.get("tombstones", [])
    compat = check_compatibility(manifest.get("schema_version", "0.0"), local_version)
    if compat["status"] == "reject":
        raise IncompatiblePackage(compat["reason"])
    # Accept new checksum (records+tombstones) and legacy (records only).
    if manifest.get("checksum") not in (
            sha256_hex(canonical({"records": payload, "tombstones": tombstones})),
            sha256_hex(canonical(payload))):
        raise IncompatiblePackage("checksum mismatch: package corrupted or tampered")
    signed = bool(manifest.get("signature"))
    if require_signature and not signed:
        raise IncompatiblePackage("unsigned package rejected (require_signature)")
    if signed and verify_key:
        expected = hmac.new(
            verify_key.encode(),
            canonical({"manifest": {k: v for k, v in manifest.items()
                                    if k != "signature"},
                       "records": payload, "tombstones": tombstones}).encode(),
            hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, manifest["signature"]):
            raise IncompatiblePackage("signature mismatch: forged or tampered package")
    attested = signed and bool(verify_key)
    if manifest.get("record_count", len(payload)) != len(payload):
        raise IncompatiblePackage("record_count mismatch")
    if manifest.get("tombstone_count", len(tombstones)) != len(tombstones):
        raise IncompatiblePackage("tombstone_count mismatch")
    if require_signature and not verify_key:
        raise IncompatiblePackage(
            "require_signature needs verify_key (any signature would pass)")
    seen_ids, seen_qkeys = set(), set()
    for item in payload:
        if not isinstance(item, dict) or not all(
                isinstance(item.get(f), str) and item.get(f)
                for f in ("id", "namespace", "key", "author")):
            raise IncompatiblePackage("package record missing id/namespace/key/author")
        if item.get("kind", "assertion") not in ("observation", "assertion", "instruction"):
            raise IncompatiblePackage(f"bad kind in package record {item['id']}")
        if item.get("visibility", "private") not in ("private", "namespace", "public"):
            raise IncompatiblePackage(f"bad visibility in package record {item['id']}")
        trust = item.get("trust", 0.5)
        if not (isinstance(trust, (int, float)) and not isinstance(trust, bool)
                and trust == trust and 0.0 <= trust <= 1.0):
            raise IncompatiblePackage(f"bad trust in package record {item['id']}")
        qkey = f"{into_namespace or item['namespace']}:{item['key']}"
        if item["id"] in seen_ids or qkey in seen_qkeys:
            raise IncompatiblePackage(f"duplicate id/qkey in package: {item['id']}")
        seen_ids.add(item["id"]); seen_qkeys.add(qkey)
    missing_caps = set(manifest.get("capabilities", [])) - set(supported_capabilities)
    if missing_caps:
        raise IncompatiblePackage(f"unsupported capabilities: {sorted(missing_caps)}")
    records, stripped = [], []
    for item in payload:
        unknown = set(item) - _KNOWN_FIELDS
        if unknown:
            stripped.append({"id": item.get("id"), "fields": sorted(unknown)})
        clean = {k: v for k, v in item.items() if k in _KNOWN_FIELDS}
        findings = contains_secret(clean.get("value"))
        if findings:
            raise SecretDetected(f"package record {clean.get('id')} carries a secret")
        records.append(Record(
            id=clean["id"], namespace=into_namespace or clean["namespace"],
            key=clean["key"], value=clean["value"], author=clean["author"],
            kind=clean.get("kind", "assertion"),
            visibility=clean.get("visibility", "private"),
            # Self-declared trust/author are unattested unless HMAC-verified.
            trust=clean.get("trust", 0.5) if attested else min(clean.get("trust", 0.5), 0.5),
            provenance=tuple(clean.get("provenance", ())),
            modality=clean.get("modality", "text"),
            origin_author=clean.get("origin_author") or clean["author"],
            origin_namespace=clean.get("origin_namespace") or clean["namespace"],
            importance=clean.get("importance", 0.5)))
    for t in tombstones:
        if not isinstance(t, dict) or not all(
                isinstance(t.get(f), str) and t.get(f)
                for f in ("id", "namespace", "key")):
            raise IncompatiblePackage("package tombstone missing id/namespace/key")
        _check_vv(t.get("vv", {}))
    dead = [Record(id=t["id"], namespace=into_namespace or t["namespace"],
                   key=t["key"], value=None, author=t.get("author", ""),
                   kind=t.get("kind", "assertion"), tombstone=True,
                   revoked=bool(t.get("revoked")), vv=dict(t.get("vv", {})))
            for t in tombstones]
    return {"records": records, "tombstones": dead, "compatibility": compat,
            "stripped": stripped, "attested": attested,
            "signer": manifest.get("signer")}

# ---------------------------------------------------------------- cross-modal
@dataclass(frozen=True)
class CrossRef:
    target_id: str
    modality: str            # text | image | audio | code | table
    relation: str            # depicts | transcribes | implements | cites | derived_from
    sha256: Optional[str] = None

_ALLOWED_RELATIONS = {
    ("text", "image"): {"depicts", "cites"},
    ("text", "audio"): {"transcribes", "cites"},
    ("text", "code"): {"implements", "cites"},
    ("text", "text"): {"cites", "derived_from"},
    ("image", "text"): {"depicts", "derived_from"},
    ("audio", "text"): {"transcribes", "derived_from"},
    ("code", "text"): {"implements", "cites"},
    ("code", "code"): {"derived_from", "cites"},
    ("table", "text"): {"cites", "derived_from"},
    ("text", "table"): {"cites"},
}

def validate_refs(record: Record, registry: dict[str, dict]) -> list[dict]:
    """registry: id -> {modality, sha256, refs:[target_ids]}.
    Reports dangling refs, hash mismatches, illegal modality relations,
    and reference cycles reachable from this record."""
    problems = []
    for ref in record.refs:
        r = ref if isinstance(ref, CrossRef) else CrossRef(**ref)
        target = registry.get(r.target_id)
        if target is None:
            problems.append({"kind": "dangling", "target": r.target_id}); continue
        if target.get("modality") != r.modality:
            problems.append({"kind": "modality_mismatch", "target": r.target_id,
                             "expected": r.modality, "actual": target.get("modality")})
        if r.sha256 and target.get("sha256") and r.sha256 != target["sha256"]:
            problems.append({"kind": "hash_mismatch", "target": r.target_id})
        allowed = _ALLOWED_RELATIONS.get((record.modality, r.modality), set())
        if r.relation not in allowed:
            problems.append({"kind": "illegal_relation", "target": r.target_id,
                             "relation": r.relation,
                             "from_modality": record.modality,
                             "to_modality": r.modality})
    # Cycle detection over the registry graph, starting at this record.
    graph = {rid: list(info.get("refs", [])) for rid, info in registry.items()}
    graph[record.id] = [r.target_id if isinstance(r, CrossRef) else r["target_id"]
                        for r in record.refs]
    visiting, done = set(), set()
    def dfs(node: str, path: list[str]) -> None:
        if node in done: return
        if node in visiting:
            problems.append({"kind": "cycle", "path": path + [node]}); return
        visiting.add(node)
        for nxt in graph.get(node, []):
            dfs(nxt, path + [node])
        visiting.discard(node); done.add(node)
    dfs(record.id, [])
    return problems

# ---------------------------------------------------------------- economics
@dataclass
class RetentionItem:
    id: str
    size_bytes: int
    age_days: float
    access_count: int = 0
    importance: float = 0.5
    pinned: bool = False
    legal_hold: bool = False
    sole_provenance: bool = False   # deleting breaks attribution chain

    @property
    def protected(self) -> bool:
        return self.pinned or self.legal_hold or self.sole_provenance

    def value(self) -> float:
        recency = math.exp(-self.age_days / 180.0)
        return self.importance * (1.0 + math.log1p(self.access_count)) * (0.3 + 0.7 * recency)

def retention_plan(items: list[RetentionItem], budget_bytes: int,
                   *, cost_per_gb_month: float = 0.02) -> dict:
    """Greedy value-density knapsack under a byte budget. Protected items
    are always kept (and flagged if they alone bust the budget); the rest
    are archived (valuable but cold) or deleted (low value), large cold
    items are compaction candidates first."""
    protected = [i for i in items if i.protected]
    rest = sorted((i for i in items if not i.protected),
                  key=lambda i: -(i.value() / max(1, i.size_bytes)))
    keep = list(protected)
    used = sum(i.size_bytes for i in protected)
    decisions: dict[str, str] = {i.id: "keep_protected" for i in protected}
    for item in rest:
        if used + item.size_bytes <= budget_bytes:
            keep.append(item); used += item.size_bytes
            decisions[item.id] = "keep"
        elif item.size_bytes >= 1_000_000 and item.access_count <= 2 and item.importance >= 0.4:
            decisions[item.id] = "compact_then_archive"
        elif item.importance >= 0.6 or item.access_count >= 10:
            decisions[item.id] = "archive"
        else:
            decisions[item.id] = "delete"
    total = sum(i.size_bytes for i in items)
    # Only deleted bytes are freed. Archived/compacted bytes still exist
    # (cheaper tier, not zero) — counting them as freed overstates savings.
    deleted = sum(i.size_bytes for i in items if decisions[i.id] == "delete")
    archived = sum(i.size_bytes for i in items
                   if decisions[i.id] in ("archive", "compact_then_archive"))
    return {
        "decisions": decisions,
        "kept_bytes": used, "budget_bytes": budget_bytes,
        "over_budget": used > budget_bytes,
        "freed_bytes": deleted,
        "archived_bytes": archived,
        "monthly_saving": round(deleted / 1e9 * cost_per_gb_month, 6),
        "kept_value": round(sum(i.value() for i in keep), 4),
        "total_value": round(sum(i.value() for i in items), 4),
    }

# ---------------------------------------------------------------- failures
_FAILURE_RULES: list[tuple[str, re.Pattern, bool, str, str]] = [
    # category, pattern, retryable, severity, recommended action
    ("secret_leak", re.compile(r"(?i)secret (leak|leaked|exposed|compromised|in (the )?(repo|log|commit))|credential leak|private key exposed|(leaked|exposed|compromised) (api[_ -]?key|token|password|credential|secret)|(api[_ -]?key|token|password|credential|secret)s? (leaked|exposed|compromised)"), False, "critical", "revoke_and_rotate_immediately"),
    ("poisoning", re.compile(r"(?i)poison|injection attempt|quarantin"), False, "high", "quarantine_source_and_review"),
    ("rate_limit", re.compile(r"(?i)\b429\b|rate.?limit|too many requests"), False, "medium", "stop_all_calls_until_resumed"),
    ("auth", re.compile(r"(?i)\b401\b|unauthorized|invalid token|token expired"), False, "high", "reauthenticate"),
    ("permission", re.compile(r"(?i)\b403\b|forbidden|permission denied|not allowed"), False, "medium", "request_grant_or_stop"),
    ("conflict", re.compile(r"(?i)\b409\b|version conflict|concurrent modification|stale fencing"), True, "medium", "re_read_and_arbitrate"),
    ("validation", re.compile(r"(?i)\b400\b|validation|schema|malformed|invalid argument"), False, "low", "fix_input_do_not_retry"),
    ("not_found", re.compile(r"(?i)\b404\b|not found|no such"), False, "low", "check_identifier"),
    ("timeout", re.compile(r"(?i)timeout|timed out|deadline exceeded"), True, "medium", "retry_with_backoff_and_deadline"),
    ("network", re.compile(r"(?i)connection (?:reset|refused)|dns|network unreachable|econnreset"), True, "medium", "retry_with_backoff"),
    ("resource", re.compile(r"(?i)out of memory|\boom\b|disk full|no space"), False, "high", "free_resources_or_scale"),
    ("server_error", re.compile(r"(?i)\b5\d\d\b|internal server error|bad gateway|service unavailable"), True, "medium", "retry_with_backoff_capped"),
]

def classify_failure(message: str, *, status: Optional[int] = None) -> dict:
    text = f"{status} {message}" if status is not None else message
    for category, pat, retryable, severity, action in _FAILURE_RULES:
        if pat.search(text):
            return {"category": category, "retryable": retryable,
                    "severity": severity, "action": action}
    return {"category": "unknown", "retryable": False,
            "severity": "medium", "action": "capture_evidence_and_escalate"}

def summarize_failures(messages: list[str]) -> dict:
    counts: dict[str, int] = {}
    for m in messages:
        c = classify_failure(m)["category"]
        counts[c] = counts.get(c, 0) + 1
    dominant = max(counts, key=counts.get) if counts else None
    return {"counts": counts, "total": len(messages), "dominant": dominant}

# ---------------------------------------------------------------- optimization
@dataclass
class Proposal:
    title: str
    evidence: str
    expected_gain: float     # 0..1 relative
    risk: float              # 0..1
    requires_approval: bool
    guardrail: str

    @property
    def score(self) -> float:
        return round(self.expected_gain / (0.1 + self.risk), 4)

def propose_optimizations(metrics: dict) -> list[Proposal]:
    """Evidence-gated proposals only. Never applies anything, never
    proposes weakening auth/validation/secret scanning, and stays silent
    (one collect-metrics proposal) when samples are too few to conclude."""
    samples = metrics.get("samples", 0)
    if samples < 100:
        return [Proposal("collect_more_metrics",
                         f"only {samples} samples (<100): no conclusion is safe",
                         0.1, 0.05, False, "no change until evidence threshold met")]
    proposals: list[Proposal] = []
    hit = metrics.get("cache_hit_rate")
    if hit is not None and hit < 0.5:
        proposals.append(Proposal(
            "enlarge_or_warm_cache", f"cache_hit_rate={hit:.2f} over {samples} samples",
            round(0.5 - hit, 3), 0.2, False,
            "cache stays permission-keyed; no cross-principal sharing"))
    dup = metrics.get("duplicate_ratio", 0)
    if dup > 0.15:
        proposals.append(Proposal(
            "dedupe_records", f"duplicate_ratio={dup:.2f}",
            round(dup * 0.8, 3), 0.35, True,
            "keep provenance of merged records; dry-run manifest first"))
    p95 = metrics.get("p95_latency_ms", 0)
    if p95 > 500 and metrics.get("index_miss_rate", 0) > 0.3:
        proposals.append(Proposal(
            "add_index", f"p95={p95}ms index_miss_rate={metrics['index_miss_rate']:.2f}",
            0.4, 0.25, False,
            "index built over permission-filtered fields only"))
    cold = metrics.get("cold_ratio", 0)
    if cold > 0.6 and metrics.get("storage_cost_monthly", 0) > 0:
        proposals.append(Proposal(
            "tier_cold_records", f"cold_ratio={cold:.2f} cost=${metrics['storage_cost_monthly']}/mo",
            round(cold * 0.5, 3), 0.3, True,
            "protected/pinned/legal-hold records never tiered or deleted"))
    err = metrics.get("error_rate", 0)
    if err > 0.05:
        dominant = metrics.get("dominant_failure", "unknown")
        proposals.append(Proposal(
            f"fix_dominant_failure:{dominant}", f"error_rate={err:.3f} dominant={dominant}",
            round(min(0.6, err * 4), 3), 0.3, dominant in ("auth", "permission", "secret_leak"),
            "fix cause; do not retry harder against 429/auth failures"))
    quar = metrics.get("quarantine_rate", 0)
    if quar > 0.1:
        proposals.append(Proposal(
            "review_poisoning_sources", f"quarantine_rate={quar:.2f}",
            0.3, 0.2, True,
            "tighten source trust, never loosen quarantine threshold blindly"))
    # Hard guardrail: strip anything that would weaken a security control,
    # even if a future rule above is edited to suggest it.
    banned = ("disable_auth", "skip_validation", "disable_secret_scan",
              "loosen_permissions", "bypass_quorum")
    proposals = [p for p in proposals if not any(b in p.title for b in banned)]
    return sorted(proposals, key=lambda p: -p.score)
