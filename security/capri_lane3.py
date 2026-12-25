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

def _is_num(x: Any) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x)

def _is_int(x: Any) -> bool:
    return isinstance(x, int) and not isinstance(x, bool)

def _valid_principal(x: Any) -> bool:
    return isinstance(x, str) and bool(x.strip()) and x == x.strip()

def _valid_namespace(x: Any) -> bool:
    return _valid_principal(x) and ":" not in x

def _normalize(obj: Any, seen: frozenset = frozenset()) -> Any:
    """Strict JSON-like normalisation: no default=str type confusion,
    no NaN/inf, no circular structures, deterministic set order."""
    if obj is None or isinstance(obj, (bool, str)):
        return obj
    if _is_int(obj):
        return obj
    if isinstance(obj, float):
        if not math.isfinite(obj):
            raise ValueError("non-finite number is not canonicalisable")
        return obj
    if isinstance(obj, (list, tuple)):
        if id(obj) in seen:
            raise ValueError("circular structure is not canonicalisable")
        return [_normalize(v, seen | {id(obj)}) for v in obj]
    if isinstance(obj, (set, frozenset)):
        if id(obj) in seen:
            raise ValueError("circular structure is not canonicalisable")
        items = [_normalize(v, seen | {id(obj)}) for v in obj]
        return sorted(items, key=lambda v: json.dumps(v, sort_keys=True))
    if isinstance(obj, dict):
        if id(obj) in seen:
            raise ValueError("circular structure is not canonicalisable")
        out = {}
        for k, v in obj.items():
            if not isinstance(k, str):
                raise TypeError("canonical dict keys must be strings")
            out[k] = _normalize(v, seen | {id(obj)})
        return out
    raise TypeError(f"value of type {type(obj).__name__} is not canonicalisable")

def canonical(obj: Any) -> str:
    return json.dumps(_normalize(obj), sort_keys=True, separators=(",", ":"))

def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()

# ---------------------------------------------------------------- secrets
_SECRET_PATTERNS: list[tuple[str, re.Pattern, str]] = [
    ("private_key", re.compile(r"-----BEGIN (?:[A-Z0-9 ]* )?PRIVATE KEY(?: BLOCK)?-----"), "critical"),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "critical"),
    ("google_api_key", re.compile(r"\bAIza[A-Za-z0-9_-]{35}\b"), "critical"),
    ("gitlab_token", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b"), "critical"),
    ("npm_token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"), "critical"),
    ("pypi_token", re.compile(r"\bpypi-[A-Za-z0-9_-]{20,}\b"), "critical"),
    ("stripe_key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b"), "critical"),
    ("basic_auth", re.compile(r"(?i)\bauthorization\s*:\s*basic\s+[A-Za-z0-9+/=]{8,}"), "high"),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "critical"),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "critical"),
    ("openai_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b"), "critical"),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), "high"),
    ("bearer_token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{16,}"), "high"),
    ("credential_assignment", re.compile(
        r"(?i)\b(?:[a-z0-9]+[_-])*(?:api[_ -]?key|secret(?:[_-]?key)?|password|passwd|pwd|"
        r"client[_-]?secret|private[_-]?key|credential|access[_-]?token|auth[_-]?token|"
        r"refresh[_-]?token|session[_-]?token)['\"]?\s*[:=]\s*['\"]?[^\s'\",}]{4,}"), "high"),
    ("token_assignment", re.compile(
        r"(?i)\btoken['\"]?\s*[:=]\s*['\"]?[^\s'\",}]{8,}"), "high"),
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

_SECRET_KEY_RE = re.compile(
    r"(?:^|[_\- ])(?:api[_ -]?key|secret(?:[_ -]?key)?|password|passwd|pwd|"
    r"credential|private[_ -]?key)(?:$|[_\- ])|"
    r"(?:^|[_\- ])(?:access|auth|refresh|session|bearer)[_ -]?token(?:$|[_\- ])|"
    r"^token$", re.IGNORECASE)

def contains_secret(obj: Any) -> list[SecretFinding]:
    """Structured, circular-safe walk. A secret-named KEY with any
    non-trivial scalar value is a finding even when the value alone
    looks innocuous; keys themselves and bytes are scanned too."""
    findings: list[SecretFinding] = []
    seen: set[int] = set()
    stack: list[Any] = [obj]
    while stack:
        o = stack.pop()
        if isinstance(o, str):
            findings.extend(scan_secrets(o))
        elif isinstance(o, (bytes, bytearray)):
            findings.extend(scan_secrets(bytes(o).decode("utf-8", "ignore")))
        elif isinstance(o, dict):
            if id(o) in seen:
                continue
            seen.add(id(o))
            for k, v in o.items():
                if isinstance(k, str):
                    findings.extend(scan_secrets(k))
                    if _SECRET_KEY_RE.search(k) and v is not None \
                            and not isinstance(v, (dict, list, tuple, set, frozenset)) \
                            and str(v).lower() not in ("", "redacted", "example",
                                                       "placeholder", "none", "null") \
                            and len(str(v)) >= 4:
                        findings.append(SecretFinding("credential_key", "high", 0, 0,
                                                      _mask(str(v))))
                stack.append(v)
        elif isinstance(o, (list, tuple, set, frozenset)):
            if id(o) in seen:
                continue
            seen.add(id(o))
            stack.extend(o)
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
    if not isinstance(text, str):
        return PoisonVerdict(1.0, "quarantine", ("invalid_type",))
    if not _is_num(source_trust):
        source_trust = 0.0
    corroborators = corroborators if _is_int(corroborators) and corroborators > 0 else 0
    duplicate_count = duplicate_count if _is_int(duplicate_count) and duplicate_count > 0 else 0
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
    if not isinstance(text, str) or not _is_num(threshold) or not 0.0 <= threshold <= 1.0:
        raise ValueError("near_duplicate_count needs text and threshold in 0..1")
    t = _tokens(text)
    if not t: return 0
    n = 0
    for other in corpus:
        if not isinstance(other, str):
            continue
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
            "author": self.origin_author or self.author, "kind": self.kind,
            "visibility": self.visibility,
            "provenance": list(self.provenance) if isinstance(
                self.provenance, (list, tuple)) else [],
            "modality": self.modality}))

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

_KINDS = ("observation", "assertion", "instruction")
_VISIBILITIES = ("private", "namespace", "public")

def _validate_acl(value: Any, name: str) -> frozenset:
    # A bare string is NOT an ACL: "b" in "bob" would be a substring grant.
    if isinstance(value, (str, bytes)) or not isinstance(
            value, (set, frozenset, list, tuple)):
        raise ValueError(f"{name} must be a collection of principal names")
    out = frozenset(value)
    if any(not _valid_principal(x) for x in out):
        raise ValueError(f"{name} entries must be non-empty principal names")
    return out

def _validate_str_seq(value: Any, name: str) -> tuple:
    if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple, set, frozenset)):
        raise ValueError(f"{name} must be a sequence of strings")
    out = tuple(value)
    if any(not _valid_principal(x) for x in out):
        raise ValueError(f"{name} entries must be non-empty strings")
    return out

def _validate_refs_field(value: Any) -> tuple:
    if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
        raise ValueError("refs must be a list/tuple of CrossRef/dict")
    out = []
    for ref in value:
        if isinstance(ref, dict):
            if set(ref) - {"target_id", "modality", "relation", "sha256"} or \
                    not {"target_id", "modality", "relation"} <= set(ref):
                raise ValueError("ref dict needs target_id/modality/relation only")
            ref = CrossRef(ref["target_id"], ref["modality"], ref["relation"],
                           ref.get("sha256"))
        if not isinstance(ref, CrossRef):
            raise ValueError("refs entries must be CrossRef or dict")
        if not all(_valid_principal(x) for x in (ref.target_id, ref.modality, ref.relation)):
            raise ValueError("ref target_id/modality/relation must be non-empty strings")
        if ref.sha256 is not None and not _valid_principal(ref.sha256):
            raise ValueError("ref sha256 must be a non-empty string or None")
        out.append(ref)
    return tuple(out)

def _validate_record_fields(rec: Any) -> Record:
    """Full type/finite validation; returns a normalised copy.
    Every write path (put/delta/federation/package/txn) goes through
    this so type confusion cannot enter through a side door."""
    if not isinstance(rec, Record):
        raise ValueError("expected a Record")
    if not _valid_principal(rec.id):
        raise ValueError("record id must be a non-empty string")
    if not _valid_namespace(rec.namespace):
        raise ValueError("namespace must be non-empty without ':'")
    if not isinstance(rec.key, str) or not rec.key:
        raise ValueError("key must be a non-empty string")
    if not _valid_principal(rec.author):
        raise ValueError("author must be a non-empty string")
    if rec.kind not in _KINDS:
        raise ValueError(f"bad kind {rec.kind!r}")
    if rec.visibility not in _VISIBILITIES:
        raise ValueError(f"bad visibility {rec.visibility!r}")
    for num, name in ((rec.trust, "trust"), (rec.importance, "importance")):
        if not _is_num(num) or not 0.0 <= num <= 1.0:
            raise ValueError(f"{name} must be a finite number in 0..1")
    if rec.expires_at is not None and not _is_num(rec.expires_at):
        raise ValueError("expires_at must be finite or None")
    if not _is_num(rec.created_at) or rec.created_at < 0:
        raise ValueError("created_at must be a finite number >= 0")
    if not _is_int(rec.version) or rec.version < 1:
        raise ValueError("version must be an integer >= 1")
    if not _is_int(rec.lamport) or rec.lamport < 0:
        raise ValueError("lamport must be an integer >= 0")
    if not _is_int(rec.access_count) or rec.access_count < 0:
        raise ValueError("access_count must be an integer >= 0")
    for flag in ("tombstone", "revoked", "quarantined", "pinned", "legal_hold"):
        if not isinstance(getattr(rec, flag), bool):
            raise ValueError(f"{flag} must be a bool")
    if rec.origin_author is not None and not _valid_principal(rec.origin_author):
        raise ValueError("origin_author must be None or a non-empty string")
    if rec.origin_namespace is not None and not _valid_namespace(rec.origin_namespace):
        raise ValueError("origin_namespace must be None or a valid namespace")
    if not _valid_principal(rec.modality):
        raise ValueError("modality must be a non-empty string")
    try:
        _normalize(rec.value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"record value is not storable: {exc}") from exc
    return replace(rec, acl_read=_validate_acl(rec.acl_read, "acl_read"),
                   acl_write=_validate_acl(rec.acl_write, "acl_write"),
                   provenance=_validate_str_seq(rec.provenance, "provenance"),
                   refs=_validate_refs_field(rec.refs), vv=_check_vv(rec.vv))

def _record_secret_findings(rec: Record) -> list:
    """Secrets hide in metadata too: id/key/author/namespace/origin/
    ACL/provenance/refs/modality are all scanned, not just value."""
    meta = [rec.id, rec.namespace, rec.key, rec.author, rec.origin_author,
            rec.origin_namespace, rec.modality,
            *rec.acl_read, *rec.acl_write, *rec.provenance]
    for ref in rec.refs:
        meta += [ref.target_id, ref.modality, ref.relation]
    findings = contains_secret(rec.value)
    for item in meta:
        if isinstance(item, str):
            findings.extend(scan_secrets(item))
    return findings

def _check_now(now: Optional[float]) -> float:
    if now is None:
        return time.time()
    if not _is_num(now):
        raise ValueError("now must be a finite number")
    return float(now)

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
        if isinstance(admins, (str, bytes)):
            raise ValueError("admins must be a collection of principal names")
        admins = set(admins)
        if any(not _valid_principal(a) for a in admins):
            raise ValueError("admins must be non-empty principal names")
        self.records: dict[str, Record] = {}
        self.admins = admins
        self.revoked_ids: set[str] = set()  # ids revoked before arrival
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
        if not _valid_principal(principal) or principal in self.revoked_principals:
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
        if not _valid_principal(principal):
            raise ValueError("principal must be a non-empty string")
        if principal in self.revoked_principals:
            raise PermissionDenied("principal is revoked")
        self.admins.add(principal)

    def _require_admin(self, by: Optional[str]) -> None:
        if not self.is_admin(by):
            raise PermissionDenied(f"{by!r} is not an admin")

    def grant(self, principal: str, namespace: str, action: str,
              expires_at: Optional[float] = None, by: Optional[str] = None) -> None:
        if action not in ("read", "write", "admin"):
            raise ValueError(f"bad action {action!r}")
        if not _valid_principal(principal):
            raise ValueError("principal must be a non-empty string")
        if namespace != "*" and not _valid_namespace(namespace):
            raise ValueError("namespace must be '*' or a valid namespace")
        if expires_at is not None and not _is_num(expires_at):
            raise ValueError("expires_at must be finite or None")
        self._require_admin(by)
        if principal in self.revoked_principals:
            raise PermissionDenied("cannot grant to a revoked principal")
        if action == "admin" and principal == by and self.admins:
            raise PermissionDenied("admins cannot self-grant admin (circular trust)")
        self.grants.setdefault(principal, []).append(
            {"namespace": namespace, "action": action, "expires_at": expires_at})
        if action == "admin" and namespace == "*" and expires_at is None:
            self.admins.add(principal)  # same power as constructor admins

    def _has_grant(self, principal: str, namespace: str, action: str,
                   now: Optional[float] = None) -> bool:
        if not _valid_principal(principal) or principal in self.revoked_principals:
            return False
        now = _check_now(now)
        for g in self.grants.get(principal, []):
            if g["namespace"] in (namespace, "*") and g["action"] in (action, "admin"):
                exp = g["expires_at"]
                if exp is None or (_is_num(exp) and exp > now):
                    return True
        return False

    @staticmethod
    def _in_acl(acl: Any, principal: str) -> bool:
        # Defensive: a string ACL must never act as a substring grant,
        # even for records injected directly into store.records.
        return isinstance(acl, (set, frozenset, list, tuple)) and principal in acl

    def can_read(self, rec: Record, principal: str, now: Optional[float] = None) -> bool:
        if not _valid_principal(principal) or principal in self.revoked_principals:
            return False
        if self.is_admin(principal) or principal == rec.author:
            return True
        if self._in_acl(rec.acl_read, principal):
            return True
        if rec.visibility == "public":
            return True
        if rec.visibility == "namespace" and self._has_grant(principal, rec.namespace, "read", now):
            return True
        return self._has_grant(principal, rec.namespace, "read", now) and rec.visibility != "private"

    def can_write(self, rec: Record, principal: str, now: Optional[float] = None) -> bool:
        if not _valid_principal(principal) or principal in self.revoked_principals:
            return False
        return (self.is_admin(principal) or principal == rec.author
                or self._in_acl(rec.acl_write, principal)
                or self._has_grant(principal, rec.namespace, "write", now))

    # -- leases -----------------------------------------------------------
    def _lease_authorised(self, qkey: str, holder: str, now: float) -> bool:
        """A lease is a write lock: acquiring one needs write authority
        over the namespace/record, else anyone can DoS any key."""
        ns, _key = parse_qualified(qkey)
        if self.is_admin(holder) or ns == holder or \
                self._has_grant(holder, ns, "write", now):
            return True
        existing = next((r for r in self.records.values()
                         if r.qualified_key == qkey and not r.tombstone), None)
        return existing is not None and self.can_write(existing, holder, now)

    def acquire_lease(self, qkey: str, holder: str, ttl: float = 30.0,
                      now: Optional[float] = None) -> Lease:
        if not isinstance(qkey, str):
            raise ValueError("qkey must be a string")
        parse_qualified(qkey)
        if not _valid_principal(holder) or holder in self.revoked_principals:
            raise PermissionDenied("lease holder must be a live principal")
        if not _is_num(ttl) or not 0 < ttl <= 86400:
            raise ValueError("ttl must be finite and in (0, 86400]")
        now = _check_now(now)
        if not self._lease_authorised(qkey, holder, now):
            raise PermissionDenied("holder has no write authority for this key")
        cur = self.leases.get(qkey)
        if cur and cur.expires_at > now and cur.holder != holder:
            raise LeaseHeld("key is leased by another holder")
        self._fencing += 1
        lease = Lease(qkey, holder, self._fencing, now + ttl)
        self.leases[qkey] = lease
        self._fencing_seen[qkey] = self._fencing
        return lease

    def release_lease(self, qkey: str, holder: str, fencing_token: int) -> bool:
        if not _is_int(fencing_token):
            return False
        cur = self.leases.get(qkey)
        if cur and cur.holder == holder and cur.fencing_token == fencing_token:
            del self.leases[qkey]
            return True
        return False

    def _check_lease(self, rec: Record, principal: str,
                     fencing_token: Optional[int], now: Optional[float]) -> None:
        now = _check_now(now)
        cur = self.leases.get(rec.qualified_key)
        if fencing_token is not None:
            # A presented token must be the CURRENT lease, held by the
            # writer, unexpired. Forged/future/released/expired tokens
            # and tokens for another holder are all stale.
            if not _is_int(fencing_token) or cur is None \
                    or cur.holder != principal \
                    or cur.fencing_token != fencing_token \
                    or cur.expires_at <= now:
                raise StaleFencingToken("fencing token is not the current lease")
            return
        if cur and cur.expires_at > now and cur.holder != principal:
            raise LeaseHeld("key is leased by another holder")

    # -- write path ---------------------------------------------------------
    def _validate_put(self, rec: Record, principal: str,
                      fencing_token: Optional[int] = None,
                      now: Optional[float] = None,
                      expected_version: Optional[int] = None,
                      _trusted_origin: bool = False,
                      _qkey_replace: bool = False,
                      _planned_deletes: frozenset = frozenset(),
                      _staged: Optional[dict] = None) -> PoisonVerdict:
        rec = _validate_record_fields(rec)
        if not _valid_principal(principal):
            raise ValueError("principal must be a non-empty string")
        now = _check_now(now)
        if expected_version is not None and (not _is_int(expected_version)
                                             or expected_version < 0):
            raise ValueError("expected_version must be an integer >= 0")
        findings = _record_secret_findings(rec)
        if findings:
            raise SecretDetected(
                f"secret in record metadata/value: {[f.kind for f in findings]}")
        if rec.tombstone or rec.revoked:
            raise PermissionDenied("put cannot create tombstone/revoked records")
        if rec.id in self.revoked_ids:
            raise PermissionDenied("record id was revoked; no resurrection")
        admin = self.is_admin(principal)
        # Authorship is not self-declared: a non-admin writes only as
        # themselves. acl_write on the NEW record confers nothing.
        if rec.author != principal and not admin:
            raise PermissionDenied("author must be the writing principal")
        if not _trusted_origin and not admin:
            if rec.origin_author not in (None, rec.author) or \
                    rec.origin_namespace not in (None, rec.namespace):
                raise PermissionDenied("origin attribution cannot be claimed on put")
        existing = self.records.get(rec.id)
        if existing is not None:
            # Overwrite: rights + immutable identity checked against the
            # EXISTING record, not the attacker-supplied replacement.
            if existing.revoked or existing.tombstone:
                raise PermissionDenied("record is revoked/tombstoned; no resurrection")
            if not self.can_write(existing, principal, now):
                raise PermissionDenied("principal cannot overwrite this record")
            if not admin and (existing.namespace != rec.namespace
                              or existing.key != rec.key
                              or existing.author != rec.author
                              or existing.kind != rec.kind):
                raise PermissionDenied(
                    "namespace/key/author/kind are immutable on overwrite")
            if existing.quarantined and not rec.quarantined and not admin:
                raise PermissionDenied("only an admin can clear quarantine")
            if not admin and principal != existing.author and (
                    existing.visibility != rec.visibility
                    or set(existing.acl_read) != set(rec.acl_read)
                    or set(existing.acl_write) != set(rec.acl_write)):
                raise PermissionDenied(
                    "only the author/admin can change visibility or ACLs")
        elif not admin and principal != rec.author:
            raise PermissionDenied("author must be the writing principal")
        # Qualified-key resurrection / squatting: a different id may not
        # take over a tombstoned/revoked qkey, nor a live qkey the
        # writer has no write rights over.
        for other in self.records.values():
            if other.id == rec.id or other.qualified_key != rec.qualified_key:
                continue
            if other.id in _planned_deletes:
                continue
            if other.revoked or other.id in self.revoked_ids:
                raise PermissionDenied("qualified key was revoked; no resurrection")
            if other.tombstone and not _qkey_replace:
                raise PermissionDenied("qualified key is tombstoned; no resurrection")
            if not other.tombstone and not _qkey_replace and not admin \
                    and not self.can_write(other, principal, now) \
                    and other.author != principal:
                raise PermissionDenied("qualified key is held by another author")
        if not self.can_write(rec, principal, now):
            raise PermissionDenied("principal cannot write this record")
        self._check_lease(rec, principal, fencing_token, now)
        if expected_version is not None:
            cur_v = existing.version if existing else 0
            if cur_v != expected_version:
                raise VersionConflict(f"record at v{cur_v}, expected v{expected_version}")
        # Circular trust + revoked provenance: walk ancestors through
        # store and any staged (transaction) records.
        if rec.id in rec.provenance:
            raise ValueError("record cannot cite itself as provenance")
        staged = _staged or {}
        seen, stack = set(), list(rec.provenance)
        while stack:
            cur = stack.pop()
            if cur == rec.id:
                raise ValueError("circular provenance chain")
            if cur in self.revoked_ids:
                raise PermissionDenied("provenance includes a revoked record")
            if cur not in seen:
                seen.add(cur)
                parent = staged.get(cur) or self.records.get(cur)
                if parent is not None:
                    if parent.revoked:
                        raise PermissionDenied("provenance includes a revoked record")
                    stack.extend(parent.provenance)
        text = rec.value if isinstance(rec.value, str) else canonical(rec.value)
        # Duplicate flooding counts across authors: sybil authors each
        # posting the same poison once is still flooding.
        dups = near_duplicate_count(text, [
            r.value for r in self.records.values()
            if isinstance(r.value, str) and r.id != rec.id])
        return score_poisoning(text, source_trust=self.effective_trust(rec, principal),
                               duplicate_count=dups)

    def effective_trust(self, rec: Record, principal: str) -> float:
        if not _valid_principal(principal) or principal in self.revoked_principals:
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
            expected_version: Optional[int] = None,
            _trusted_origin: bool = False, _qkey_replace: bool = False,
            _planned_deletes: frozenset = frozenset(),
            _staged: Optional[dict] = None,
            _preserve_vv: bool = False) -> Record:
        rec = _validate_record_fields(rec)
        verdict = self._validate_put(rec, principal, fencing_token, now,
                                     expected_version, _trusted_origin,
                                     _qkey_replace, _planned_deletes, _staged)
        now = _check_now(now)
        existing = self.records.get(rec.id)
        stored = copy.deepcopy(rec)
        stored.quarantined = bool(rec.quarantined or verdict.action == "quarantine"
                                  or (existing and existing.quarantined))
        stored.lamport = self.tick()
        stored.version = (existing.version + 1) if existing else 1
        # Self-declared trust is capped by store-derived trust; vv,
        # access_count, created_at and protection flags cannot be
        # spoofed on a plain put.
        stored.trust = min(rec.trust, self.effective_trust(rec, principal)
                           if not _trusted_origin else 0.5)
        if _preserve_vv:
            stored.vv = dict(rec.vv)
        elif existing is not None:
            stored.vv = dict(existing.vv)
        else:
            stored.vv = {}
        stored.vv[principal] = min(MAX_VV_COUNTER, stored.vv.get(principal, 0) + 1)
        stored.access_count = existing.access_count if existing else 0
        stored.created_at = existing.created_at if existing else now
        if not self.is_admin(principal):
            stored.pinned = existing.pinned if existing else False
            stored.legal_hold = existing.legal_hold if existing else False
        self.records[rec.id] = stored
        self.journal.append({"op": "put", "id": rec.id, "by": principal,
                              "quarantined": stored.quarantined,
                              "poison_score": verdict.score})
        # Copy, like get/search: mutating the returned record (value,
        # vv, revoked, ...) must never mutate store state.
        return copy.deepcopy(stored)

    # -- permission-aware retrieval ---------------------------------------
    def get(self, record_id: str, principal: str, now: Optional[float] = None,
            include_quarantined: bool = False) -> Optional[Record]:
        if not isinstance(record_id, str) or not _valid_principal(principal):
            return None
        now = _check_now(now)
        rec = self.records.get(record_id)
        if rec is None or rec.tombstone or rec.revoked:
            return None
        if rec.quarantined and not (include_quarantined and self.is_admin(principal)):
            return None
        if rec.expires_at is not None and now >= rec.expires_at:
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
        if not isinstance(query, str) or not _valid_principal(principal):
            raise ValueError("query must be a string and principal a name")
        if limit is not None and not _is_int(limit):
            raise ValueError("limit must be an integer or None")
        if namespace is not None and not _valid_namespace(namespace):
            raise ValueError("namespace filter must be a valid namespace")
        if kind is not None and kind not in _KINDS:
            raise ValueError("kind filter is invalid")
        now = _check_now(now)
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
            if rec.expires_at is not None and now >= rec.expires_at:
                continue
            if not self.can_read(rec, principal, now):
                continue
            hay = (rec.key + " " + (rec.value if isinstance(rec.value, str)
                                    else canonical(rec.value))).lower()
            if q in hay:
                visible.append(rec)
        visible.sort(key=lambda r: (-min(r.trust if _is_num(r.trust) else 0.0,
                                         0.9 if self.is_admin(r.author) else 0.6),
                                    -(r.lamport if _is_int(r.lamport) else 0), r.id))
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
                prov = rec.provenance if isinstance(
                    rec.provenance, (list, tuple, set, frozenset)) else ()
                if rec.id not in affected and affected & set(prov):
                    affected.add(rec.id); changed = True
        return affected

    def _apply_revocation(self, affected: set[str], reason: str, by: str) -> list[str]:
        done = []
        for rid in sorted(affected):
            self.revoked_ids.add(rid)
            rec = self.records.get(rid)
            if rec and not rec.revoked:
                rec.revoked = True; rec.tombstone = True; done.append(rid)
                self.revocation_log.append({
                    "seq": len(self.revocation_log) + 1, "record_id": rid,
                    "reason": reason, "by": by})
        return done

    def revoke_record(self, record_id: str, *, reason: str = "", by: Optional[str] = None) -> list[str]:
        """Revoke a record and everything derived from it (BFS provenance).
        Unknown ids are remembered in revoked_ids so a later sync of
        that id cannot resurrect it."""
        self._require_admin(by)
        if not _valid_principal(record_id) or not isinstance(reason, str):
            raise ValueError("record_id must be a name and reason a string")
        return self._apply_revocation(self._descendants({record_id}), reason, by)

    def revoke_source(self, author: str, *, reason: str = "", by: Optional[str] = None) -> list[str]:
        self._require_admin(by)
        if not _valid_principal(author) or not isinstance(reason, str):
            raise ValueError("author must be a name and reason a string")
        roots = {r.id for r in self.records.values()
                 if r.author == author or r.origin_author == author}
        return self._apply_revocation(self._descendants(roots), reason or f"source:{author}", by)

    def revoke_principal(self, principal: str, *, by: Optional[str] = None) -> dict:
        # (last-admin guard below, after docstring)
        """Cut access: grants, leases, future reads/writes. Records stay
        (attribution/history) unless revoke_source is also called."""
        self._require_admin(by)
        if not _valid_principal(principal):
            raise ValueError("principal must be a non-empty string")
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
        by non-admins / revoked admins, malformed entries, duplicate
        seqs and ambiguous entries are per-entry errors, never false
        success, and one bad entry never aborts the rest of the replay.
        Unknown record ids are remembered (revoked_ids) so the record
        cannot resurrect when it later syncs in."""
        applied, errors = [], []
        try:
            entries = list(entries)
        except TypeError:
            return {"applied": [], "errors": [{"entry": None,
                                               "error": "entries must be iterable"}]}
        seen_seqs: set[int] = set()
        def seq_of(e):
            return e.get("seq") if isinstance(e, dict) and _is_int(e.get("seq")) else 0
        for e in sorted(entries, key=seq_of):
            try:
                if not isinstance(e, dict):
                    raise ValueError("bad log entry type")
                seq = e.get("seq")
                if not _is_int(seq) or seq < 1:
                    raise ValueError("seq must be an integer >= 1")
                if seq in seen_seqs:
                    raise ValueError("duplicate seq in revocation log")
                seen_seqs.add(seq)
                if not self.is_admin(e.get("by")):
                    raise PermissionDenied("entry author is not an admin")
                if "reason" in e and not isinstance(e["reason"], str):
                    raise ValueError("reason must be a string")
                has_principal = e.get("principal") is not None
                has_record = e.get("record_id") is not None
                if has_principal == has_record:
                    raise ValueError("entry needs exactly one of principal/record_id")
                if has_principal:
                    if not _valid_principal(e["principal"]):
                        raise ValueError("principal must be a non-empty string")
                    if e["principal"] in self.revoked_principals:
                        continue  # already applied: idempotent no-op
                    self.revoke_principal(e["principal"], by=e.get("by"))
                    applied.append(f"principal:{e['principal']}")
                else:
                    if not _valid_principal(e["record_id"]):
                        raise ValueError("record_id must be a non-empty string")
                    for rid in sorted(self._descendants({e["record_id"]})):
                        rec = self.records.get(rid)
                        already = rid in self.revoked_ids and (rec is None or rec.revoked)
                        self.revoked_ids.add(rid)
                        if rec and not rec.revoked:
                            rec.revoked = True; rec.tombstone = True
                            applied.append(rid)
                            self.revocation_log.append(
                                dict(e, record_id=rid, seq=len(self.revocation_log) + 1))
                        elif rec is None and not already:
                            applied.append(rid)  # pre-revocation took effect
                            self.revocation_log.append(
                                dict(e, record_id=rid, seq=len(self.revocation_log) + 1))
            except Exception as exc:  # per-entry containment, by design
                errors.append({"entry": e, "error": f"{type(exc).__name__}: {exc}"})
        return {"applied": applied, "errors": errors}

    def apply_revocation_log(self, entries: Iterable[dict]) -> list[str]:
        """Applied ids only (see _detailed for per-entry errors)."""
        return self.apply_revocation_log_detailed(entries)["applied"]

# ---------------------------------------------------------------- transactions
class Transaction:
    """Atomic multi-record write: validate everything, then apply all.

    Any failure (permission, secret, version, lease, duplicate id/qkey,
    staged provenance cycle, unknown delete) aborts with zero records
    applied and the full store state restored. Optimistic concurrency
    via expected_version."""

    def __init__(self, store: Store, principal: str):
        if not _valid_principal(principal):
            raise ValueError("principal must be a non-empty string")
        self.store, self.principal = store, principal
        self.staged: list[tuple[Record, Optional[int]]] = []
        self.deletes: list[str] = []
        self.state = "open"

    def put(self, rec: Record, expected_version: Optional[int] = None) -> "Transaction":
        # Deepcopy at staging: caller mutation before commit cannot
        # smuggle unvalidated content into the transaction.
        self.staged.append((copy.deepcopy(rec), expected_version)); return self

    def delete(self, record_id: str) -> "Transaction":
        self.deletes.append(record_id); return self

    def rollback(self) -> None:
        self.staged, self.deletes, self.state = [], [], "rolled_back"

    def _snapshot(self):
        st = self.store
        return (copy.deepcopy(st.records), copy.deepcopy(st.journal),
                copy.deepcopy(st.grants), set(st.admins),
                set(st.revoked_principals), set(st.revoked_ids),
                copy.deepcopy(st.revocation_log), copy.deepcopy(st.leases),
                dict(st._fencing_seen), copy.deepcopy(st.conflict_queue),
                st._lamport, st._fencing)

    def _restore(self, snap) -> None:
        st = self.store
        (st.records, st.journal, st.grants, st.admins, st.revoked_principals,
         st.revoked_ids, st.revocation_log, st.leases, st._fencing_seen,
         st.conflict_queue, st._lamport, st._fencing) = snap

    def commit(self, now: Optional[float] = None) -> list[Record]:
        if self.state != "open":
            raise TransactionAborted(f"transaction is {self.state}")
        now = _check_now(now)
        ids = [r.id for r, _ in self.staged]
        try:
            if any(not _valid_principal(i) for i in ids):
                raise ValueError("staged record ids must be non-empty strings")
            if len(ids) != len(set(ids)):
                raise ValueError("duplicate record id in transaction")
            if any(not _valid_principal(d) for d in self.deletes):
                raise ValueError("delete ids must be non-empty strings")
            if len(self.deletes) != len(set(self.deletes)):
                raise ValueError("duplicate delete in transaction")
            staged = {r.id: _validate_record_fields(r) for r, _ in self.staged}
            qkeys = [r.qualified_key for r in staged.values()]
            if len(qkeys) != len(set(qkeys)):
                raise ValueError("duplicate qualified key in transaction")
            planned = frozenset(self.deletes)
            for rec, ev in self.staged:
                self.store._validate_put(rec, self.principal, now=now,
                                         expected_version=ev,
                                         _planned_deletes=planned,
                                         _staged=staged)
            for rid in self.deletes:
                rec = self.store.records.get(rid)
                if rec is None and rid not in staged:
                    raise ValueError(f"cannot delete unknown record {rid!r}")
                if rec is not None:
                    if not self.store.can_write(rec, self.principal, now):
                        raise PermissionDenied("principal cannot delete this record")
                    self.store._check_lease(rec, self.principal, None, now)
        except Exception as exc:
            self.state = "aborted"
            raise TransactionAborted(str(exc)) from exc
        snapshot = self._snapshot()
        try:
            applied = [self.store.put(rec, self.principal, now=now,
                                      expected_version=ev,
                                      _planned_deletes=frozenset(self.deletes),
                                      _staged=staged)
                       for rec, ev in self.staged]
            for rid in self.deletes:
                if rid in staged:
                    continue  # put+delete same id = update, already applied
                rec = self.store.records.get(rid)
                if rec:
                    rec.tombstone = True
        except Exception as exc:
            self._restore(snapshot)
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

def _validate_claims(claims: list[Claim]) -> list[Claim]:
    try:
        claims = list(claims)
    except TypeError as exc:
        raise ValueError("claims must be iterable") from exc
    for c in claims:
        if not isinstance(c, Claim):
            raise ValueError("claims must be Claim objects")
        if not all(_valid_principal(x) for x in (c.subject, c.predicate, c.author)):
            raise ValueError("claim subject/predicate/author must be names")
        if not _valid_namespace(c.namespace):
            raise ValueError("claim namespace is invalid")
        if not _is_num(c.trust) or not 0.0 <= c.trust <= 1.0:
            raise ValueError("claim trust must be finite in 0..1")
        if not isinstance(c.polarity, bool):
            raise ValueError("claim polarity must be a bool")
        if not _is_num(c.valid_from) or not (c.valid_to == math.inf or _is_num(c.valid_to)):
            raise ValueError("claim validity window must be finite (valid_to may be inf)")
        if c.valid_to <= c.valid_from:
            raise ValueError("claim validity window is empty")
        if not _is_num(c.numeric_tolerance) or c.numeric_tolerance < 0:
            raise ValueError("numeric_tolerance must be finite and >= 0")
        try:
            _normalize(c.obj)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"claim object is not storable: {exc}") from exc
        if isinstance(c.obj, bool):
            raise ValueError("claim object must not be a bool (1/True confusion)")
    return claims

def _obj_key(obj: Any) -> Any:
    return canonical(obj) if isinstance(obj, (dict, list, tuple, set)) else obj

def _claims_conflict(a: Claim, b: Claim) -> Optional[str]:
    if a.subject != b.subject or a.predicate != b.predicate:
        return None
    if a.valid_from >= b.valid_to or b.valid_from >= a.valid_to:
        return None  # disjoint validity windows: both can be true
    if a.polarity != b.polarity and _obj_key(a.obj) == _obj_key(b.obj):
        return "polarity_flip"
    if a.polarity and b.polarity and _obj_key(a.obj) != _obj_key(b.obj):
        if (isinstance(a.obj, (int, float)) and isinstance(b.obj, (int, float))
                and abs(a.obj - b.obj) <= max(a.numeric_tolerance, b.numeric_tolerance)):
            return None
        return "value_conflict"
    return None

def _effective_weights(claims: list[Claim], now: Optional[float] = None) -> dict[Any, float]:
    """Trust weight per distinct object, capped per author and per
    namespace so a sybil flood cannot outvote an established source.
    One author claiming many namespaces counts once (first namespace);
    cross-namespace corroboration adds at most +0.15 total, so minting
    namespaces cannot linearly outvote an established value."""
    if now is not None and not _is_num(now):
        raise ValueError("now must be finite")
    per_author: dict[tuple, float] = {}
    author_ns: dict[str, str] = {}
    negated: dict[Any, float] = {}
    for c in claims:
        if now is not None and not (c.valid_from <= now < c.valid_to):
            continue
        author_ns.setdefault(c.author, c.namespace)
        if c.namespace != author_ns[c.author]:
            continue  # same author, extra claimed namespaces: sybil shape
        obj = _obj_key(c.obj)
        if not c.polarity:
            negated[obj] = max(negated.get(obj, 0.0), c.trust)
            continue
        k = (obj, c.author)
        per_author[k] = max(per_author.get(k, 0.0), c.trust)
    by_obj_ns: dict[tuple, list[float]] = {}
    for (obj, author), w in per_author.items():
        by_obj_ns.setdefault((obj, author_ns[author]), []).append(w)
    per_obj: dict[Any, list[float]] = {}
    for (obj, _ns), ws in by_obj_ns.items():
        per_obj.setdefault(obj, []).append(min(1.0, max(ws) + 0.05 * (len(ws) - 1)))
    weights: dict[Any, float] = {}
    for obj, contribs in per_obj.items():
        contribs.sort(reverse=True)
        weights[obj] = contribs[0] + min(0.15, 0.3 * sum(contribs[1:]))
        if obj in negated:
            weights[obj] = max(0.0, weights[obj] - negated[obj])
    return {k: v for k, v in weights.items() if v > 0}

def detect_contradictions(claims: list[Claim]) -> list[dict]:
    claims = _validate_claims(claims)
    # Dedupe sybil repeats before pair enumeration (output flooding).
    best: dict[tuple, Claim] = {}
    for c in claims:
        k = (c.subject, c.predicate, c.author, _obj_key(c.obj), c.polarity,
             c.valid_from, c.valid_to)
        if k not in best or c.trust > best[k].trust:
            best[k] = c
    claims = list(best.values())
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
    claims = _validate_claims(claims)
    groups = {(c.subject, c.predicate) for c in claims}
    if len(groups) > 1:
        raise ValueError("resolve_contradiction needs one subject/predicate group")
    weights = _effective_weights(claims, now=now)
    if not weights:
        return {"winner": None, "confidence": 0.0, "needs_review": True,
                "adversarial": False, "weights": {}}
    # Map canonical keys back to a representative object.
    reps = {_obj_key(c.obj): c.obj for c in claims}
    ranked = sorted(weights.items(), key=lambda kv: -kv[1])
    winner_key, top = ranked[0]
    winner = reps.get(winner_key, winner_key)
    second = ranked[1][1] if len(ranked) > 1 else 0.0
    total = sum(weights.values())
    confidence = top / total if total else 0.0
    def _group(obj_key):
        cs = [c for c in claims if c.polarity and _obj_key(c.obj) == obj_key]
        authors = {c.author for c in cs}
        avg_trust = (sum(max(x.trust for x in cs if x.author == a) for a in authors)
                     / len(authors)) if authors else 0.0
        return authors, avg_trust
    adversarial = bool(second and second < 0.35 * top and top >= 0.8)
    if len(ranked) > 1:
        win_authors, win_trust = _group(winner_key)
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
        if admin_key is not None and not (isinstance(admin_key, str) and admin_key):
            raise ValueError("admin_key must be a non-empty string or None")
        self._keys: dict[str, bytes] = {}
        self._admin_key = admin_key.encode() if admin_key else None

    def register(self, agent: str, key: str, *, registrar_key: Optional[str] = None,
                 current_key: Optional[str] = None) -> None:
        """First registration is first-come (or admin-gated if admin_key set);
        an existing name can never be overwritten without proving the current
        key (rotation) or the admin key — no forging another agent's quorum."""
        if not _valid_principal(agent) or not (isinstance(key, str) and key):
            raise ValueError("agent and key must be non-empty strings")
        for extra in (registrar_key, current_key):
            if extra is not None and not isinstance(extra, str):
                raise ValueError("registrar/current keys must be strings")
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

    def sign(self, agent: str, record: Record, *,
             key: Optional[str] = None) -> dict:
        """Attest as `agent`, proving possession of that agent's key.

        The registry alone is not a signing oracle: without the
        attestor's own key (or with another agent's key) this raises
        PermissionDenied, so holding a registry reference cannot forge
        a quorum. Keys are compared in constant time and never echoed.
        """
        if not _valid_principal(agent) or agent not in self._keys:
            raise PermissionDenied(f"unregistered agent {agent}")
        if not isinstance(record, Record):
            raise ValueError("record must be a Record")
        if not (isinstance(key, str) and key) or not hmac.compare_digest(
                self._keys[agent], key.encode()):
            raise PermissionDenied("signing requires the attestor's own key")
        digest = record.content_hash()
        msg = f"{record.id}:{digest}".encode()
        sig = hmac.new(self._keys[agent], msg, hashlib.sha256).hexdigest()
        return {"agent": agent, "record_id": record.id,
                "content_hash": digest, "signature": sig}

    def verify(self, attestation: dict, record: Record) -> bool:
        if not isinstance(attestation, dict) or not isinstance(record, Record):
            return False
        agent = attestation.get("agent")
        if not _valid_principal(agent) or not isinstance(
                attestation.get("signature"), str):
            return False
        if agent not in self._keys:
            return False
        if attestation.get("record_id") != record.id:
            return False
        if attestation.get("content_hash") != record.content_hash():
            return False  # attests to different content than presented
        # Verify directly; never route through sign() (key-gated).
        msg = f"{record.id}:{record.content_hash()}".encode()
        expected = hmac.new(self._keys[agent], msg, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, attestation.get("signature", ""))

def verify_quorum(registry: AgentRegistry, record: Record,
                  attestations: list[dict], k: int) -> dict:
    """k distinct non-author agents must attest to the exact content."""
    if isinstance(k, bool) or not isinstance(k, int) or k < 1:
        raise ValueError("quorum k must be an integer >= 1")
    try:
        attestations = list(attestations)
    except TypeError as exc:
        raise ValueError("attestations must be iterable") from exc
    valid, seen, seen_keys = [], set(), set()
    for att in attestations:
        if not isinstance(att, dict):
            continue
        agent = att.get("agent")
        if agent in seen or agent == record.author or agent == record.origin_author:
            continue  # self-attestation and duplicates never count
        # Same HMAC key registered under many names is one attestor.
        key_fp = hashlib.sha256(registry._keys.get(agent, b"")).hexdigest() \
            if _valid_principal(agent) and agent in registry._keys else None
        if key_fp is None or key_fp in seen_keys:
            continue
        if registry.verify(att, record):
            seen.add(agent); seen_keys.add(key_fp); valid.append(agent)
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
    if obs.quarantined or obs.revoked or obs.tombstone or obs.id in store.revoked_ids:
        raise PermissionDenied("quarantined/revoked observation cannot be promoted")
    if obs.author in store.revoked_principals:
        raise PermissionDenied("observation author is revoked")
    if obs.id + ":asserted" in store.records:
        raise VersionConflict("observation already promoted")
    verdict = verify_quorum(registry, obs, attestations, k)
    if not verdict["ok"]:
        raise PermissionDenied(
            f"quorum not met: {verdict['have']}/{k} valid attestors")
    assertion = replace(obs, id=obs.id + ":asserted", kind="assertion",
                        provenance=(obs.id,), quarantined=False, vv=dict(obs.vv))
    # Through put(): permission, lease, secret and poisoning screens apply
    # and the lamport clock ticks — no direct store.records write.
    stored = store.put(assertion, obs.author, _trusted_origin=True,
                       _preserve_vv=True)
    store.journal.append({"op": "promote", "from": obs.id,
                          "attestors": verdict["valid_attestors"]})
    return stored

# ---------------------------------------------------------------- federation
def arbitrate_conflict(local: Record, remote: Record, policy: str = "lww",
                       store: Optional[Store] = None) -> dict:
    """Pick a winner for two versions of one qualified key.
    Policies: lww (lamport, then author tiebreak), trust, manual (queue)."""
    _validate_record_fields(local)   # validate, but return originals:
    _validate_record_fields(remote)  # callers identity-check the winner
    if policy not in ("lww", "trust", "manual"):
        raise ValueError(f"unknown policy {policy!r}")
    if local.qualified_key != remote.qualified_key:
        raise ValueError("conflict arbitration needs the same qualified key")
    if local.content_hash() == remote.content_hash():
        return {"winner": local, "policy": policy, "conflict": False}
    if policy == "manual":
        entry = {"qkey": local.qualified_key, "local": local.id,
                 "remote": remote.id, "reason": "manual_arbitration"}
        if store is not None and entry not in store.conflict_queue:
            store.conflict_queue.append(entry)
        return {"winner": None, "policy": policy, "conflict": True, "queued": entry}
    if policy == "trust":
        if local.trust != remote.trust:
            winner = local if local.trust > remote.trust else remote
        else:
            winner = local if (local.lamport, local.author) >= (remote.lamport, remote.author) else remote
    else:  # lww
        winner = local if (local.lamport, local.author) >= (remote.lamport, remote.author) else remote
    return {"winner": winner, "policy": policy, "conflict": True,
            "loser": remote if winner is local else local}

def import_federated(store: Store, remote: Record, *, into_namespace: str,
                     principal: str, policy: str = "lww",
                     now: Optional[float] = None) -> dict:
    """Import a peer record: namespace remapped, attribution preserved,
    observation stays observation, secrets/poison still screened, and
    write permission in the target namespace is required. Claimed
    origin/ACL/trust/lamport from the peer confer nothing; a private
    local record cannot be tombstoned by a namespace grant alone;
    failure leaves the store exactly as it was."""
    if not _valid_namespace(into_namespace) or not _valid_principal(principal):
        raise ValueError("into_namespace/principal are invalid")
    if policy not in ("lww", "trust", "manual"):
        raise ValueError(f"unknown policy {policy!r}")
    now = _check_now(now)
    remote = _validate_record_fields(remote)
    if remote.tombstone or remote.revoked or remote.id in store.revoked_ids:
        raise PermissionDenied("federated tombstone/revoked record cannot import live")
    admin = store.is_admin(principal)
    local = replace(remote, namespace=into_namespace,
                    # Attribution is the peer record's own author/ns,
                    # never a claimed origin (root-spoofing).
                    origin_author=remote.author if not admin else
                    (remote.origin_author or remote.author),
                    origin_namespace=remote.namespace if not admin else
                    (remote.origin_namespace or remote.namespace),
                    author=principal,
                    acl_read=frozenset() if not admin else remote.acl_read,
                    acl_write=frozenset() if not admin else remote.acl_write,
                    pinned=False, legal_hold=False, access_count=0)
    findings = _record_secret_findings(local)
    if findings:
        raise SecretDetected(f"federated record carries secret: {[f.kind for f in findings]}")
    if not (admin or into_namespace == principal
            or store._has_grant(principal, into_namespace, "write", now)):
        raise PermissionDenied("principal cannot import into this namespace")
    local = replace(local, trust=min(local.trust, 0.5))  # unattested trust cap
    same_id = store.records.get(local.id)
    if same_id is not None and (same_id.namespace != into_namespace
                                or same_id.key != local.key):
        raise PermissionDenied("record id already exists under another qualified key")
    existing = next((r for r in store.records.values()
                     if r.qualified_key == local.qualified_key and not r.tombstone), None)
    dead_qkey = next((r for r in store.records.values()
                      if r.qualified_key == local.qualified_key
                      and (r.revoked or r.id in store.revoked_ids)), None)
    if dead_qkey is not None:
        raise PermissionDenied("qualified key was revoked; no resurrection")
    # Snapshot for atomicity: tombstoning the loser must not survive a
    # failed put (lease/secret/poison/permission).
    snapshot = (copy.deepcopy(store.records), copy.deepcopy(store.journal),
                copy.deepcopy(store.conflict_queue), store._lamport)
    try:
        replace_qkey = False
        if existing is not None and existing.content_hash() != \
                replace(local, author=existing.author).content_hash():
            if not admin and existing.visibility == "private" \
                    and principal != existing.author \
                    and not store._in_acl(existing.acl_write, principal):
                raise PermissionDenied(
                    "private local record cannot be replaced by federation")
            # Peer lamport is a claim: cap it near the local clock so a
            # far-future stamp cannot always win LWW.
            capped = replace(local, lamport=min(local.lamport, existing.lamport + 1))
            verdict = arbitrate_conflict(existing, capped, policy, store)
            if verdict["winner"] is None:
                return {"status": "queued",
                        **{k: v for k, v in verdict.items() if k != "winner"}}
            if verdict["winner"] is existing:
                return {"status": "kept_local", "winner_id": existing.id}
            store.records[existing.id].tombstone = True
            replace_qkey = True
            if existing.id == local.id:
                local = replace(local, id=local.id + ":fed")
        elif existing is not None and existing.id == local.id:
            return {"status": "kept_local", "winner_id": existing.id}
        stored = store.put(local, principal, now=now, _trusted_origin=True,
                           _qkey_replace=replace_qkey, _preserve_vv=True)
    except Exception:
        (store.records, store.journal, store.conflict_queue,
         store._lamport) = snapshot
        raise
    return {"status": "imported", "record": stored,
            "attribution": (stored.origin_author, stored.origin_namespace)}

# ---------------------------------------------------------------- CRDT-ish sync
MAX_VV_ENTRIES = 256        # bound sync-state size per record
MAX_VV_COUNTER = 1_000_000  # bound any single counter (dominance DoS)

def _check_vv(vv: dict) -> dict:
    """Version vector bounds: at most MAX_VV_ENTRIES principals, each
    counter in 0..MAX_VV_COUNTER. An unbounded counter (10**18) would
    dominate every future legit version forever; an unbounded dict is
    a memory/merge DoS. Over-cap vectors are rejected, not clamped,
    so a peer cannot silently rewrite causality."""
    if vv is None:
        return {}
    if not isinstance(vv, dict):
        raise ValueError("version vector must be a dict")
    if len(vv) > MAX_VV_ENTRIES:
        raise ValueError(f"version vector has more than {MAX_VV_ENTRIES} entries")
    out = {}
    for k, v in vv.items():
        if not _valid_principal(k) or not _is_int(v)                 or not 0 <= v <= MAX_VV_COUNTER:
            raise ValueError(f"bad version vector entry {k!r}: {v!r}")
        out[k] = v
    return out

def vv_merge(a: dict, b: dict) -> dict:
    a, b = _check_vv(a), _check_vv(b)
    return {k: max(a.get(k, 0), b.get(k, 0)) for k in set(a) | set(b)}

def vv_dominates(a: dict, b: dict) -> bool:
    """a >= b componentwise (equal counts as dominating)."""
    a, b = _check_vv(a), _check_vv(b)
    return all(a.get(k, 0) >= v for k, v in b.items())

def vv_concurrent(a: dict, b: dict) -> bool:
    return not vv_dominates(a, b) and not vv_dominates(b, a)

@dataclass
class LWWRegister:
    value: Any = None
    lamport: int = 0
    author: str = ""

    def set(self, value: Any, lamport: int, author: str) -> "LWWRegister":
        if not _is_int(lamport) or lamport < 0 or not _valid_principal(author):
            raise ValueError("lamport/author are invalid")
        _normalize(value)
        # Deterministic tiebreak on canonical value: merge order cannot
        # change the outcome even for same (lamport, author).
        if (lamport, author, canonical(value)) > \
                (self.lamport, self.author, canonical(self.value)):
            self.value, self.lamport, self.author = value, lamport, author
        return self

    def merge(self, other: "LWWRegister") -> "LWWRegister":
        if not isinstance(other, LWWRegister):
            raise ValueError("can only merge LWWRegister")
        for r in (self, other):
            if not _is_int(r.lamport) or r.lamport < 0 or not isinstance(r.author, str):
                raise ValueError("register lamport/author are invalid")
            _normalize(r.value)
        key = lambda r: (r.lamport, r.author, canonical(r.value))
        winner = self if key(self) >= key(other) else other
        return LWWRegister(copy.deepcopy(winner.value), winner.lamport, winner.author)

class ORSet:
    """Observed-remove set: a concurrent add beats a remove of older dots."""
    def __init__(self):
        self.adds: dict[Any, set] = {}
        self.removed_dots: set = set()

    def add(self, elem: Any, dot: tuple) -> None:
        if not (isinstance(dot, tuple) and len(dot) == 2
                and _valid_principal(dot[0]) and _is_int(dot[1]) and dot[1] >= 0):
            raise ValueError("dot must be (principal, int >= 0)")
        hash(elem)  # elements must be hashable
        self.adds.setdefault(elem, set()).add(dot)

    def remove(self, elem: Any) -> None:
        self.removed_dots |= self.adds.get(elem, set())

    def elements(self) -> set:
        return {e for e, dots in self.adds.items() if dots - self.removed_dots}

    def merge(self, other: "ORSet") -> "ORSet":
        if not isinstance(other, ORSet):
            raise ValueError("can only merge ORSet")
        out = ORSet()
        for src in (self, other):
            for e, dots in src.adds.items():
                out.adds.setdefault(e, set()).update(dots)
            out.removed_dots |= src.removed_dots
        return out

class GCounter:
    def __init__(self, counts: Optional[dict] = None):
        if counts is not None and not isinstance(counts, dict):
            raise ValueError("counts must be a dict")
        self.counts = {}
        for agent, n in (counts or {}).items():
            if not _valid_principal(agent) or not _is_int(n) or n < 0:
                raise ValueError("G-counter counts must be non-negative ints")
            self.counts[agent] = n

    def increment(self, agent: str, by: int = 1) -> None:
        if not _valid_principal(agent) or not _is_int(by) or by < 1:
            raise ValueError("G-counter increment needs a principal and int >= 1")
        self.counts[agent] = self.counts.get(agent, 0) + by

    def value(self) -> int:
        return sum(self.counts.values())

    def merge(self, other: "GCounter") -> "GCounter":
        if not isinstance(other, GCounter):
            raise ValueError("can only merge GCounter")
        return GCounter(vv_merge(self.counts, other.counts))

def compute_delta(records: Iterable[Record], peer_vv: dict) -> list[Record]:
    """Incremental sync: only records the peer's version vector lacks.
    Tombstones/revocations travel too, or deletes would resurrect."""
    peer_vv = _check_vv(peer_vv)
    out = []
    for r in records:
        r = _validate_record_fields(r)
        if not vv_dominates(peer_vv, r.vv) or r.tombstone:
            out.append(r)
    return out

def apply_delta(store: Store, delta: list[Record], *, principal: str,
                policy: str = "lww", now: Optional[float] = None) -> dict:
    """Merge a peer delta. Idempotent: re-applying changes nothing.

    Atomic validation: EVERY record is validated (fields, secrets in
    value+metadata, permission, lease, duplicate id/qkey, cross-
    namespace id collision, private-record protection) before any
    record is applied; a failure aborts the whole delta unapplied,
    and an apply-time failure restores the store snapshot.

    Permission derives ONLY from the authenticated principal's own
    rights. Authorship is not peer-claimed: a non-admin syncs only
    records authored by themselves (a namespace write grant does not
    let you sync as someone else); each author syncs their own, an
    admin may sync anyone's. Origin attribution claiming anyone but
    the author is refused, trust/lamport are capped, vv counters and
    entry count are capped (see _check_vv), and a private record of
    another author cannot be overwritten or made public by a grant.

    Deletes: a non-admin may tombstone only their own existing
    record; `revoked` is an admin act and a non-admin delta carrying
    it is refused. A tombstone/revocation for an unknown id is
    refused for non-admins (tombstone squatting would permanently
    block the legit id/qualified key; pre-revocation is the admin
    revocation log's job). A live qualified key held by another
    author cannot be taken over under a new id. Tombstoned/revoked
    ids and qualified keys never resurrect under a new id."""
    if not _valid_principal(principal) or principal in store.revoked_principals:
        raise PermissionDenied("sync principal is not a live principal")
    if policy not in ("lww", "trust", "manual"):
        raise ValueError(f"unknown policy {policy!r}")
    now = _check_now(now)
    try:
        delta = list(delta)
    except TypeError as exc:
        raise ValueError("delta must be iterable") from exc
    admin = store.is_admin(principal)
    # ---- phase 1: validate + screen everything, mutate nothing
    screened: list[Record] = []
    seen_ids: set[str] = set()
    seen_qkeys: dict[str, str] = {}
    for raw in delta:
        remote = _validate_record_fields(raw)
        if remote.id in seen_ids:
            raise ValueError("duplicate record id in delta")
        seen_ids.add(remote.id)
        if remote.qualified_key in seen_qkeys:
            raise ValueError("duplicate qualified key in delta")
        seen_qkeys[remote.qualified_key] = remote.id
        if not (admin or remote.namespace == principal
                or store._has_grant(principal, remote.namespace, "write", now)):
            raise PermissionDenied("principal cannot sync into this namespace")
        findings = _record_secret_findings(remote)
        if findings:
            raise SecretDetected(
                f"delta record carries secret: {[f.kind for f in findings]}")
        existing = store.records.get(remote.id)
        if existing is not None and (existing.namespace != remote.namespace
                                     or existing.key != remote.key
                                     or existing.author != remote.author
                                     or existing.kind != remote.kind):
            raise PermissionDenied(
                "delta record id collides with a different local record")
        by_qkey = next((r for r in store.records.values()
                        if r.qualified_key == remote.qualified_key
                        and r.id != remote.id), None)
        if not admin:
            # Author spoof: the syncing principal IS the author, or
            # the record does not sync. Origin claims likewise.
            if remote.author != principal:
                raise PermissionDenied(
                    "delta author must be the syncing principal")
            if remote.origin_author not in (None, remote.author) or \
                    remote.origin_namespace not in (None, remote.namespace):
                raise PermissionDenied(
                    "delta origin attribution cannot be claimed")
            # Revoke others / revoke at all: revocation is admin-only,
            # even for your own record (tombstone is the author delete).
            if remote.revoked:
                raise PermissionDenied(
                    "revoked records sync only from an admin")
            if remote.tombstone:
                if existing is None:
                    raise PermissionDenied(
                        "tombstone for unknown record id (squatting)")
                if existing.author != principal:
                    raise PermissionDenied(
                        "cannot tombstone another author's record")
            # Qualified-key takeover/squat: a different live (or dead)
            # record holding this qkey under another author is not
            # replaceable/tombstoneable by syncing a new id over it.
            if by_qkey is not None and by_qkey.author != principal:
                raise PermissionDenied(
                    "qualified key is held by another author")
        # Private records: only author/admin/acl_write may overwrite,
        # and visibility/ACL cannot be loosened by a grant holder.
        for local in (existing, next(
                (r for r in store.records.values()
                 if r.qualified_key == remote.qualified_key and r.id != remote.id
                 and not r.tombstone), None)):
            if local is not None and not admin \
                    and local.visibility == "private" \
                    and principal != local.author \
                    and not store._in_acl(local.acl_write, principal):
                raise PermissionDenied(
                    "private local record cannot be overwritten by sync")
        lease = store.leases.get(remote.qualified_key)
        if lease and lease.expires_at > now and lease.holder != principal:
            raise LeaseHeld("key is leased by another holder")
        text = remote.value if isinstance(remote.value, str) else canonical(remote.value)
        dup_texts = [r.value for r in store.records.values()
                     if isinstance(r.value, str) and r.id != remote.id]
        dup_texts += [r.value for r in screened if isinstance(r.value, str)]
        verdict = score_poisoning(
            text, source_trust=store.effective_trust(remote, principal),
            duplicate_count=near_duplicate_count(text, dup_texts))
        screened.append(replace(
            remote,
            trust=min(remote.trust, store.effective_trust(remote, principal)),
            quarantined=remote.quarantined or verdict.action == "quarantine",
            acl_read=remote.acl_read if (admin or remote.author == principal)
            else frozenset(),
            acl_write=remote.acl_write if (admin or remote.author == principal)
            else frozenset(),
            origin_author=remote.origin_author if admin else remote.author,
            origin_namespace=remote.origin_namespace if admin else remote.namespace,
            pinned=remote.pinned if admin else False,
            legal_hold=remote.legal_hold if admin else False,
            access_count=existing.access_count if existing else 0,
            lamport=min(remote.lamport,
                        max([store._lamport]
                            + [r.lamport for r in store.records.values()
                               if r.qualified_key == remote.qualified_key]) + 1)))
    # ---- phase 2: apply under snapshot
    snapshot = (copy.deepcopy(store.records), copy.deepcopy(store.journal),
                copy.deepcopy(store.conflict_queue), set(store.revoked_ids),
                store._lamport)
    applied, skipped, queued = [], [], []
    try:
        for remote in screened:
            if remote.id in store.revoked_ids and not remote.tombstone:
                skipped.append(remote.id); continue
            existing = store.records.get(remote.id)
            if existing is None:
                by_key = next((r for r in store.records.values()
                                if r.qualified_key == remote.qualified_key), None)
                if by_key is not None and (by_key.revoked or by_key.tombstone
                                           or by_key.id in store.revoked_ids):
                    if remote.tombstone:
                        store.records[remote.id] = copy.deepcopy(remote)
                        if remote.revoked:
                            store.revoked_ids.add(remote.id)
                        applied.append(remote.id)
                    else:
                        skipped.append(remote.id)  # qkey resurrection refused
                    continue
                if by_key is not None:
                    verdict = arbitrate_conflict(by_key, remote, policy, store)
                    if verdict["winner"] is None:
                        queued.append(remote.qualified_key); continue
                    if verdict["winner"] is by_key:
                        skipped.append(remote.id); continue
                    store.records[by_key.id].tombstone = True
                store.records[remote.id] = copy.deepcopy(remote)
                if remote.revoked:
                    store.revoked_ids.add(remote.id)
                applied.append(remote.id)
                continue
            if vv_dominates(existing.vv, remote.vv) \
                    and existing.content_hash() == remote.content_hash() \
                    and existing.tombstone == remote.tombstone:
                skipped.append(remote.id); continue
            if vv_concurrent(existing.vv, remote.vv):
                verdict = arbitrate_conflict(existing, remote, policy, store)
                if verdict["winner"] is None:
                    queued.append(remote.qualified_key); continue
                winner = verdict["winner"]
                merged = replace(winner, vv=vv_merge(existing.vv, remote.vv),
                                 tombstone=existing.tombstone or remote.tombstone,
                                 revoked=existing.revoked or remote.revoked,
                                 quarantined=existing.quarantined or remote.quarantined)
                store.records[remote.id] = copy.deepcopy(merged)
                if merged.revoked:
                    store.revoked_ids.add(remote.id)
                applied.append(remote.id)
            elif vv_dominates(remote.vv, existing.vv):
                store.records[remote.id] = copy.deepcopy(replace(
                    remote, tombstone=existing.tombstone or remote.tombstone,
                    revoked=existing.revoked or remote.revoked,
                    quarantined=existing.quarantined or remote.quarantined))
                if remote.revoked:
                    store.revoked_ids.add(remote.id)
                applied.append(remote.id)
            else:
                skipped.append(remote.id)
    except Exception:
        (store.records, store.journal, store.conflict_queue,
         store.revoked_ids, store._lamport) = snapshot
        raise
    return {"applied": applied, "skipped": skipped, "queued": queued}

# ---------------------------------------------------------------- transfer pkg
LOCAL_SCHEMA = "1.2"
_KNOWN_FIELDS = {"id", "namespace", "key", "value", "author", "kind",
                 "visibility", "trust", "provenance", "modality",
                 "origin_author", "origin_namespace", "importance",
                 "quarantined"}

def _parse_version(v: str) -> tuple[int, int, int]:
    if not isinstance(v, str) or not re.fullmatch(r"\d+(\.\d+){0,2}", v):
        raise IncompatiblePackage(f"bad schema version {v!r}")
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

def _valid_capabilities(caps: Any, name: str = "capabilities") -> list:
    if isinstance(caps, (str, bytes)):
        raise IncompatiblePackage(f"{name} must be a list of strings")
    try:
        caps = list(caps)
    except TypeError as exc:
        raise IncompatiblePackage(f"{name} must be a list of strings") from exc
    if any(not _valid_principal(c) for c in caps):
        raise IncompatiblePackage(f"{name} entries must be non-empty strings")
    return caps

def export_package(records: list[Record], *, schema_version: str = LOCAL_SCHEMA,
                   capabilities: Iterable[str] = (),
                   signing_key: Optional[str] = None, signer: Optional[str] = None) -> dict:
    _parse_version(schema_version)
    capabilities = _valid_capabilities(capabilities)
    if signing_key is not None and not (isinstance(signing_key, str) and signing_key):
        raise ValueError("signing_key must be a non-empty string")
    if signer is not None and not _valid_principal(signer):
        raise ValueError("signer must be a non-empty string")
    records = [_validate_record_fields(r) for r in records]
    ids = [r.id for r in records]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate record id in export")
    for r in records:  # never export a secret, even in metadata
        findings = _record_secret_findings(r)
        if findings:
            raise SecretDetected(f"refusing to export: secret present "
                                 f"{[f.kind for f in findings]}")
    payload = [{
        "id": r.id, "namespace": r.namespace, "key": r.key, "value": r.value,
        "author": r.author, "kind": r.kind, "visibility": r.visibility,
        "trust": r.trust, "provenance": list(r.provenance),
        "modality": r.modality, "origin_author": r.origin_author,
        "origin_namespace": r.origin_namespace, "importance": r.importance,
        "quarantined": r.quarantined,
    } for r in records if not r.tombstone and not r.revoked]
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
    """Validate a transfer package fully before returning any record:
    structure/types, checksum (records+tombstones; legacy records-only
    checksums are refused so tombstones cannot be stripped), signature,
    counts, capabilities, duplicate id/qkey, secrets in value+metadata
    +unknown fields, and poisoning (quarantine travels / is re-scored,
    duplicate flooding across sybil authors counts). Unattested
    trust/origin claims are capped/reset."""
    if not isinstance(pkg, dict):
        raise IncompatiblePackage("package must be a dict")
    if into_namespace is not None and not _valid_namespace(into_namespace):
        raise IncompatiblePackage("into_namespace is invalid")
    if verify_key is not None and not (isinstance(verify_key, str) and verify_key):
        raise IncompatiblePackage("verify_key must be a non-empty string")
    if require_signature and not verify_key:
        raise IncompatiblePackage(
            "require_signature needs verify_key (any signature would pass)")
    manifest = pkg.get("manifest")
    payload = pkg.get("records")
    tombstones = pkg.get("tombstones", [])
    if not isinstance(manifest, dict) or not isinstance(payload, list) \
            or not isinstance(tombstones, list):
        raise IncompatiblePackage("package needs manifest dict and records/tombstones lists")
    compat = check_compatibility(manifest.get("schema_version", "0.0"), local_version)
    if compat["status"] == "reject":
        raise IncompatiblePackage(compat["reason"])
    try:
        expected_checksum = sha256_hex(canonical(
            {"records": payload, "tombstones": tombstones}))
    except (TypeError, ValueError) as exc:
        raise IncompatiblePackage(f"package payload is not canonical: {exc}") from exc
    if manifest.get("checksum") != expected_checksum:
        raise IncompatiblePackage("checksum mismatch: package corrupted or tampered")
    signed = bool(manifest.get("signature"))
    if signed and not isinstance(manifest.get("signature"), str):
        raise IncompatiblePackage("signature must be a string")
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
    for field_name, actual in (("record_count", len(payload)),
                               ("tombstone_count", len(tombstones))):
        declared = manifest.get(field_name, actual)
        if not _is_int(declared) or declared != actual:
            raise IncompatiblePackage(f"{field_name} mismatch")
    caps = _valid_capabilities(manifest.get("capabilities", []))
    missing_caps = set(caps) - set(_valid_capabilities(
        supported_capabilities, "supported_capabilities"))
    if missing_caps:
        raise IncompatiblePackage(f"unsupported capabilities: {sorted(missing_caps)}")
    # Validate every record/tombstone before constructing anything.
    seen_ids, seen_qkeys = set(), set()
    for item in payload:
        if not isinstance(item, dict) or "value" not in item or not all(
                isinstance(item.get(f), str) and item.get(f)
                for f in ("id", "namespace", "key", "author")):
            raise IncompatiblePackage("package record missing id/namespace/key/author/value")
        if not _valid_namespace(item["namespace"]) or not _valid_principal(item["id"]) \
                or not _valid_principal(item["author"]):
            raise IncompatiblePackage("package record identity fields are invalid")
        if item.get("kind", "assertion") not in _KINDS:
            raise IncompatiblePackage("bad kind in package record")
        if item.get("visibility", "private") not in _VISIBILITIES:
            raise IncompatiblePackage("bad visibility in package record")
        for num_field in ("trust", "importance"):
            v = item.get(num_field, 0.5)
            if not _is_num(v) or not 0.0 <= v <= 1.0:
                raise IncompatiblePackage(f"bad {num_field} in package record")
        if not isinstance(item.get("quarantined", False), bool):
            raise IncompatiblePackage("bad quarantined flag in package record")
        if not _valid_principal(item.get("modality", "text")):
            raise IncompatiblePackage("bad modality in package record")
        for origin_field in ("origin_author", "origin_namespace"):
            v = item.get(origin_field)
            if v is not None and not _valid_principal(v):
                raise IncompatiblePackage(f"bad {origin_field} in package record")
        if item.get("origin_namespace") is not None and \
                not _valid_namespace(item["origin_namespace"]):
            raise IncompatiblePackage("bad origin_namespace in package record")
        try:
            _validate_str_seq(item.get("provenance", ()), "provenance")
        except ValueError as exc:
            raise IncompatiblePackage(str(exc)) from exc
        qkey = f"{into_namespace or item['namespace']}:{item['key']}"
        if item["id"] in seen_ids or qkey in seen_qkeys:
            raise IncompatiblePackage("duplicate id/qkey in package")
        seen_ids.add(item["id"]); seen_qkeys.add(qkey)
        findings = contains_secret(item)  # incl. unknown fields + metadata
        if findings:
            raise SecretDetected(f"package record carries a secret: "
                                 f"{[f.kind for f in findings]}")
    for t in tombstones:
        if not isinstance(t, dict) or not all(
                isinstance(t.get(f), str) and t.get(f)
                for f in ("id", "namespace", "key")):
            raise IncompatiblePackage("package tombstone missing id/namespace/key")
        if not _valid_namespace(t["namespace"]) or not _valid_principal(t["id"]):
            raise IncompatiblePackage("package tombstone identity is invalid")
        if t.get("kind", "assertion") not in _KINDS:
            raise IncompatiblePackage("bad kind in package tombstone")
        if not isinstance(t.get("revoked", False), bool):
            raise IncompatiblePackage("bad revoked flag in package tombstone")
        if t.get("author") is not None and not _valid_principal(t["author"]):
            raise IncompatiblePackage("bad author in package tombstone")
        try:
            _check_vv(t.get("vv", {}))
        except ValueError as exc:
            raise IncompatiblePackage(str(exc)) from exc
        qkey = f"{into_namespace or t['namespace']}:{t['key']}"
        if t["id"] in seen_ids or qkey in seen_qkeys:
            raise IncompatiblePackage("tombstone duplicates a live record id/qkey")
        seen_ids.add(t["id"]); seen_qkeys.add(qkey)
        if contains_secret(t):
            raise SecretDetected("package tombstone carries a secret")
    records, stripped = [], []
    texts = [canonical(i["value"]) if not isinstance(i["value"], str)
             else i["value"] for i in payload]
    for idx, item in enumerate(payload):
        unknown = set(item) - _KNOWN_FIELDS
        if unknown:
            stripped.append({"id": item.get("id"), "fields": sorted(unknown)})
        clean = {k: v for k, v in item.items() if k in _KNOWN_FIELDS}
        trust = clean.get("trust", 0.5) if attested else min(clean.get("trust", 0.5), 0.5)
        verdict = score_poisoning(
            texts[idx], source_trust=trust,
            duplicate_count=near_duplicate_count(
                texts[idx], texts[:idx] + texts[idx + 1:]))
        origin_author = clean.get("origin_author") or clean["author"]
        origin_ns = clean.get("origin_namespace") or clean["namespace"]
        if not attested:
            # Unattested origin claims reset to the record's own
            # author/namespace (no root attribution spoofing).
            if origin_author != clean["author"]:
                origin_author = clean["author"]
            if origin_ns != clean["namespace"]:
                origin_ns = clean["namespace"]
        records.append(Record(
            id=clean["id"], namespace=into_namespace or clean["namespace"],
            key=clean["key"], value=copy.deepcopy(clean["value"]),
            author=clean["author"],
            kind=clean.get("kind", "assertion"),
            visibility=clean.get("visibility", "private"),
            trust=trust,
            provenance=tuple(clean.get("provenance", ())),
            modality=clean.get("modality", "text"),
            origin_author=origin_author, origin_namespace=origin_ns,
            importance=clean.get("importance", 0.5),
            quarantined=bool(clean.get("quarantined", False)
                             or verdict.action == "quarantine")))
    dead = [Record(id=t["id"], namespace=into_namespace or t["namespace"],
                   key=t["key"], value=None, author=t.get("author") or "unknown",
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
    Reports malformed refs/registry entries, dangling refs, hash
    mismatches (including a claimed hash the registry cannot verify),
    illegal modality relations, and reference cycles reachable from
    this record. Iterative DFS: deep graphs cannot RecursionError."""
    problems: list[dict] = []
    if not isinstance(record, Record) or not isinstance(registry, dict):
        return [{"kind": "malformed", "target": None}]
    try:
        refs = _validate_refs_field(record.refs)
    except ValueError:
        return [{"kind": "malformed_ref", "target": None}]
    for ref in refs:
        target = registry.get(ref.target_id)
        if target is None:
            problems.append({"kind": "dangling", "target": ref.target_id}); continue
        if not isinstance(target, dict):
            problems.append({"kind": "malformed_registry", "target": ref.target_id})
            continue
        if target.get("modality") != ref.modality:
            problems.append({"kind": "modality_mismatch", "target": ref.target_id,
                             "expected": ref.modality, "actual": target.get("modality")})
        if ref.sha256:
            if not target.get("sha256"):
                problems.append({"kind": "hash_unverifiable", "target": ref.target_id})
            elif ref.sha256 != target["sha256"]:
                problems.append({"kind": "hash_mismatch", "target": ref.target_id})
        allowed = _ALLOWED_RELATIONS.get((record.modality, ref.modality), set())
        if ref.relation not in allowed:
            problems.append({"kind": "illegal_relation", "target": ref.target_id,
                             "relation": ref.relation,
                             "from_modality": record.modality,
                             "to_modality": ref.modality})
    graph: dict[str, list[str]] = {}
    for rid, info in registry.items():
        if not isinstance(rid, str) or not isinstance(info, dict):
            problems.append({"kind": "malformed_registry", "target": rid})
            continue
        raw_refs = info.get("refs", [])
        if isinstance(raw_refs, (str, bytes)) or not isinstance(raw_refs, (list, tuple)) \
                or any(not isinstance(x, str) for x in raw_refs):
            problems.append({"kind": "malformed_registry", "target": rid})
            graph[rid] = []
        else:
            graph[rid] = list(raw_refs)
    graph[record.id] = [r.target_id for r in refs]
    # Iterative cycle detection from this record.
    WHITE, GREY, BLACK = 0, 1, 2
    color = {record.id: GREY}
    stack: list[tuple[str, int]] = [(record.id, 0)]
    path = [record.id]
    while stack:
        node, idx = stack[-1]
        neighbours = graph.get(node, [])
        if idx >= len(neighbours):
            color[node] = BLACK
            stack.pop(); path.pop()
            continue
        stack[-1] = (node, idx + 1)
        nxt = neighbours[idx]
        if color.get(nxt, WHITE) == GREY:
            problems.append({"kind": "cycle", "path": path + [nxt]})
        elif color.get(nxt, WHITE) == WHITE:
            color[nxt] = GREY
            stack.append((nxt, 0)); path.append(nxt)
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
        return bool(self.pinned or self.legal_hold or self.sole_provenance)

    def value(self) -> float:
        if not _valid_principal(self.id) or not _is_int(self.size_bytes) \
                or self.size_bytes < 0 or not _is_num(self.age_days) \
                or self.age_days < 0 or not _is_int(self.access_count) \
                or self.access_count < 0 or not _is_num(self.importance) \
                or not 0.0 <= self.importance <= 1.0 \
                or not all(isinstance(f, bool) for f in
                           (self.pinned, self.legal_hold, self.sole_provenance)):
            raise ValueError("retention item fields are invalid")
        recency = math.exp(-self.age_days / 180.0)
        return self.importance * (1.0 + math.log1p(self.access_count)) * (0.3 + 0.7 * recency)

def retention_plan(items: list[RetentionItem], budget_bytes: int,
                   *, cost_per_gb_month: float = 0.02) -> dict:
    """Greedy value-density knapsack under a byte budget. Protected items
    are always kept (and flagged if they alone bust the budget); the rest
    are archived (valuable but cold) or deleted (low value), large cold
    items are compaction candidates first."""
    try:
        items = list(items)
    except TypeError as exc:
        raise ValueError("items must be iterable") from exc
    if not _is_int(budget_bytes) or budget_bytes < 0:
        raise ValueError("budget_bytes must be an integer >= 0")
    if not _is_num(cost_per_gb_month) or cost_per_gb_month < 0:
        raise ValueError("cost_per_gb_month must be finite and >= 0")
    ids = [i.id if isinstance(i, RetentionItem) else None for i in items]
    if any(i is None for i in ids) or len(ids) != len(set(ids)):
        raise ValueError("retention items need unique ids")
    for i in items:
        i.value()  # validates every field, fail-closed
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
    if not isinstance(message, str):
        raise ValueError("message must be a string")
    if status is not None and not _is_int(status):
        raise ValueError("status must be an integer or None")
    text = f"{status} {message}" if status is not None else message
    for category, pat, retryable, severity, action in _FAILURE_RULES:
        if pat.search(text):
            return {"category": category, "retryable": retryable,
                    "severity": severity, "action": action}
    return {"category": "unknown", "retryable": False,
            "severity": "medium", "action": "capture_evidence_and_escalate"}

def summarize_failures(messages: list[str]) -> dict:
    messages = list(messages)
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

    def __post_init__(self):
        if not _valid_principal(self.title) or not isinstance(self.evidence, str) \
                or not _is_num(self.expected_gain) or not 0.0 <= self.expected_gain <= 1.0 \
                or not _is_num(self.risk) or not 0.0 <= self.risk <= 1.0 \
                or not isinstance(self.requires_approval, bool) \
                or not isinstance(self.guardrail, str):
            raise ValueError("proposal fields are invalid")

    @property
    def score(self) -> float:
        return round(self.expected_gain / (0.1 + self.risk), 4)

def propose_optimizations(metrics: dict) -> list[Proposal]:
    """Evidence-gated proposals only. Never applies anything, never
    proposes weakening auth/validation/secret scanning, and stays silent
    (one collect-metrics proposal) when samples are too few to conclude."""
    if not isinstance(metrics, dict):
        raise ValueError("metrics must be a dict")
    samples = metrics.get("samples", 0)
    # Fail closed: NaN/string/bool samples or out-of-range metrics are
    # insufficient evidence, never a silent "no proposals".
    def _metric(name, lo, hi):
        v = metrics.get(name)
        return v if _is_num(v) and lo <= v <= hi else None
    invalid = [name for name, lo, hi in (
        ("cache_hit_rate", 0, 1), ("duplicate_ratio", 0, 1),
        ("index_miss_rate", 0, 1), ("cold_ratio", 0, 1),
        ("error_rate", 0, 1), ("quarantine_rate", 0, 1),
        ("p95_latency_ms", 0, float("inf")),
        ("storage_cost_monthly", 0, float("inf")))
        if name in metrics and _metric(name, lo, hi) is None]
    if not _is_int(samples) or samples < 0 or invalid:
        return [Proposal("collect_more_metrics",
                         "metrics missing/invalid/non-finite: no conclusion is safe",
                         0.1, 0.05, False, "no change until evidence threshold met")]
    if samples < 100:
        return [Proposal("collect_more_metrics",
                         f"only {samples} samples (<100): no conclusion is safe",
                         0.1, 0.05, False, "no change until evidence threshold met")]
    proposals: list[Proposal] = []
    hit = _metric("cache_hit_rate", 0, 1)
    if hit is not None and hit < 0.5:
        proposals.append(Proposal(
            "enlarge_or_warm_cache", f"cache_hit_rate={hit:.2f} over {samples} samples",
            round(0.5 - hit, 3), 0.2, False,
            "cache stays permission-keyed; no cross-principal sharing"))
    dup = _metric("duplicate_ratio", 0, 1) or 0
    if dup > 0.15:
        proposals.append(Proposal(
            "dedupe_records", f"duplicate_ratio={dup:.2f}",
            round(dup * 0.8, 3), 0.35, True,
            "keep provenance of merged records; dry-run manifest first"))
    p95 = _metric("p95_latency_ms", 0, float("inf")) or 0
    if p95 > 500 and (_metric("index_miss_rate", 0, 1) or 0) > 0.3:
        proposals.append(Proposal(
            "add_index", f"p95={p95}ms index_miss_rate={metrics['index_miss_rate']:.2f}",
            0.4, 0.25, False,
            "index built over permission-filtered fields only"))
    cold = _metric("cold_ratio", 0, 1) or 0
    if cold > 0.6 and (_metric("storage_cost_monthly", 0, float("inf")) or 0) > 0:
        proposals.append(Proposal(
            "tier_cold_records", f"cold_ratio={cold:.2f} cost=${metrics['storage_cost_monthly']}/mo",
            round(cold * 0.5, 3), 0.3, True,
            "protected/pinned/legal-hold records never tiered or deleted"))
    err = _metric("error_rate", 0, 1) or 0
    if err > 0.05:
        dominant = metrics.get("dominant_failure", "unknown")
        if dominant not in {r[0] for r in _FAILURE_RULES} | {"unknown"}:
            dominant = "unknown"  # never interpolate untrusted text into titles
        proposals.append(Proposal(
            f"fix_dominant_failure:{dominant}", f"error_rate={err:.3f} dominant={dominant}",
            round(min(0.6, err * 4), 3), 0.3, dominant in ("auth", "permission", "secret_leak"),
            "fix cause; do not retry harder against 429/auth failures"))
    quar = _metric("quarantine_rate", 0, 1) or 0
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
