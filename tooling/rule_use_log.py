#!/usr/bin/env python3
"""Local rule-use log: which records surface, without logging the user.

Design (privacy first, minimal implementation; docs/RULE-USE-LOG.capri):
  * OFF by default. Nothing is written unless a log path is passed
    explicitly or CAPRI_RULE_LOG is set. No network, ever.
  * One JSON object per query, append-only JSONL, file mode 0600:
      {"v":1, "day":"2026-12-25", "file":"<hmac12>", "outcome":"hits",
       "ids":["1","4"], "kinds":["g","r"], "ev":["verified","verified"]}
    Logged: day (not time), record ids/kinds/evidence of surfaced hits,
    outcome (hits|abstain|no_verified), and an HMAC tag of the .capri
    file path. NEVER logged: query text, record bodies, src pointers,
    user identity, hostname, or the path itself. The HMAC key is a
    random local file next to the log (<log>.key, 0600); without it the
    tag does not reveal the path, and deleting the key orphans old tags.
  * Retention is the owner's: `prune --days 90` drops older lines.
    `aggregate` counts surfaced ids and, given the .capri file, lists
    records that never surfaced (stale-rule candidates).
  * Symlinked log paths are refused (a planted symlink must not turn
    the log into an append primitive against another file).

This is a usage counter for pruning dead rules, not an audit trail:
ids alone cannot prove a rule was followed, and a local writer can
forge lines. Do not use it as evidence of compliance.

Usage:
  echo "send email" | python3 tooling/rule_use_log.py record \
      --log ~/.capri/rule-use.jsonl --file examples/rules.capri
  python3 tooling/rule_use_log.py aggregate --log ~/.capri/rule-use.jsonl \
      [--file examples/rules.capri]
  python3 tooling/rule_use_log.py prune --log ~/.capri/rule-use.jsonl --days 90
Exit: 0 ok, 2 usage/IO error.
"""
import hashlib
import hmac
import json
import os
import secrets
import sys
from collections import Counter
from datetime import date, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
import capri_sdk as sdk  # noqa: E402

OUTCOMES = ("hits", "abstain", "no_verified")


def _key(log_path):
    key_path = Path(str(log_path) + ".key")
    if key_path.is_symlink():
        raise ValueError(f"refusing symlinked key file: {key_path}")
    if not key_path.exists():
        key_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(secrets.token_bytes(32))
    return key_path.read_bytes()


def file_tag(log_path, capri_path):
    """Salted tag for a .capri path; reveals nothing without the key."""
    msg = str(Path(capri_path).resolve()).encode("utf-8")
    return hmac.new(_key(log_path), msg, hashlib.sha256).hexdigest()[:12]


def log_hits(log_path, capri_path, hits, outcome=None, today=None):
    """Append one privacy-minimal line. No-op (returns None) if log_path
    is falsy -- the log is opt-in. `hits` are record dicts from
    capri_sdk.query; only id/kind/ev are read from them."""
    if not log_path:
        return None
    log_path = Path(log_path)
    if log_path.is_symlink():
        raise ValueError(f"refusing symlinked log file: {log_path}")
    if outcome is None:
        if not hits:
            outcome = "abstain"
        elif not any(h.get("ev") in ("verified", "reported") for h in hits):
            outcome = "no_verified"
        else:
            outcome = "hits"
    if outcome not in OUTCOMES:
        raise ValueError(f"outcome must be one of {OUTCOMES}")
    entry = {
        "v": 1,
        "day": (today or date.today()).isoformat(),
        "file": file_tag(log_path, capri_path),
        "outcome": outcome,
        "ids": [str(h["id"]) for h in hits],
        "kinds": [h.get("kind", "?") for h in hits],
        "ev": [h.get("ev", "unverified") for h in hits],
    }
    log_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, separators=(",", ":")) + "\n")
    return entry


def read_entries(log_path):
    entries = []
    for ln in Path(log_path).read_text(encoding="utf-8").splitlines():
        ln = ln.strip()
        if not ln:
            continue
        try:
            e = json.loads(ln)
        except json.JSONDecodeError:
            continue  # torn last line from a crash: skip, never crash
        if isinstance(e, dict) and e.get("v") == 1:
            entries.append(e)
    return entries


def aggregate(log_path, capri_path=None):
    entries = read_entries(log_path)
    counts = Counter()
    outcomes = Counter()
    last_seen = {}
    for e in entries:
        outcomes[e.get("outcome", "?")] += 1
        for rid in e.get("ids", []):
            counts[str(rid)] += 1
            last_seen[str(rid)] = max(last_seen.get(str(rid), ""), e.get("day", ""))
    result = {"queries": len(entries), "outcomes": dict(outcomes),
              "surfaced": {rid: {"count": n, "last": last_seen[rid]}
                           for rid, n in counts.most_common()}}
    if capri_path:
        recs = sdk.parse(Path(capri_path).read_text(encoding="utf-8"))
        result["never_surfaced"] = [str(r["id"]) for r in recs
                                    if str(r["id"]) not in counts]
    return result


def prune(log_path, days, today=None):
    """Drop entries older than `days`. Returns (kept, dropped)."""
    cutoff = ((today or date.today()) - timedelta(days=days)).isoformat()
    entries = read_entries(log_path)
    kept = [e for e in entries if e.get("day", "") >= cutoff]
    log_path = Path(log_path)
    if log_path.is_symlink():
        raise ValueError(f"refusing symlinked log file: {log_path}")
    tmp = Path(str(log_path) + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        for e in kept:
            f.write(json.dumps(e, separators=(",", ":")) + "\n")
    os.replace(tmp, log_path)
    return len(kept), len(entries) - len(kept)


def _opt(argv, name, default=None):
    return argv[argv.index(name) + 1] if name in argv else default


def main(argv):
    if not argv or argv[0] not in ("record", "aggregate", "prune"):
        print(__doc__.split("Usage:")[1].strip(), file=sys.stderr)
        return 2
    cmd = argv[0]
    log_path = _opt(argv, "--log") or os.environ.get("CAPRI_RULE_LOG")
    if not log_path:
        print("no log path: pass --log or set CAPRI_RULE_LOG (log is opt-in)",
              file=sys.stderr)
        return 2
    try:
        if cmd == "record":
            capri_path = _opt(argv, "--file")
            if not capri_path:
                print("record needs --file RULES.capri; query comes from stdin "
                      "(argv would leak it to ps)", file=sys.stderr)
                return 2
            query_text = sys.stdin.read().strip()
            recs = sdk.parse(Path(capri_path).read_text(encoding="utf-8"))
            hits = sdk.query(recs, query_text, top=10)
            entry = log_hits(log_path, capri_path, hits)
            for h in hits:
                print(f"@{h['id']} {h['kind']} {h['body']}")
            print(f"logged outcome={entry['outcome']} ids={entry['ids']} "
                  f"(query text not logged)", file=sys.stderr)
        elif cmd == "aggregate":
            print(json.dumps(aggregate(log_path, _opt(argv, "--file")),
                             indent=2, sort_keys=True))
        else:
            days = int(_opt(argv, "--days", "90"))
            kept, dropped = prune(log_path, days)
            print(f"pruned: kept {kept}, dropped {dropped} (>{days} days)")
    except (OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
