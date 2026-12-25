#!/usr/bin/env python3
"""Docs dual-maintenance guard: README.capri/LICENSE.capri verbatim must
byte-match README.md/LICENSE and header sha must match. Also guards the
root cleanup: launch/review disposition files live in docs/, not the
repo root, and README references must point at the docs/ paths.
Exit 1 on drift."""
import hashlib, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))
import capri_sdk as sdk
ROOT = Path(__file__).parent.parent
fail = 0
for cap, src in [("README.capri", "README.md"), ("LICENSE.capri", "LICENSE")]:
    text, source = (ROOT/cap).read_text(encoding="utf-8"), (ROOT/src).read_text(encoding="utf-8")
    verb = sdk.verbatim(text)
    sha = hashlib.sha256(source.encode()).hexdigest()[:12]
    ok = verb == source and f"sha={sha}" in text.splitlines()[0]
    print(f"{'ok' if ok else 'DRIFT'} {cap} <-> {src} sha={sha}")
    fail += 0 if ok else 1
# Root cleanup guard (2026-12-25): these moved root -> docs/. A copy
# reappearing at root, a missing docs/ target, or a stale bare-root
# reference in README.md is drift.
MOVED = ["LAUNCH.capri", "DISPOSITION.capri", "GROK-DISPOSITION.capri"]
readme = (ROOT/"README.md").read_text(encoding="utf-8")
for name in MOVED:
    ok = (ROOT/"docs"/name).is_file() and not (ROOT/name).exists()
    print(f"{'ok' if ok else 'DRIFT'} docs/{name} present, root copy absent")
    fail += 0 if ok else 1
    stale = f"`{name}`" in readme or f"({name})" in readme
    print(f"{'ok' if not stale else 'DRIFT'} README.md has no bare-root ref to {name}")
    fail += 1 if stale else 0
sys.exit(1 if fail else 0)
