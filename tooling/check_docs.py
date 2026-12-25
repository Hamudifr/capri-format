#!/usr/bin/env python3
"""Docs dual-maintenance guard: README.capri/LICENSE.capri verbatim must
byte-match README.md/LICENSE and header sha must match. Exit 1 on drift."""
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
sys.exit(1 if fail else 0)
