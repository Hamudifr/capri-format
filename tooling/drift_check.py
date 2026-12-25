#!/usr/bin/env python3
"""Source-drift hash check for .capri files (stdlib only).

What already existed: a header `sha=<12 hex>` pins the verbatim block
(capri_sdk.validate reports "src drift: verbatim hash mismatch"), and
tooling/check_docs.py byte-guards the README/LICENSE pairs. The gap this
tool closes: a header `src=<local file>` whose source changed after the
.capri copy was made, and verbatim blocks with no pin at all -- both
drift silently today.

For each .capri file given (or every *.capri under --scan DIR):
  DRIFT       header sha != sha256(verbatim)[:12], or header sha !=
              sha256(src file)[:12] when src is a local file that is not
              the .capri file itself. Exit 1.
  UNPINNED    verbatim present but no header sha. Warning; --strict
              makes it exit 1.
  UNVERIFIABLE header sha present, no verbatim, and src is a URL /
              missing / not a plain local path: the pin cannot be
              checked from here. Warning; --strict makes it exit 1.
  ok          pin matches verbatim and/or the local src file.
  Records with a local-file src= but no file-level pin are counted as
  `record-src unpinned` (the format has no per-record hash field in
  capri/1; this tool does not invent one). Informational only.

--pin rewrites the header sha= to the verbatim hash. It refuses when a
local src file exists and differs from the verbatim block (pinning
would bless drift) and when there is no verbatim block to pin.

Honest limit: sha is 12 hex chars (48 bits). That catches accidents and
casual edits, not a determined adversary -- it is an integrity check,
not a signature. See docs/THREAT-MODEL.capri.

Usage:
  python3 tooling/drift_check.py [--strict] FILE.capri...
  python3 tooling/drift_check.py --scan . [--strict]
  python3 tooling/drift_check.py --pin FILE.capri...
Exit: 0 ok, 1 drift (or strict warning), 2 usage/IO error.
"""
import hashlib
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
import capri_sdk as sdk  # noqa: E402

HEADER = re.compile(r"^#capri/1((?:\s+\S+)*)\s*$")
KV = re.compile(r"^([a-z]+)=(\S+)$")


def _sha12(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


def _header_fields(text):
    """(fields dict, header line index or None). Only line 1 counts."""
    first = text.split("\n", 1)[0].rstrip("\r")
    m = HEADER.match(first)
    if not m:
        return {}, None
    fields = {}
    for tok in m.group(1).split():
        kv = KV.match(tok)
        if kv:
            fields[kv.group(1)] = kv.group(2)
    return fields, 0


def _local_src(path, src):
    """Resolve src= to a local file Path, or None if not checkable.

    URLs, message ids, file:line pointers and the .capri file itself
    (self-referential src=, used by SPEC.capri etc.) are not sources
    whose drift can be checked against the pin.
    """
    if not src or "://" in src or src.startswith(("mailto:", "urn:")):
        return None
    cand = (path.parent / src)
    # strip a trailing :line pointer, e.g. src=doc.md:12
    if not cand.is_file() and re.search(r":\d+$", src):
        cand = path.parent / re.sub(r":\d+$", "", src)
    if not cand.is_file():
        return None
    try:
        if cand.resolve() == path.resolve():
            return None
    except OSError:
        return None
    return cand


def check_file(path):
    """Return (status, detail). status in ok/drift/unpinned/unverifiable."""
    text = path.read_text(encoding="utf-8")
    fields, _ = _header_fields(text)
    pin, src = fields.get("sha"), fields.get("src")
    verb = sdk.verbatim(text)
    src_file = _local_src(path, src)
    notes = []
    if pin:
        if verb is not None and _sha12(verb) != pin:
            return "drift", f"verbatim sha {_sha12(verb)} != header sha {pin}"
        if src_file is not None:
            actual = _sha12(src_file.read_text(encoding="utf-8"))
            if actual != pin:
                return "drift", f"src {src} sha {actual} != header sha {pin}"
            notes.append(f"src {src} matches pin")
        if verb is not None:
            notes.append("verbatim matches pin")
        if verb is None and src_file is None:
            return "unverifiable", f"pin {pin} but no verbatim and src={src!r} not a local file"
        return "ok", "; ".join(notes)
    if verb is not None:
        return "unpinned", "verbatim block with no header sha= (run --pin)"
    # No pin, no verbatim: count record-level local src pointers.
    try:
        recs = sdk.parse(text)
    except ValueError as e:
        return "drift", f"unparseable: {e}"
    unpinned = sum(1 for r in recs if _local_src(path, r.get("src")))
    if unpinned:
        return "ok", f"no file pin; {unpinned} record-src unpinned (no per-record hash in capri/1)"
    return "ok", "no pin, nothing to drift against"


def pin_file(path):
    """Add/update header sha= from the verbatim block. Returns detail."""
    text = path.read_text(encoding="utf-8")
    fields, idx = _header_fields(text)
    verb = sdk.verbatim(text)
    if verb is None:
        raise ValueError("no verbatim block to pin")
    src_file = _local_src(path, fields.get("src"))
    if src_file is not None and src_file.read_text(encoding="utf-8") != verb:
        raise ValueError(
            f"src {fields.get('src')} differs from verbatim; refusing to bless drift "
            "(regenerate the .capri from the source instead)")
    digest = _sha12(verb)
    lines = text.split("\n")
    if idx is None:
        lines.insert(0, f"#capri/1 sha={digest}")
    elif "sha" in fields:
        lines[0] = re.sub(r"sha=[0-9a-f]{12}", f"sha={digest}", lines[0])
    else:
        lines[0] = lines[0].rstrip() + f" sha={digest}"
    path.write_text("\n".join(lines), encoding="utf-8")
    return f"pinned sha={digest}"


def main(argv):
    strict = "--strict" in argv
    pin = "--pin" in argv
    args = [a for a in argv if not a.startswith("--")]
    files = []
    if "--scan" in argv:
        if len(args) != 1:
            print("usage: drift_check.py --scan DIR [--strict]", file=sys.stderr)
            return 2
        files = sorted(p for p in Path(args[0]).rglob("*.capri")
                       if "__pycache__" not in p.parts)
    else:
        files = [Path(a) for a in args]
    if not files:
        print(__doc__.split("Usage:")[1].strip(), file=sys.stderr)
        return 2
    fail = 0
    for path in files:
        try:
            if pin:
                print(f"pin {path}: {pin_file(path)}")
                continue
            status, detail = check_file(path)
        except (OSError, ValueError) as e:
            print(f"error {path}: {e}", file=sys.stderr)
            return 2
        print(f"{status} {path}: {detail}")
        if status == "drift" or (strict and status in ("unpinned", "unverifiable")):
            fail = 1
    return fail


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
