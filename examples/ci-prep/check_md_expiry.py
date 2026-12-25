#!/usr/bin/env python3
"""Flag expired/invalid exp= dates in Markdown HTML-comment metadata.

Why: comment metadata (<!-- id=x ev=verified exp=2027-12-31 -->) is a
convention other tools read, but no converter enforces it, so an expired
date otherwise goes stale silently. This check makes expiry visible in
CI. It reads dates only; it never upgrades evidence or edits files.

Usage: python3 check_md_expiry.py [--today YYYY-MM-DD] FILE.md [...]
Exit 1 if any exp= is invalid or before today, else 0.
Stdlib only.
"""
import re
import sys
from datetime import date

COMMENT = re.compile(r"<!--(.*?)-->", re.S)
EXP = re.compile(r"\bexp=([^\s]+)")


def check(text, today):
    """Return list of problem strings for one markdown text."""
    problems = []
    for m in COMMENT.finditer(text):
        for e in EXP.finditer(m.group(1)):
            raw = e.group(1)
            try:
                when = date.fromisoformat(raw)
            except ValueError:
                problems.append(f"invalid exp={raw!r} in comment metadata")
                continue
            if when < today:
                problems.append(f"expired exp={raw} (today {today.isoformat()})")
    return problems


def main(argv):
    today = date.today()
    files = []
    i = 0
    while i < len(argv):
        if argv[i] == "--today" and i + 1 < len(argv):
            today = date.fromisoformat(argv[i + 1])
            i += 2
        else:
            files.append(argv[i])
            i += 1
    if not files:
        print(__doc__)
        return 2
    bad = 0
    for path in files:
        with open(path, encoding="utf-8") as fh:
            for problem in check(fh.read(), today):
                print(f"{path}: {problem}")
                bad += 1
    if not bad:
        print(f"ok: no expired markdown metadata in {len(files)} file(s)")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
