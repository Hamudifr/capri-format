#!/usr/bin/env python3
"""Syntax-check alternative for Go/Rust when no toolchain exists.

NOT a compiler: checks delimiter balance (string/comment aware), API parity
across the 4 SDKs, test presence, and no-network/no-dep invariants.
Go/Rust compile+test remain UNVERIFIED until `go test ./...` / `cargo test`
run on a machine with those toolchains.
"""
import re, sys
from pathlib import Path

ROOT = Path(__file__).parent
FAIL = []


def strip_strings_comments(src: str, lang: str) -> str:
    out, i, n = [], 0, len(src)
    while i < n:
        c, nxt = src[i], src[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            while i < n and src[i] != "\n":
                i += 1
        elif c == "/" and nxt == "*":
            i += 2
            while i + 1 < n and src[i:i + 2] != "*/":
                i += 1
            i += 2
        elif c in "\"'`":
            quote, i = c, i + 1
            # Rust lifetimes ('a) are not char literals: only treat 'x' / '\n' as char
            if lang == "rust" and quote == "'" and not (
                    i + 1 < n and src[i + 1] == "'" or (i < n and src[i] == "\\")):
                out.append(c); continue
            while i < n and src[i] != quote:
                i += 2 if src[i] == "\\" and quote != "`" else 1
            i += 1
            out.append('""')
        else:
            out.append(c); i += 1
    return "".join(out)


def check_balance(path: Path, lang: str) -> None:
    src = strip_strings_comments(path.read_text(), lang)
    pairs, stack = {")": "(", "]": "[", "}": "{"}, []
    for pos, c in enumerate(src):
        if c in "([{":
            stack.append(c)
        elif c in ")]}":
            if not stack or stack.pop() != pairs[c]:
                FAIL.append(f"{path.name}: unbalanced {c} at stripped offset {pos}")
                return
    if stack:
        FAIL.append(f"{path.name}: unclosed {stack}")
    else:
        print(f"ok balance {path.relative_to(ROOT)}")


def main() -> int:
    for p, lang in [(ROOT / "go/capri.go", "go"), (ROOT / "go/capri_test.go", "go"),
                    (ROOT / "rust/src/lib.rs", "rust"), (ROOT / "ts/capri.ts", "ts")]:
        check_balance(p, lang)

    go, rust, ts, py = [(ROOT / p).read_text() for p in
                        ("go/capri.go", "rust/src/lib.rs", "ts/capri.ts", "python/capri_runtime.py")]
    parity = {  # concept -> per-language needle
        "parse": ["func Parse(", "pub fn parse(", "export function parse(", "def parse_text("],
        "validate": ["func Validate(", "pub fn validate(", "export function validate(", "def validate_records("],
        "query": ["func Query(", "pub fn query(", "export function query(", "def retrieve("],
        "jsonl-in": ["func ParseJSONL(", "pub fn parse_jsonl(", "export function parseJsonl(", "def parse_jsonl("],
        "jsonl-out": ["func ToJSONL(", "pub fn to_jsonl(", "export function toJsonl(", '"jsonl"'],
        "budget-tiers": ["BudgetTiers", "budget_tier", "BUDGET_TIERS", "BUDGET_TIERS"],
        "supersedes": ["Supersedes", "supersedes", "supersedes", "supersedes"],
        "scope": ["Scope", "scope", "scope", "scope"],
        "trust": ["Trust", "trust", "trust", "trust"],
        "header-defaults": ["#capri/", "#capri/", "#capri/", "#capri/"],
        "include": ["#include", "#include", "#include", "#include"],
        "license-note": ["MIT License"] * 4,
    }
    for concept, needles in parity.items():
        for lang, src, needle in zip(("go", "rust", "ts", "py"), (go, rust, ts, py), needles):
            if needle not in src:
                FAIL.append(f"parity: {lang} missing {concept} ({needle!r})")
    print(f"ok parity {len(parity)} concepts x 4 SDKs" if not FAIL else "parity failures below")
    # Actual conformance: shared fixture parsed by core + runtime + TS;
    # Go/Rust run same assertions in their test suites under CI toolchains.
    import json as _json, subprocess as _sp, sys as _sys
    _sys.path.insert(0, str(ROOT.parent)); _sys.path.insert(0, str(ROOT / "python"))
    import capri_sdk as _core
    from capri_runtime import Capri as _Capri
    fixture = (ROOT / "conformance.capri").read_text()
    expected = _json.loads((ROOT / "conformance.json").read_text())
    core = {r["id"]: r for r in _core.parse(fixture)}
    run = {r.id: r for r in _Capri.from_text(fixture).records}
    checks = [
        len(core) == expected["records"] == len(run),
        core["2"]["supersedes"] == "old" and run["2"].supersedes == ["old"],
        core["3"]["supersedes"] == "old" and run["3"].supersedes == ["old"],
        core["1"]["conf"] == 0.9 and run["1"].trust == 0.9,
        core["3"]["conf"] == 0.6 and run["3"].trust == 0.6,
        (core["2"]["tier"], core["3"]["tier"]) == ("hot", "cold"),
        (run["2"].tier, run["3"].tier) == ("hot", "cold"),
        bool(_core.validate("@1 f confidence=high body here\n")) and _core.parse("@1 f timeout=30 limit\n")[0]["body"]=="timeout=30 limit",
        [r["id"] for r in _core.query(_core.parse(fixture), "email", top=9)] == expected["ranking_email"],
        [r["id"] for r in _Capri.from_text(fixture).retrieve("email", k=9)] == expected["ranking_email"],
    ]
    tsrun = _sp.run(["node", "-e",
        "import('./ts/capri.ts').then(async m=>{const fs=await import('fs');"
        "const p=m.parse(fs.readFileSync('conformance.capri','utf8'));"
        "const by=Object.fromEntries(p.records.map(r=>[r.id,r]));"
        "console.log(JSON.stringify([p.records.length,by['2'].supersedes,by['3'].supersedes,by['1'].trust,by['3'].trust,by['2'].tier,by['3'].tier]))})"],
        cwd=ROOT, capture_output=True, text=True)
    try: ts_vals = _json.loads(tsrun.stdout.strip().splitlines()[-1])
    except Exception: ts_vals = None
    checks.append(ts_vals == [4, ["old"], ["old"], 0.9, 0.6, "hot", "cold"])
    if not all(checks):
        FAIL.append(f"conformance fixture mismatch checks={checks} ts={ts_vals} err={tsrun.stderr[:200]}")
    else:
        print(f"ok conformance fixture {sum(checks)}/{len(checks)} core+runtime+ts actual parse/query; go/rust same assertions in CI")
    # Edge conformance (conformance.json "edge_cases"): same cases asserted
    # in all four test suites; executed here for python+ts.
    edge = ("#capri/1\tev=reported\n@1 f !email,-spam Email body\n"
            "@2 f Second body\n@3 f !café trigger body\n@4 f \\^0 literal\n"
            "@5 f cost=-5 email\n@6 f cost=0 email\n")
    from capri_runtime import parse_text as _pt, parse_jsonl as _pj
    _recs, _verb, _iss, _inc = _pt(edge)
    _by = {r.id: r for r in _recs}
    _edge_checks = [
        # header ev= is per-record only in Python (spec+core); TS below
        # still stamps it -- frozen-port divergence, see sdk/README.capri
        _by["1"].ev == "unverified"
        and any(i["code"] == "header" for i in _iss)
        and _by["2"].triggers == ["email"]
        and _by["2"].neg == ["spam"],
        _by["3"].triggers == ["café"] and _by["4"].body == "^0 literal",
        (_by["5"].cost, _by["6"].cost) == (-5, 0),
        _pj('{"id":"1","kind":"f","body":"x","ev":null}\n')[0] == [],
        _pj('{"id":"1","kind":"f","body":"\\ud800"}\n')[0] == [],
        _pj('{"id":"1","kind":"f","body":"x","trust":1e999}\n')[0] == [],
    ]
    _ts_edge = _sp.run(["node", "--input-type=module", "-e",
        "import * as m from './ts/capri.ts';"
        "const p=m.parse('#capri/1\\tev=reported\\n@1 f !email,-spam Email body\\n"
        "@2 f Second body\\n@3 f !café trigger body\\n@4 f \\\\^0 literal\\n"
        "@5 f cost=-5 email\\n@6 f cost=0 email\\n');"
        "const by=Object.fromEntries(p.records.map(r=>[r.id,r]));"
        "console.log(JSON.stringify([by['1'].ev,by['2'].triggers,by['2'].neg,"
        "by['3'].triggers,by['4'].body,by['5'].cost,by['6'].cost,"
        "m.parseJsonl('{\"id\":\"1\",\"kind\":\"f\",\"body\":\"x\",\"ev\":null}').records.length]))"],
        cwd=ROOT, capture_output=True, text=True)
    try:
        _ts_vals = _json.loads(_ts_edge.stdout.strip().splitlines()[-1])
    except Exception:
        _ts_vals = None
    _edge_checks.append(_ts_vals == ["reported", ["email"], ["spam"], ["café"],
                                     "^0 literal", -5, 0, 0])
    if not all(_edge_checks):
        FAIL.append(f"edge conformance mismatch checks={_edge_checks} ts={_ts_vals} err={_ts_edge.stderr[:200]}")
    else:
        print(f"ok edge conformance {sum(_edge_checks)}/{len(_edge_checks)} python+ts actual; go/rust same assertions in CI")

    # Lane C parity (conformance.json edge_cases): single-char terms/
    # triggers, scope glob */?/**, unicode default cost (code points).
    # Executed here for python+ts; go/rust assert the same in their suites.
    _parity_text = ("@1 f !x alpha x\n@2 f !email,-y email beta\n"
                    "@3 f scope=repo/capri !email email gamma\n"
                    "@4 f scope=repo/other !email email delta\n"
                    "@5 f scope=repo/capri/sub !email email eps\n"
                    "@6 f café \U0001f600\n")
    _ec = expected["edge_cases"]
    _pc = _Capri.from_text(_parity_text)
    _pids = lambda q, **kw: sorted(r["id"] for r in _pc.retrieve(q, **kw))
    _parity_checks = [
        _pids("x") == _ec["single_char_query_ids"],
        _pids("email y") == _ec["neg_single_char_trigger_ids"],
        _pids("email -y") == _ec["query_negation_single_char_ids"],
        all(_pids("email", scope=sc) == want
            for sc, want in _ec["scope_glob_ids"].items()),
        _pc.by_id["6"].cost == _ec["unicode_default_cost"],
        _pj('{"id":"1","kind":"f","body":"café \\ud83d\\ude00"}\n')[0][0].cost
            == _ec["unicode_default_cost_jsonl"],
    ]
    try:
        _pc.retrieve("email", scope="a:b")
        _parity_checks.append(False)
    except ValueError:
        _parity_checks.append(_ec["scope_invalid_query_empty_or_raise"])
    _bad_scope = _Capri.from_text("@1 f scope=repo/**b body text\n")
    _parity_checks.append(
        ("scope" in {i["code"] for i in _bad_scope.validate()["errors"]})
        == _ec["scope_doublestar_segment_error"])
    _ts_parity = _sp.run(["node", "--input-type=module", "-e",
        "import * as m from './ts/capri.ts';"
        f"const p=m.parse({_json.dumps(_parity_text)});"
        "const ids=(q,scope)=>m.query(p.records,q,"
        "{today:'2026-12-24',scope}).map(r=>r.id).sort();"
        "console.log(JSON.stringify([ids('x'),ids('email y'),"
        "ids('email -y'),"
        + ",".join(f"ids('email',{_json.dumps(sc)})"
                   for sc in _ec["scope_glob_ids"])
        + ",ids('email','a:b'),p.records[5].cost,"
        "m.parseJsonl('{\"id\":\"1\",\"kind\":\"f\","
        "\"body\":\"café \\\\ud83d\\\\ude00\"}\\n').records[0].cost,"
        "m.validate(m.parse('@1 f scope=repo/**b body text\\n').records,"
        "'2026-12-24').some(i=>i.code==='scope')]))"],
        cwd=ROOT, capture_output=True, text=True)
    try:
        _ts_pvals = _json.loads(_ts_parity.stdout.strip().splitlines()[-1])
    except Exception:
        _ts_pvals = None
    _parity_checks.append(_ts_pvals == [
        _ec["single_char_query_ids"], _ec["neg_single_char_trigger_ids"],
        _ec["query_negation_single_char_ids"],
        *[_ec["scope_glob_ids"][sc] for sc in _ec["scope_glob_ids"]],
        [], _ec["unicode_default_cost"], _ec["unicode_default_cost_jsonl"],
        _ec["scope_doublestar_segment_error"]])
    if not all(_parity_checks):
        FAIL.append(f"parity conformance mismatch checks={_parity_checks} "
                    f"ts={_ts_pvals} err={_ts_parity.stderr[:800]}")
    else:
        print(f"ok parity conformance {sum(_parity_checks)}/{len(_parity_checks)} "
              "python+ts actual (single-char/scope-glob/unicode-cost); "
              "go/rust same assertions in CI")

    go_tests = len(re.findall(r"^func Test\w+", (ROOT / "go/capri_test.go").read_text(), re.M))
    rust_tests = rust.count("#[test]")
    print(f"go tests declared: {go_tests}; rust tests declared: {rust_tests}")
    if go_tests < 5 or rust_tests < 5:
        FAIL.append("expected >=5 declared tests in each of go/rust")

    for name, src in (("go", go), ("rust", rust), ("ts", ts), ("py", py)):
        for bad in ("http.Get", "reqwest", "fetch(", "urllib", "requests."):
            if bad in src:
                FAIL.append(f"opsec: {name} contains network call {bad}")
    if "[dependencies]\n" not in (ROOT / "rust/Cargo.toml").read_text():
        FAIL.append("rust Cargo.toml missing empty [dependencies]")
    print("ok opsec: no network calls in any SDK; rust deps empty")

    if FAIL:
        print("\nFAILURES:"); [print(" -", f) for f in FAIL]
        return 1
    import shutil
    go_ok, rust_ok = bool(shutil.which("go")), bool(shutil.which("cargo"))
    print(f"\nstructural checks passed (toolchains present: go={go_ok} cargo={rust_ok}; "
          "compile evidence comes from sdk/run_tests.sh / CI, not this script)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
