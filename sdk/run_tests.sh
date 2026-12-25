#!/bin/sh
# Lane1 test runner. Run from the repo root as `sdk/run_tests.sh`
# (executable bit set; `sh sdk/run_tests.sh` also works) or from sdk/
# as `./run_tests.sh`. Go/Rust steps skip honestly when toolchains absent.
set -u
cd "$(dirname "$0")"
fail=0
echo "== python =="; (cd python && python3 -m unittest test_runtime) || fail=1
echo "== typescript =="; (cd ts && node test.ts) || fail=1
echo "== go =="
if command -v go >/dev/null 2>&1; then (cd go && go vet ./... && go test ./...) || fail=1
else echo "SKIP: no go toolchain (compile UNVERIFIED)"; fi
echo "== rust =="
if command -v cargo >/dev/null 2>&1; then (cd rust && cargo test) || fail=1
else echo "SKIP: no cargo/rustc toolchain (compile UNVERIFIED)"; fi
echo "== structural syntax/parity (go/rust fallback) =="
python3 check_syntax.py || fail=1
exit $fail
