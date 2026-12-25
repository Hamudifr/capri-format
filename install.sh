#!/bin/sh
# .capri one-command install: fetch the single-file SDK, no dependencies.
# Pinned to a release tag by default (never mutable main).
#   CAPRI_SHA256=<hex>  REQUIRED: sha256 of capri_sdk.py at that ref,
#                        from the release page / a trusted source.
#                        No checksum, no install (fail closed).
#   CAPRI_REF=<tag-or-commit>   override the pinned ref.
#   CAPRI_HOME=<dir>            install dir (default ~/.local/bin);
#                        preserved as-is, shell-escaped in the wrapper.
# Atomic: download + checksum + selftest happen on temp files inside
# CAPRI_HOME; the live capri_sdk.py / capri are replaced by rename only
# after every check passes, so a failed install leaves any previous
# install untouched.
set -eu
REF="${CAPRI_REF:-v0.1.2}"
DEST="${CAPRI_HOME:-$HOME/.local/bin}"
case "$REF" in
  *[!A-Za-z0-9._/-]*|*..*|'') echo "bad CAPRI_REF: $REF" >&2; exit 1 ;;
esac
case "$DEST" in
  ''|*'
'*) echo "bad CAPRI_HOME" >&2; exit 1 ;;
esac
SHA="${CAPRI_SHA256:-}"
case "$SHA" in
  *[!0-9a-fA-F]*|'')
    echo "CAPRI_SHA256 is required (64 hex chars, from the release page)" >&2
    exit 1 ;;
esac
[ "${#SHA}" -eq 64 ] || {
  echo "CAPRI_SHA256 must be 64 hex chars" >&2; exit 1; }
mkdir -p "$DEST"
TMP_SDK="$(mktemp "$DEST/.capri_sdk.py.tmp.XXXXXX")"
TMP_WRAP="$(mktemp "$DEST/.capri.tmp.XXXXXX")"
trap 'rm -f "$TMP_SDK" "$TMP_WRAP"' EXIT INT TERM
curl -fsSL "https://raw.githubusercontent.com/Hamudifr/capri-format/${REF}/capri_sdk.py" -o "$TMP_SDK"
# python3 is required by the wrapper anyway; use it instead of assuming
# sha256sum exists (absent on stock macOS).
CAPRI_SHA256="$SHA" python3 - "$TMP_SDK" <<'PY'
import hashlib, hmac, os, sys
want = os.environ["CAPRI_SHA256"].lower()
got = hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest()
if not hmac.compare_digest(got, want):
    sys.exit(f"checksum mismatch: got {got}, want {want}")
PY
python3 "$TMP_SDK" selftest >/dev/null
# Single-quote-escape DEST for the wrapper: spaces, $, `, ", \ and '
# in CAPRI_HOME must survive literally, never execute or expand.
ESC=$(printf '%s' "$DEST" | sed "s/'/'\\\\''/g")
printf '#!/bin/sh\nexec python3 '\''%s/capri_sdk.py'\'' "$@"\n' "$ESC" > "$TMP_WRAP"
chmod +x "$TMP_WRAP"
mv -f "$TMP_SDK" "$DEST/capri_sdk.py"
mv -f "$TMP_WRAP" "$DEST/capri"
trap - EXIT INT TERM
"$DEST/capri" selftest
echo "installed: $DEST/capri from ref $REF (add $DEST to PATH if needed)"
