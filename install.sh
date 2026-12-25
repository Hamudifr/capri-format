#!/bin/sh
# .capri one-command install: fetch the single-file SDK, no dependencies.
# Pinned to a release tag by default (never mutable main).
#   CAPRI_SHA256=<hex>  REQUIRED: sha256 of capri_sdk.py at that ref,
#                        from the release page / a trusted source.
#                        No checksum, no install (fail closed). A
#                        checksum manifest (SHA256SUMS or similar)
#                        being present -- locally or in the release --
#                        does NOT waive this: the manifest would come
#                        from the same untrusted download as the SDK.
#   CAPRI_REF=<tag-or-commit>   override the pinned ref.
#   CAPRI_HOME=<dir>            install dir (default ~/.local/bin);
#                        relative paths are absolutized before use, so
#                        the installed wrapper works from any cwd.
# Atomic with rollback: download + checksum + selftest happen on temp
# files inside CAPRI_HOME; previous capri_sdk.py / capri are moved to
# backup names, the new files are renamed in, and the installed
# wrapper is selftested. If that post-rename selftest (or anything
# after the rename) fails, the backups are restored -- or the new
# files removed when there was no previous install -- so a failed
# install never leaves a broken capri behind.
set -eu
REF="${CAPRI_REF:-v0.1.3}"
if [ -n "${CAPRI_HOME:-}" ]; then
  DEST="$CAPRI_HOME"
elif [ -n "${HOME:-}" ]; then
  DEST="$HOME/.local/bin"
else
  echo "CAPRI_HOME and HOME are both unset; set CAPRI_HOME" >&2
  exit 1
fi
case "$REF" in
  *[!A-Za-z0-9._/-]*|*..*|/*|*/|*//*|-*|'')
    echo "bad CAPRI_REF: $REF" >&2; exit 1 ;;
esac
# Real newline/CR guard. $(printf '\n') alone would strip the newline
# (command substitution eats trailing newlines), so append a sentinel
# and strip that instead; the pattern below then matches an actual
# newline byte in DEST, not the two characters '\' and 'n'.
NL=$(printf '\nX'); NL=${NL%X}
CR=$(printf '\rX'); CR=${CR%X}
check_dest() {
  case "$DEST" in
    ''|*"$NL"*|*"$CR"*) echo "bad CAPRI_HOME" >&2; exit 1 ;;
  esac
}
check_dest
SHA="${CAPRI_SHA256:-}"
case "$SHA" in
  *[!0-9a-fA-F]*|'')
    echo "CAPRI_SHA256 is required (64 hex chars, from the release page)" >&2
    exit 1 ;;
esac
[ "${#SHA}" -eq 64 ] || {
  echo "CAPRI_SHA256 must be 64 hex chars" >&2; exit 1; }
mkdir -p -- "$DEST"
# Absolutize (resolving symlinks and ./ ../): a relative CAPRI_HOME
# embedded verbatim in the wrapper would break -- or worse, resolve
# against whatever directory the user later runs `capri` from.
DEST=$(CDPATH= cd -- "$DEST" && pwd -P)
check_dest
for f in "$DEST/capri_sdk.py" "$DEST/capri"; do
  if [ -e "$f" ] && [ ! -f "$f" ]; then
    echo "refusing to replace non-regular file: $f" >&2; exit 1
  fi
done
TMP_SDK="$(mktemp "$DEST/.capri_sdk.py.tmp.XXXXXX")"
TMP_WRAP="$(mktemp "$DEST/.capri.tmp.XXXXXX")"
BACKUP_SDK=""
BACKUP_WRAP=""
INSTALLED=0
rollback() {
  if [ "$INSTALLED" = 1 ]; then
    rm -f -- "$DEST/capri_sdk.py" "$DEST/capri"
    if [ -n "$BACKUP_SDK" ]; then
      mv -f -- "$BACKUP_SDK" "$DEST/capri_sdk.py" || true
    fi
    if [ -n "$BACKUP_WRAP" ]; then
      mv -f -- "$BACKUP_WRAP" "$DEST/capri" || true
    fi
  fi
  rm -f -- "$TMP_SDK" "$TMP_WRAP"
}
trap rollback EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
# HTTPS only, including across redirects: a redirect must not be able
# to downgrade the download to plain http (or another protocol).
curl --proto '=https' --proto-redir '=https' -fsSL \
  "https://raw.githubusercontent.com/Hamudifr/capri-format/${REF}/capri_sdk.py" \
  -o "$TMP_SDK"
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
# Rename phase. From here the EXIT trap is the rollback: any failure
# (including the post-rename selftest) restores the previous install.
INSTALLED=1
if [ -e "$DEST/capri_sdk.py" ] || [ -L "$DEST/capri_sdk.py" ]; then
  BACKUP_SDK="$(mktemp "$DEST/.capri_sdk.py.bak.XXXXXX")"
  rm -f -- "$BACKUP_SDK"
  mv -- "$DEST/capri_sdk.py" "$BACKUP_SDK"
fi
if [ -e "$DEST/capri" ] || [ -L "$DEST/capri" ]; then
  BACKUP_WRAP="$(mktemp "$DEST/.capri.bak.XXXXXX")"
  rm -f -- "$BACKUP_WRAP"
  mv -- "$DEST/capri" "$BACKUP_WRAP"
fi
mv -f -- "$TMP_SDK" "$DEST/capri_sdk.py"
mv -f -- "$TMP_WRAP" "$DEST/capri"
if ! "$DEST/capri" selftest; then
  echo "post-install selftest failed; rolling back" >&2
  exit 1
fi
# Success: drop the backups and disarm the rollback.
INSTALLED=0
[ -n "$BACKUP_SDK" ] && rm -f -- "$BACKUP_SDK"
[ -n "$BACKUP_WRAP" ] && rm -f -- "$BACKUP_WRAP"
trap - EXIT INT TERM
echo "installed: $DEST/capri from ref $REF (add $DEST to PATH if needed)"
