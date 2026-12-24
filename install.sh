#!/bin/sh
# .capri one-command install: fetch the single-file SDK, no dependencies.
# Pinned to a release tag by default (never mutable main). Override with
# CAPRI_REF=<tag-or-commit>. Set CAPRI_SHA256=<hex> to verify the download
# against a checksum you obtained from the release page.
set -eu
REF="${CAPRI_REF:-v0.1.1}"
DEST="${CAPRI_HOME:-$HOME/.local/bin}"
mkdir -p "$DEST"
curl -fsSL "https://raw.githubusercontent.com/Hamudifr/capri-format/${REF}/capri_sdk.py" -o "$DEST/capri_sdk.py"
if [ -n "${CAPRI_SHA256:-}" ]; then
  echo "${CAPRI_SHA256}  $DEST/capri_sdk.py" | sha256sum -c -
fi
printf '#!/bin/sh\nexec python3 "%s/capri_sdk.py" "$@"\n' "$DEST" > "$DEST/capri"
chmod +x "$DEST/capri"
"$DEST/capri" selftest
echo "installed: $DEST/capri from ref $REF (add $DEST to PATH if needed)"
