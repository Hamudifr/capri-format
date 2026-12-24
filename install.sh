#!/bin/sh
# .capri one-command install: fetch the single-file SDK, no dependencies.
set -eu
DEST="${CAPRI_HOME:-$HOME/.local/bin}"
mkdir -p "$DEST"
curl -fsSL https://raw.githubusercontent.com/Hamudifr/capri-format/main/capri_sdk.py -o "$DEST/capri_sdk.py"
printf '#!/bin/sh\nexec python3 "%s/capri_sdk.py" "$@"\n' "$DEST" > "$DEST/capri"
chmod +x "$DEST/capri"
"$DEST/capri" selftest
echo "installed: $DEST/capri (add $DEST to PATH if needed)"
