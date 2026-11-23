#!/usr/bin/env bash
# build-bridge-release.sh — package the portable companion bridge kit.
#
# The bridge and scanner sources are tracked in bridge-src/ so anyone who
# clones this repository can rebuild the tarball. They are already sanitised;
# the guard below fails closed if a development-host identifier or private
# state ever reappears. No token, log, model weight or private note is staged.
set -euo pipefail

PROJECT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VERSION="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["version"])' "$PROJECT/package.json")"
NAME="salt-ai-pillar-bridge-${VERSION}"
BUILD="$PROJECT/build/bridge-release"
STAGE="$BUILD/$NAME"
OUT="$PROJECT/${NAME}.tar.gz"

for required in \
    bridge-src/ai_bridge.py \
    bridge-src/ask-ollama-pillars.py \
    LICENSE \
    public-bridge/BRIDGE-README.md \
    schemas/salt-pillar.schema.json; do
    [ -f "$PROJECT/$required" ] || { echo "missing required file: $required" >&2; exit 1; }
done

rm -rf "$BUILD"
mkdir -p "$STAGE/schemas"

cp "$PROJECT/bridge-src/ai_bridge.py" "$STAGE/ai_bridge.py"
cp "$PROJECT/bridge-src/ask-ollama-pillars.py" "$STAGE/ask-ollama-pillars.py"
cp "$PROJECT/LICENSE" "$STAGE/LICENSE"
cp "$PROJECT/public-bridge/BRIDGE-README.md" "$STAGE/BRIDGE-README.md"
cp "$PROJECT/schemas/salt-pillar.schema.json" "$STAGE/schemas/salt-pillar.schema.json"

# Fail closed on host identifiers and private state.
if grep -RInE '/home/marootiyiy|marootiyiy|192\.168\.122\.1' "$STAGE"; then
    echo "refusing to package: development-host identifier remains" >&2
    exit 1
fi
if [ -e "$STAGE/bridge-token" ] || [ -e "$STAGE/ai-bridge.log" ]; then
    echo "refusing to package: token or log staged" >&2
    exit 1
fi

find "$STAGE" -type f -name '*.py' -exec chmod 0755 {} +
find "$STAGE" -type f ! -name '*.py' -exec chmod 0644 {} +
find "$STAGE" -type d -exec chmod 0755 {} +

rm -f "$OUT" "$OUT.sha256"
tar -C "$BUILD" -czf "$OUT" "$NAME"
(
    cd "$PROJECT"
    sha256sum "$NAME.tar.gz" > "$NAME.tar.gz.sha256"
)

echo "built: $OUT"
echo "sha256: $(awk '{print $1}' "$OUT.sha256")"
echo "verify: sha256sum -c $(basename "$OUT.sha256")"
