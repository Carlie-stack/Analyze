#!/usr/bin/env bash
set -euo pipefail

FILE=${1:-}
if [ -z "$FILE" ]; then
  echo "Usage: $0 <file.lua>"
  exit 1
fi

if [ ! -f "$FILE" ]; then
  echo "File not found: $FILE"
  exit 1
fi

echo "=== DETECT ==="
python src/cli.py detect "$FILE"

echo ""
echo "=== EXTRACT ==="
python src/cli.py extract "$FILE"

echo ""
echo "=== ANALYZE ==="
python src/cli.py analyze "$FILE"

echo ""
echo "=== EXTRACT BLOBS (Base85 decode) ==="
python scripts/extract_blobs.py "$FILE" || true
