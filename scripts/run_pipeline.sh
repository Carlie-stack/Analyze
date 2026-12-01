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

python src/cli.py analyze "$FILE"
