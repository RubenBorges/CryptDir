#!/usr/bin/env bash
set -euo pipefail

# Resolve script directory so it works regardless of where it's invoked from
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo "==> Cleaning build artifacts and LSP caches..."

rm -rf build
rm -rf .cache
rm -f compile_commands.json

echo "==> Clean complete."
