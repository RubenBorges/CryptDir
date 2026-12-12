#!/usr/bin/env bash
set -euo pipefail

# Resolve script directory so it works regardless of where it's invoked from
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

BUILD_TYPE="${1:-Release}"
BUILD_DIR="build"

# Prefer Ninja if installed, otherwise fall back to Unix Makefiles
if command -v ninja >/dev/null 2>&1; then
    GENERATOR="Ninja"
else
    GENERATOR="Unix Makefiles"
fi

echo "==> Configuring CryptDir ($BUILD_TYPE) using $GENERATOR..."
cmake -B "$BUILD_DIR" -G "$GENERATOR" -DCMAKE_BUILD_TYPE="$BUILD_TYPE"

echo "==> Building CryptDir..."
cmake --build "$BUILD_DIR" -j"$(nproc)"

# Symlink compile_commands.json to project root for clangd LSP
if [[ -f "$BUILD_DIR/compile_commands.json" ]]; then
    ln -sf "$BUILD_DIR/compile_commands.json" compile_commands.json
fi

echo "==> Build complete! Binary available at: $BUILD_DIR/src/cryptdir"
