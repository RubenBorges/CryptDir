#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

APP_NAME="cryptdir"
BUILD_DIR="build"
BINARY_PATH="$BUILD_DIR/src/$APP_NAME"

# Default to ~/.local/bin; overridden by --user, --system, --prefix, or --dir
BIN_DIR="$HOME/.local/bin"
ACTION="install"
FORCE_REBUILD=0

print_help() {
    cat <<EOF
Usage: ./install.sh [OPTIONS]

Install or uninstall $APP_NAME.

Options:
  --user              Install to ~/.local/bin (default, no sudo required)
  --system            Install to /usr/local/bin (uses sudo if needed)
  --prefix <dir>      Install to <dir>/bin
  -d, --dir <path>    Install directly to <path> (e.g., ~/HomeBin)
  --rebuild           Force a fresh Release build before installing
  --uninstall         Remove $APP_NAME from the target directory
  -h, --help          Show this help message

Examples:
  ./install.sh                       # Installs to ~/.local/bin/$APP_NAME
  ./install.sh --system              # Installs system-wide to /usr/local/bin/$APP_NAME
  ./install.sh --dir ~/HomeBin       # Installs directly to ~/HomeBin/$APP_NAME
  ./install.sh --prefix /opt/crypt   # Installs to /opt/crypt/bin/$APP_NAME
  ./install.sh --uninstall --dir ~/HomeBin
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --user)
            BIN_DIR="$HOME/.local/bin"
            shift
            ;;
        --system)
            BIN_DIR="/usr/local/bin"
            shift
            ;;
        --prefix)
            if [[ -z "${2:-}" ]]; then
                echo "Error: --prefix requires a directory path." >&2
                exit 1
            fi
            BIN_DIR="${2%/}/bin"
            shift 2
            ;;
        --prefix=*)
            VAL="${1#*=}"
            if [[ -z "$VAL" ]]; then
                echo "Error: --prefix requires a directory path." >&2
                exit 1
            fi
            BIN_DIR="${VAL%/}/bin"
            shift
            ;;
        -d|--dir)
            if [[ -z "${2:-}" ]]; then
                echo "Error: $1 requires a directory path." >&2
                exit 1
            fi
            BIN_DIR="${2%/}"
            shift 2
            ;;
        --dir=*)
            VAL="${1#*=}"
            if [[ -z "$VAL" ]]; then
                echo "Error: --dir requires a directory path." >&2
                exit 1
            fi
            BIN_DIR="${VAL%/}"
            shift
            ;;
        --rebuild)
            FORCE_REBUILD=1
            shift
            ;;
        --uninstall)
            ACTION="uninstall"
            shift
            ;;
        -h|--help)
            print_help
            exit 0
            ;;
        *)
            echo "Error: Unknown option '$1'" >&2
            print_help
            exit 1
            ;;
    esac
done

TARGET_BIN="$BIN_DIR/$APP_NAME"

# Helper to run commands with sudo only if target directory isn't writable
run_privileged() {
    if [[ -e "$BIN_DIR" && ! -w "$BIN_DIR" ]] || [[ ! -e "$BIN_DIR" && ! -w "$(dirname "$BIN_DIR")" ]]; then
        if command -v sudo >/dev/null 2>&1; then
            sudo "$@"
        else
            echo "Error: Permission denied for $BIN_DIR and 'sudo' is not available." >&2
            exit 1
        fi
    else
        "$@"
    fi
}

if [[ "$ACTION" == "uninstall" ]]; then
    if [[ -f "$TARGET_BIN" ]]; then
        echo "==> Removing $TARGET_BIN..."
        run_privileged rm -f "$TARGET_BIN"
        echo "==> $APP_NAME uninstalled."
    else
        echo "==> $APP_NAME is not installed at $TARGET_BIN."
    fi
    exit 0
fi

# Check prerequisites before attempting to build
if [[ ! -f "$BINARY_PATH" || "$FORCE_REBUILD" -eq 1 ]]; then
    for tool in cmake c++; do
        if ! command -v "$tool" >/dev/null 2>&1; then
            echo "Error: Required build tool '$tool' is not installed." >&2
            exit 1
        fi
    done

    echo "==> Building $APP_NAME (Release)..."
    if [[ -x "./autobuild.sh" ]]; then
        ./autobuild.sh Release
    else
        cmake -S . -B "$BUILD_DIR" -DCMAKE_BUILD_TYPE=Release
        cmake --build "$BUILD_DIR" --parallel
    fi
fi

if [[ ! -f "$BINARY_PATH" ]]; then
    echo "Error: Build succeeded, but binary was not found at $BINARY_PATH." >&2
    exit 1
fi

echo "==> Installing $APP_NAME to $TARGET_BIN..."
run_privileged mkdir -p "$BIN_DIR"
run_privileged install -m 0755 "$BINARY_PATH" "$TARGET_BIN"

echo "==> Successfully installed: $TARGET_BIN"

# Verify whether BIN_DIR is in the user's PATH
case ":$PATH:" in
    *":$BIN_DIR:"*)
        echo "==> Run '$APP_NAME --help' to get started."
        ;;
    *)
        echo "==> Warning: $BIN_DIR is not in your \$PATH."
        echo "    Add the following to your shell profile (~/.bashrc, ~/.zshrc, or ~/.profile):"
        echo "    export PATH=\"$BIN_DIR:\$PATH\""
        ;;
esac
