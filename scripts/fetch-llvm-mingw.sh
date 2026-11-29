#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TOOLCHAIN_ROOT="${LLVM_MINGW_DIR:-$REPO_ROOT/build/toolchains/llvm-mingw}"
LLVM_MINGW_TAG="${LLVM_MINGW_TAG:-20261117}"
LLVM_MINGW_FLAVOR="${LLVM_MINGW_FLAVOR:-ucrt-ubuntu-22.04-x86_64}"
LLVM_MINGW_URL="https://github.com/mstorsjo/llvm-mingw/releases/download/${LLVM_MINGW_TAG}/llvm-mingw-${LLVM_MINGW_TAG}-${LLVM_MINGW_FLAVOR}.tar.xz"

ensure_widl_symlink() {
    if [[ ! -x "$TOOLCHAIN_ROOT/bin/widl" && -x "$TOOLCHAIN_ROOT/bin/x86_64-w64-mingw32-widl" ]]; then
        ln -sf x86_64-w64-mingw32-widl "$TOOLCHAIN_ROOT/bin/widl"
    fi
}

if [[ -x "$TOOLCHAIN_ROOT/bin/x86_64-w64-mingw32-clang" ]]; then
    ensure_widl_symlink
    echo "[llvm-mingw] already present at $TOOLCHAIN_ROOT"
    exit 0
fi

mkdir -p "$(dirname "$TOOLCHAIN_ROOT")"
TMP_ARCHIVE="$(mktemp /tmp/llvm-mingw-XXXXXX.tar.xz)"
TMP_EXTRACT="$(mktemp -d /tmp/llvm-mingw-extract-XXXXXX)"
trap 'rm -rf "$TMP_ARCHIVE" "$TMP_EXTRACT"' EXIT

echo "[llvm-mingw] downloading $LLVM_MINGW_URL"
curl -fL --retry 5 --retry-all-errors --retry-delay 2 -o "$TMP_ARCHIVE" "$LLVM_MINGW_URL"

echo "[llvm-mingw] extracting to $TOOLCHAIN_ROOT"
tar -xf "$TMP_ARCHIVE" -C "$TMP_EXTRACT"
EXTRACTED_DIR="$(find "$TMP_EXTRACT" -mindepth 1 -maxdepth 1 -type d | head -n1)"
[[ -n "$EXTRACTED_DIR" ]] || { echo "ERROR: failed to locate extracted llvm-mingw directory" >&2; exit 1; }

rm -rf "$TOOLCHAIN_ROOT"
mv "$EXTRACTED_DIR" "$TOOLCHAIN_ROOT"
ensure_widl_symlink

"$TOOLCHAIN_ROOT/bin/x86_64-w64-mingw32-clang" --version | head -n 1
echo "[llvm-mingw] ready at $TOOLCHAIN_ROOT"
