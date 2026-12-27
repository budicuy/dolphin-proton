#!/usr/bin/env bash
set -euo pipefail

SCRIPTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPTS_DIR/common.sh"

OUT_BIN="$STAGE_DIR/shim/x86_64-windows/steam.exe"
INPUT_HASH="$(
    {
        sha256sum "$SCRIPTS_DIR/build-rust-pe.py"
        find "$REPO_ROOT/win32/common" "$REPO_ROOT/win32/exe/steam" -type f | LC_ALL=C sort | xargs -r sha256sum
    } | sha256sum | awk '{print $1}'
)"
STAMP_KEY="shim-rust:${INPUT_HASH}:x86_64-pc-windows-msvc"

if stamp_matches shim "$STAMP_KEY" && [[ -f "$OUT_BIN" ]]; then
    echo "[shim] up to date"
    exit 0
fi

python3 "$SCRIPTS_DIR/build-rust-pe.py" --target steam --stage-dir "$STAGE_DIR"
write_stamp shim "$STAMP_KEY"
echo "[shim] staged $OUT_BIN"
