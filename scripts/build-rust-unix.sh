#!/usr/bin/env bash
set -euo pipefail

SCRIPTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPTS_DIR/common.sh"

INPUT_HASH="$(
    {
        printf 'DOLPHIN_MARCH=%s\n' "$DOLPHIN_MARCH"
        sha256sum "$SCRIPTS_DIR/build-rust-unix.py"
        if [[ -d "$REPO_ROOT/unix" ]]; then
            find "$REPO_ROOT/unix" -type f | LC_ALL=C sort | xargs -r sha256sum
        fi
    } | sha256sum | awk '{print $1}'
)"
STAMP_KEY="rust-unix:${INPUT_HASH}:x86_64-unknown-linux-gnu:${DOLPHIN_MARCH}"

if stamp_matches rust-unix "$STAMP_KEY" \
    && [[ -f "$STAGE_DIR/rust-unix/x86_64-unix/crypt32.so" ]] \
    && [[ -f "$STAGE_DIR/rust-unix/x86_64-unix/dnsapi.so" ]] \
    && [[ -f "$STAGE_DIR/rust-unix/x86_64-unix/ws2_32.so" ]]; then
    echo "[rust-unix] up to date"
    exit 0
fi

python3 "$SCRIPTS_DIR/build-rust-unix.py" --target all --stage-dir "$STAGE_DIR" --march "$DOLPHIN_MARCH"
write_stamp rust-unix "$STAMP_KEY"
echo "[rust-unix] staged all targets"
