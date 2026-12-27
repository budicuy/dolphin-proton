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

EXPECTED_UNIX_LIBS=(
    crypt32.so dnsapi.so ws2_32.so
    winspool.so amd_ags_x64.so msv1_0.so mmdevapi.so wineusb.so
    dwrite.so mountmgr.so secur32.so
    bcrypt.so nsiproxy.so winebus.so
    winepipewire.so
)

all_staged=1
for so in "${EXPECTED_UNIX_LIBS[@]}"; do
    if [[ ! -f "$STAGE_DIR/rust-unix/x86_64-unix/$so" ]]; then
        all_staged=0
        break
    fi
done

if stamp_matches rust-unix "$STAMP_KEY" && [[ "$all_staged" -eq 1 ]]; then
    echo "[rust-unix] up to date"
    exit 0
fi

python3 "$SCRIPTS_DIR/build-rust-unix.py" --target all --stage-dir "$STAGE_DIR" --march "$DOLPHIN_MARCH"
write_stamp rust-unix "$STAMP_KEY"
echo "[rust-unix] staged all targets"
