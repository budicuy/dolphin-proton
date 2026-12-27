#!/usr/bin/env bash
set -euo pipefail

SCRIPTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPTS_DIR/common.sh"

INPUT_HASH="$(
    {
        sha256sum "$SCRIPTS_DIR/build-rust-pe.py"
        if [[ -d "$REPO_ROOT/win32" ]]; then
            find "$REPO_ROOT/win32" -type f | LC_ALL=C sort | xargs -r sha256sum
        fi
    } | sha256sum | awk '{print $1}'
)"
STAMP_KEY="rust-pe:${INPUT_HASH}:x86_64-pc-windows-msvc"

if stamp_matches rust-pe "$STAMP_KEY" \
    && [[ -f "$STAGE_DIR/shim/x86_64-windows/steam.exe" ]] \
    && [[ -f "$STAGE_DIR/rust-pe/x86_64-windows/wined3d.dll" ]] \
    && [[ -f "$STAGE_DIR/rust-pe/x86_64-windows/msxml3.dll" ]] \
    && [[ -f "$STAGE_DIR/rust-pe/x86_64-windows/msxml6.dll" ]] \
    && [[ -f "$STAGE_DIR/rust-pe/x86_64-windows/oledb32.dll" ]] \
    && [[ -f "$STAGE_DIR/rust-pe/x86_64-windows/msdaps.dll" ]] \
    && [[ -f "$STAGE_DIR/rust-pe/x86_64-windows/msisip.dll" ]] \
    && [[ -f "$STAGE_DIR/rust-pe/x86_64-windows/opengl32.dll" ]] \
    && [[ -f "$STAGE_DIR/rust-pe/x86_64-windows/mfh264enc.dll" ]] \
    && [[ -f "$STAGE_DIR/rust-pe/x86_64-windows/l3codecx.ax" ]] \
    && [[ -f "$STAGE_DIR/rust-pe/x86_64-windows/version.dll" ]] \
    && [[ -f "$STAGE_DIR/rust-pe/x86_64-windows/xinput9_1_0.dll" ]] \
    && [[ -f "$STAGE_DIR/rust-pe/x86_64-windows/xinput1_3.dll" ]] \
    && [[ -f "$STAGE_DIR/rust-pe/x86_64-windows/xinput1_4.dll" ]] \
    && [[ -f "$STAGE_DIR/rust-pe/x86_64-windows/xinputuap.dll" ]] \
    && [[ -f "$STAGE_DIR/rust-pe/x86_64-windows/mfwmaaec.dll" ]] \
    && [[ -f "$STAGE_DIR/rust-pe/x86_64-windows/wmvdecod.dll" ]] \
    && [[ -f "$STAGE_DIR/rust-pe/x86_64-windows/wmadmod.dll" ]] \
    && [[ -f "$STAGE_DIR/rust-pe/x86_64-windows/mfasfsrcsnk.dll" ]] \
    && [[ -f "$STAGE_DIR/rust-pe/x86_64-windows/avicap32.dll" ]] \
    && [[ -f "$STAGE_DIR/rust-pe/x86_64-windows/difxapi.dll" ]] \
    && [[ -f "$STAGE_DIR/rust-pe/x86_64-windows/sensapi.dll" ]] \
    && [[ -f "$STAGE_DIR/rust-pe/x86_64-windows/wevtsvc.dll" ]] \
    && [[ -f "$STAGE_DIR/bridges/x86_64-windows/dolphin-endfield-bridge.exe" ]] \
    && [[ -f "$STAGE_DIR/bridges/x86_64-windows/dolphin-silver-palace-bridge.exe" ]] \
    && [[ -f "$STAGE_DIR/bridges/x86_64-windows/dolphin-xxmi-bridge.exe" ]]; then
    echo "[rust-pe] up to date"
    exit 0
fi

python3 "$SCRIPTS_DIR/build-rust-pe.py" --target all --stage-dir "$STAGE_DIR"
write_stamp rust-pe "$STAMP_KEY"
echo "[rust-pe] staged all targets"
