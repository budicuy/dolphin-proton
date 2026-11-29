#!/usr/bin/env bash
set -euo pipefail

SCRIPTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPTS_DIR/common.sh"

TARGET="dolphin"
while [[ $# -gt 0 ]]; do
    case "$1" in
        --target)
            TARGET="${2:?missing value for --target}"
            shift 2
            ;;
        -h|--help)
            echo "Usage: $0 [--target dolphin|steam|heroic]"
            exit 0
            ;;
        *)
            echo "Unknown argument: $1" >&2
            echo "Usage: $0 [--target dolphin|steam|heroic]" >&2
            exit 2
            ;;
    esac
done

SRC_RUNNER="$DIST_DIR/$DOLPHIN_PROTON_VERSION"
[[ -x "$SRC_RUNNER/proton" ]] || {
    echo "Packaged runner not found at $SRC_RUNNER. Run scripts/package-runner.sh first." >&2
    exit 1
}

case "$TARGET" in
    dolphin)
        INSTALL_BASE="${XDG_DATA_HOME:-$HOME/.local/share}/dolphin-launcher/runners/Dolphin-Proton"
        ;;
    steam)
        INSTALL_BASE="${XDG_DATA_HOME:-$HOME/.local/share}/Steam/compatibilitytools.d"
        ;;
    heroic)
        INSTALL_BASE="${XDG_CONFIG_HOME:-$HOME/.config}/heroic/tools/proton"
        ;;
    *)
        echo "Invalid --target '$TARGET' (expected: dolphin, steam, or heroic)" >&2
        exit 2
        ;;
esac

DEST_RUNNER="$INSTALL_BASE/$DOLPHIN_PROTON_VERSION"

mkdir -p "$INSTALL_BASE"
rm -rf "$DEST_RUNNER"
cp -a "$SRC_RUNNER" "$DEST_RUNNER"

echo "[install-local] installed $DEST_RUNNER (target: $TARGET)"
if [[ "$TARGET" == "dolphin" ]]; then
    ln -sfn "$DOLPHIN_PROTON_VERSION" "$INSTALL_BASE/current"
    echo "[install-local] updated symlink $INSTALL_BASE/current -> $DOLPHIN_PROTON_VERSION"
fi
