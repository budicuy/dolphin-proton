#!/usr/bin/env bash
set -euo pipefail

SCRIPTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPTS_DIR/common.sh"

COMPONENT="all"
while [[ $# -gt 0 ]]; do
    case "$1" in
        --component)
            COMPONENT="${2:?missing value for --component}"
            shift 2
            ;;
        -h|--help)
            echo "Usage: $0 [--component all|rust|wine|dxvk|vkd3d|nvapi|icu|shim|rust-pe|rust-unix|gstreamer]"
            exit 0
            ;;
        *)
            echo "Unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

check_tools() {
    local missing=()
    for cmd in "$@"; do
        if ! command -v "$cmd" >/dev/null 2>&1; then
            missing+=("$cmd")
        fi
    done
    if [[ ${#missing[@]} -gt 0 ]]; then
        echo "ERROR: missing required build tools: ${missing[*]}" >&2
        exit 1
    fi
}

ensure_llvm_mingw() {
    if ! command -v x86_64-w64-mingw32-clang >/dev/null 2>&1; then
        bash "$SCRIPTS_DIR/fetch-llvm-mingw.sh"
        export PATH="$LLVM_MINGW_DIR/bin:$PATH"
    fi
}

build_rust() {
    check_tools cargo
    echo "[rust] building dolphin-proton (release)"
    (cd "$REPO_ROOT" && cargo build --release)
}

case "$COMPONENT" in
    all)
        ensure_llvm_mingw
        check_tools cargo rustc clang ld.lld lld-link llvm-dlltool x86_64-w64-mingw32-clang meson ninja glslangValidator bison flex curl unzip python3
        build_rust
        bash "$SCRIPTS_DIR/build-wine.sh"
        bash "$SCRIPTS_DIR/build-dxvk.sh"
        bash "$SCRIPTS_DIR/build-vkd3d.sh"
        bash "$SCRIPTS_DIR/build-nvapi.sh"
        bash "$SCRIPTS_DIR/build-icu.sh"
        bash "$SCRIPTS_DIR/build-rust-pe.sh"
        bash "$SCRIPTS_DIR/build-rust-unix.sh"
        if [[ "${DOLPHIN_PROTON_BUNDLE_GSTREAMER:-1}" == "1" ]]; then
            bash "$SCRIPTS_DIR/build-gstreamer.sh"
        fi
        ;;
    rust)
        build_rust
        ;;
    wine)
        ensure_llvm_mingw
        check_tools clang ld.lld x86_64-w64-mingw32-clang bison flex
        bash "$SCRIPTS_DIR/build-wine.sh"
        ;;
    dxvk)
        ensure_llvm_mingw
        check_tools x86_64-w64-mingw32-clang meson ninja glslangValidator
        bash "$SCRIPTS_DIR/build-dxvk.sh"
        ;;
    vkd3d)
        ensure_llvm_mingw
        check_tools x86_64-w64-mingw32-clang meson ninja glslangValidator
        bash "$SCRIPTS_DIR/build-vkd3d.sh"
        ;;
    nvapi)
        ensure_llvm_mingw
        check_tools x86_64-w64-mingw32-clang meson ninja
        bash "$SCRIPTS_DIR/build-nvapi.sh"
        ;;
    icu)
        ensure_llvm_mingw
        check_tools curl unzip python3 x86_64-w64-mingw32-clang lld-link
        bash "$SCRIPTS_DIR/build-icu.sh"
        ;;
    shim)
        check_tools rustc lld-link llvm-dlltool python3
        bash "$SCRIPTS_DIR/build-shim.sh"
        ;;
    rust-pe)
        check_tools rustc lld-link llvm-dlltool python3
        bash "$SCRIPTS_DIR/build-rust-pe.sh"
        ;;
    rust-unix)
        check_tools rustc python3
        bash "$SCRIPTS_DIR/build-rust-unix.sh"
        ;;
    gstreamer)
        check_tools clang meson ninja pkg-config make
        bash "$SCRIPTS_DIR/build-gstreamer.sh"
        ;;
    *)
        echo "Unknown component: $COMPONENT" >&2
        exit 2
        ;;
esac
