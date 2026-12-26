#!/usr/bin/env bash
set -euo pipefail

SCRIPTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPTS_DIR/common.sh"

ICU_SRC_DIR="$SRC_DIR/icu"
ICU_STAGE_64="$STAGE_DIR/icu/x86_64-windows"
TRIM_SCRIPT="$SCRIPTS_DIR/trim-icudt.py"
FULL_ICU="${DOLPHIN_PROTON_FULL_ICU:-0}"
if [[ "$FULL_ICU" == "1" ]]; then
    ICU_MODE="full"
else
    TRIM_HASH="$(sha256sum "$TRIM_SCRIPT" | awk '{print $1}')"
    ICU_MODE="trimmed-${TRIM_HASH:0:12}"
fi
STAMP_KEY="${ICU_RELEASE}:${ICU_WIN64_SHA256}:x64-only:${ICU_MODE}"

if stamp_matches icu "$STAMP_KEY" \
    && [[ -f "$ICU_STAGE_64/icuuc68.dll" && -f "$ICU_STAGE_64/icuin68.dll" && -f "$ICU_STAGE_64/icudt68.dll" ]]; then
    echo "[icu] up to date ($ICU_RELEASE, x86_64 only, $ICU_MODE)"
    exit 0
fi

mkdir -p "$ICU_SRC_DIR" "$ICU_STAGE_64"

fetch_and_verify() {
    local url="$1"
    local expected_sha="$2"
    local dest="$3"

    if [[ ! -f "$dest" ]] || [[ "$(sha256sum "$dest" | awk '{print $1}')" != "$expected_sha" ]]; then
        echo "[icu] downloading $(basename "$dest")"
        curl -fL --retry 3 -o "$dest" "$url"
    fi

    local actual_sha
    actual_sha="$(sha256sum "$dest" | awk '{print $1}')"
    if [[ "$actual_sha" != "$expected_sha" ]]; then
        echo "ERROR: SHA-256 mismatch for $dest (expected $expected_sha, got $actual_sha)" >&2
        exit 1
    fi
}

WIN64_ZIP="$ICU_SRC_DIR/icu4c-68_2-Win64-MSVC2019.zip"

fetch_and_verify "$ICU_WIN64_URL" "$ICU_WIN64_SHA256" "$WIN64_ZIP"

echo "[icu] extracting x86_64 icuin68/icuuc68 DLLs"
unzip -o -j -q "$WIN64_ZIP" \
    bin64/icuin68.dll bin64/icuuc68.dll \
    -d "$ICU_STAGE_64"

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT
unzip -o -j -q "$WIN64_ZIP" bin64/icudt68.dll -d "$WORK_DIR"
mv -f "$WORK_DIR/icudt68.dll" "$WORK_DIR/icudt68.orig.dll"

if [[ "$FULL_ICU" == "1" ]]; then
    echo "[icu] DOLPHIN_PROTON_FULL_ICU=1; staging untrimmed icudt68.dll"
    cp -f "$WORK_DIR/icudt68.orig.dll" "$ICU_STAGE_64/icudt68.dll"
else
    echo "[icu] trimming icudt68.dll data package via trim-icudt.py"
    python3 "$TRIM_SCRIPT" \
        --input-dll "$WORK_DIR/icudt68.orig.dll" \
        --output-dat "$WORK_DIR/icudt68l.dat"

    if command -v icupkg >/dev/null 2>&1; then
        icupkg -l "$WORK_DIR/icudt68l.dat" >/dev/null
    fi

    cat > "$WORK_DIR/icudt68_data.S" <<'EOF'
.section .rdata, "dr"
.balign 16
.globl icudt68_dat
icudt68_dat:
.incbin "icudt68l.dat"
EOF

    cat > "$WORK_DIR/icudt68.def" <<'EOF'
LIBRARY icudt68.dll
EXPORTS
    icudt68_dat @1 DATA
EOF

    (
        cd "$WORK_DIR"
        x86_64-w64-mingw32-clang -c \
            -I"$WORK_DIR" \
            "$WORK_DIR/icudt68_data.S" \
            -o "$WORK_DIR/icudt68_data.o"
        lld-link /dll /noentry /machine:x64 \
            /def:"$WORK_DIR/icudt68.def" \
            /implib:"$WORK_DIR/icudt68.lib" \
            /out:"$ICU_STAGE_64/icudt68.dll" \
            "$WORK_DIR/icudt68_data.o"
    )

    if command -v llvm-objdump >/dev/null 2>&1; then
        OBJDUMP_OUT="$(llvm-objdump -p "$ICU_STAGE_64/icudt68.dll")"
        if ! grep -Eq '^\s*1\s+0x[0-9a-fA-F]+\s+icudt68_dat\b' <<< "$OBJDUMP_OUT"; then
            echo "ERROR: trimmed icudt68.dll missing export icudt68_dat at ordinal 1" >&2
            exit 1
        fi
        if grep -q 'DLL Name:' <<< "$OBJDUMP_OUT"; then
            echo "ERROR: trimmed icudt68.dll unexpectedly has DLL imports" >&2
            exit 1
        fi
    fi
fi

write_stamp icu "$STAMP_KEY"
echo "[icu] staged into $STAGE_DIR/icu ($ICU_MODE)"
