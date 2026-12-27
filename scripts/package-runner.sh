#!/usr/bin/env bash
set -euo pipefail

SCRIPTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPTS_DIR/common.sh"

ARG_STAGE_DIR="$STAGE_DIR"
ARG_OUT_DIR="$DIST_DIR"
PROTON_BIN="$REPO_ROOT/target/release/dolphin-proton"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --stage-dir)
            ARG_STAGE_DIR="${2:?missing value for --stage-dir}"
            shift 2
            ;;
        --out-dir)
            ARG_OUT_DIR="${2:?missing value for --out-dir}"
            shift 2
            ;;
        --proton-bin)
            PROTON_BIN="${2:?missing value for --proton-bin}"
            shift 2
            ;;
        *)
            echo "Unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

[[ -x "$PROTON_BIN" ]] || { echo "Missing executable proton binary: $PROTON_BIN" >&2; exit 1; }

WINE_STAGE="$ARG_STAGE_DIR/wine/usr"
[[ -x "$WINE_STAGE/bin/wine" ]] || { echo "Missing staged wine binary in $WINE_STAGE/bin" >&2; exit 1; }
[[ -x "$WINE_STAGE/bin/wineserver" ]] || { echo "Missing staged wineserver binary in $WINE_STAGE/bin" >&2; exit 1; }

RUNNER_DIR="$ARG_OUT_DIR/$DOLPHIN_PROTON_VERSION"
rm -rf "$RUNNER_DIR"
mkdir -p \
    "$RUNNER_DIR/files/bin" \
    "$RUNNER_DIR/files/lib/wine" \
    "$RUNNER_DIR/files/lib/wine/icu/x86_64-windows" \
    "$RUNNER_DIR/files/lib/dxvk/x86_64-windows" \
    "$RUNNER_DIR/files/lib/vkd3d-proton/x86_64-windows" \
    "$RUNNER_DIR/files/lib/nvapi/x86_64-windows" \
    "$RUNNER_DIR/files/share/wine"

install -Dm755 "$PROTON_BIN" "$RUNNER_DIR/proton"
printf '%s\n' "$DOLPHIN_PROTON_VERSION" > "$RUNNER_DIR/version"

# Bundle project license and third-party notices for compliant binary redistribution
install -Dm644 "$REPO_ROOT/LICENSE" "$RUNNER_DIR/LICENSE"
install -Dm644 "$REPO_ROOT/THIRD_PARTY_NOTICES.md" "$RUNNER_DIR/THIRD_PARTY_NOTICES.md"
if [[ -d "$REPO_ROOT/licenses" ]]; then
    cp -a "$REPO_ROOT/licenses" "$RUNNER_DIR/licenses"
fi

WINE_SHORT="${WINE_REF:0:8}"
cat > "$RUNNER_DIR/dolphin-native.json" <<EOF
{
  "schema_version": 1,
  "runner_mode": "native",
  "requires_steamrt": false,
  "name": "Dolphin Proton",
  "version": "$DOLPHIN_PROTON_VERSION",
  "arch": "x86_64",
  "components": {
    "wine": "wine-cachyos@${WINE_SHORT}",
    "dxvk": "${DXVK_REF} (d3d11,dxgi)",
    "vkd3d_proton": "${VKD3D_PROTON_REF} (d3d12,d3d12core)",
    "dxvk_nvapi": "${DXVK_NVAPI_REF}"
  }
}
EOF

cat > "$RUNNER_DIR/compatibilitytool.vdf" <<EOF
"compatibilitytools"
{
  "compat_tools"
  {
    "$DOLPHIN_PROTON_VERSION"
    {
      "install_path" "."
      "display_name" "Dolphin Proton ($DOLPHIN_PROTON_VERSION)"
      "from_oslist"  "windows"
      "to_oslist"    "linux"
    }
  }
}
EOF

cat > "$RUNNER_DIR/toolmanifest.vdf" <<EOF
"manifest"
{
  "version" "2"
  "commandline" "/proton %verb%"
  "use_sessions" "1"
}
EOF

cp -a "$WINE_STAGE/bin/wine" "$RUNNER_DIR/files/bin/wine"
cp -a "$WINE_STAGE/bin/wineserver" "$RUNNER_DIR/files/bin/wineserver"
for sub in x86_64-unix x86_64-windows i386-windows; do
    if [[ -d "$WINE_STAGE/lib/wine/$sub" ]]; then
        cp -a "$WINE_STAGE/lib/wine/$sub" "$RUNNER_DIR/files/lib/wine/"
    fi
done

# Support both wine64/wine64-preloader and wine/wine-preloader naming in x86_64-only builds
if [[ ! -x "$RUNNER_DIR/files/lib/wine/x86_64-unix/wine64" && -x "$RUNNER_DIR/files/lib/wine/x86_64-unix/wine" ]]; then
    ln -sfn wine "$RUNNER_DIR/files/lib/wine/x86_64-unix/wine64"
fi
if [[ ! -x "$RUNNER_DIR/files/lib/wine/x86_64-unix/wine64-preloader" && -x "$RUNNER_DIR/files/lib/wine/x86_64-unix/wine-preloader" ]]; then
    ln -sfn wine-preloader "$RUNNER_DIR/files/lib/wine/x86_64-unix/wine64-preloader"
fi

# wine-cachyos preloader_exec() rewrites x86_64-unix/wine to i386-unix/wine64{-preloader}
# when spawning AMD64 child processes (e.g. wineboot, explorer, game subprocesses).
# Mirror wine64 + wine64-preloader into i386-unix/.
for bin in wine64 wine64-preloader; do
    if [[ ! -x "$RUNNER_DIR/files/lib/wine/x86_64-unix/$bin" ]]; then
        echo "Missing staged Wine loader binary: files/lib/wine/x86_64-unix/$bin" >&2
        exit 1
    fi
done
mkdir -p "$RUNNER_DIR/files/lib/wine/i386-unix"
ln -sfn ../x86_64-unix/wine64 "$RUNNER_DIR/files/lib/wine/i386-unix/wine64"
ln -sfn ../x86_64-unix/wine64-preloader "$RUNNER_DIR/files/lib/wine/i386-unix/wine64-preloader"
if [[ -d "$WINE_STAGE/share/wine" ]]; then
    cp -a "$WINE_STAGE/share/wine/." "$RUNNER_DIR/files/share/wine/"
    if [[ "${DOLPHIN_PROTON_FULL_NLS:-0}" != "1" && -d "$RUNNER_DIR/files/share/wine/nls" ]]; then
        python3 "$SCRIPTS_DIR/trim-wine-nls.py" "$RUNNER_DIR/files/share/wine"
    elif [[ "${DOLPHIN_PROTON_FULL_NLS:-0}" == "1" ]]; then
        echo "[package] DOLPHIN_PROTON_FULL_NLS=1 set; skipping Wine NLS trim"
    fi
fi

# Strictly copy only DX11 + DX12 (+ opt-in NVAPI) DLLs
for dll in d3d11.dll dxgi.dll; do
    src="$ARG_STAGE_DIR/dxvk/x86_64-windows/$dll"
    [[ -f "$src" ]] || { echo "Missing staged DXVK DLL: $src" >&2; exit 1; }
    cp -f "$src" "$RUNNER_DIR/files/lib/dxvk/x86_64-windows/$dll"
done

for dll in d3d12.dll d3d12core.dll; do
    src="$ARG_STAGE_DIR/vkd3d/x86_64-windows/$dll"
    [[ -f "$src" ]] || { echo "Missing staged VKD3D DLL: $src" >&2; exit 1; }
    cp -f "$src" "$RUNNER_DIR/files/lib/vkd3d-proton/x86_64-windows/$dll"
done

NVAPI_SRC="$ARG_STAGE_DIR/nvapi/x86_64-windows/nvapi64.dll"
[[ -f "$NVAPI_SRC" ]] || { echo "Missing staged NVAPI DLL: $NVAPI_SRC" >&2; exit 1; }
cp -f "$NVAPI_SRC" "$RUNNER_DIR/files/lib/nvapi/x86_64-windows/nvapi64.dll"

# ICU 68.2 64-bit DLLs required by wine-cachyos icu.dll forwarders (e.g. .NET/Sharphereal in WuWa)
for dll in icudt68.dll icuin68.dll icuuc68.dll; do
    src="$ARG_STAGE_DIR/icu/x86_64-windows/$dll"
    [[ -f "$src" ]] || { echo "Missing staged ICU DLL: $src" >&2; exit 1; }
    cp -f "$src" "$RUNNER_DIR/files/lib/wine/icu/x86_64-windows/$dll"
done

# Minimal native steam.exe child-launcher shim (required by HoYoProtect AC on Linux)
SHIM_SRC="$ARG_STAGE_DIR/shim/x86_64-windows/steam.exe"
[[ -f "$SHIM_SRC" ]] || { echo "Missing staged steam.exe shim: $SHIM_SRC" >&2; exit 1; }
cp -f "$SHIM_SRC" "$RUNNER_DIR/files/lib/wine/x86_64-windows/steam.exe"

# Rust `#![no_std]` PE64 DLL overrides (opt-out: DOLPHIN_PROTON_NO_RUST_PE=1)
if [[ "${DOLPHIN_PROTON_NO_RUST_PE:-0}" != "1" ]]; then
    RUST_PE_DIR="$ARG_STAGE_DIR/rust-pe/x86_64-windows"
    for dll in \
        wined3d.dll msxml3.dll msxml6.dll oledb32.dll msdaps.dll msisip.dll \
        opengl32.dll mfh264enc.dll l3codecx.ax \
        version.dll xinput9_1_0.dll xinput1_3.dll xinput1_4.dll xinputuap.dll \
        mfwmaaec.dll wmvdecod.dll wmadmod.dll mfasfsrcsnk.dll \
        avicap32.dll difxapi.dll sensapi.dll wevtsvc.dll \
        icmp.dll normaliz.dll security.dll sfc.dll wmi.dll usp10.dll \
        lz32.dll shfolder.dll iprop.dll psapi.dll audioses.dll mferror.dll \
        bcryptprimitives.dll msimg32.dll avrt.dll \
        atlthunk.dll nsi.dll dwmapi.dll powrprof.dll cryptbase.dll \
        userenv.dll wtsapi32.dll hid.dll pdh.dll \
        d2d1.dll evr.dll cryptui.dll wldap32.dll mscms.dll dsound.dll \
        cfgmgr32.dll propsys.dll bcrypt.dll iphlpapi.dll winmm.dll shlwapi.dll; do
        src="$RUST_PE_DIR/$dll"
        [[ -f "$src" ]] || { echo "Missing staged Rust PE DLL: $src" >&2; exit 1; }
        cp -f "$src" "$RUNNER_DIR/files/lib/wine/x86_64-windows/$dll"
    done
    # Drop unused OpenGL Unix backend (replaced by zero-import opengl32.dll stub)
    rm -f "$RUNNER_DIR/files/lib/wine/x86_64-unix/opengl32.so"
    # Remove zero-importer / DXVK-VKD3D-overridden Wine x64 modules (Wave-1, Wave-2, Ring-1)
    for pruned in \
        winsqlite3.dll \
        msi.dll msiexec.exe winemsibuilder.exe \
        riched32.dll atiadlxx.dll \
        dhtmled.ocx mscoree.dll fusion.dll \
        gameux.dll scrobj.dll activeds.dll \
        adsldp.dll ieproxy.dll wmp.dll \
        d3dcompiler_43.dll opcservices.dll mstask.dll \
        d3d11.dll d3d12.dll \
        glu32.dll wuapi.dll wshom.ocx \
        dx8vb.dll uianimation.dll qmgr.dll hlink.dll \
        wiaservc.dll explorerframe.dll msimtf.dll comsvcs.dll \
        netcfgx.dll directmanipulation.dll browseui.dll uiribbon.dll \
        inseng.dll dsuiext.dll dsquery.dll dispex.dll \
        diasymreader.dll xolehlp.dll mmcndmgr.dll \
        objsel.dll infosoft.dll mtxdm.dll windows.media.speech.dll \
        taskschd.dll unicows.dll appxdeploymentclient.dll \
        dsdmo.dll \
        winebth.sys; do
        rm -f "$RUNNER_DIR/files/lib/wine/x86_64-windows/$pruned"
    done
    # Prune verified dead share/wine/winmd files and sync dead wine.inf references
    if [[ "${DOLPHIN_PROTON_FULL_SHARE:-0}" != "1" && -f "$RUNNER_DIR/files/share/wine/wine.inf" ]]; then
        python3 "$SCRIPTS_DIR/trim-wine-share.py" "$RUNNER_DIR/files/share/wine"
    elif [[ "${DOLPHIN_PROTON_FULL_SHARE:-0}" == "1" ]]; then
        echo "[package] DOLPHIN_PROTON_FULL_SHARE=1 set; skipping share/wine trim"
    fi
else
    echo "[package] DOLPHIN_PROTON_NO_RUST_PE=1 set; keeping Wine PE64 DLLs intact"
fi

# Rust `#![no_std]` ELF Unixlib overrides (opt-out: DOLPHIN_PROTON_NO_RUST_UNIX=1)
if [[ "${DOLPHIN_PROTON_NO_RUST_UNIX:-0}" != "1" ]]; then
    RUST_UNIX_DIR="$ARG_STAGE_DIR/rust-unix/x86_64-unix"
    for so in \
        crypt32.so dnsapi.so ws2_32.so \
        winspool.so amd_ags_x64.so msv1_0.so mmdevapi.so wineusb.so \
        dwrite.so mountmgr.so secur32.so \
        bcrypt.so nsiproxy.so winebus.so \
        winepipewire.so; do
        src="$RUST_UNIX_DIR/$so"
        [[ -f "$src" ]] || { echo "Missing staged Rust Unixlib: $src" >&2; exit 1; }
        cp -f "$src" "$RUNNER_DIR/files/lib/wine/x86_64-unix/$so"
    done
    # Remove dead/orphan Unixlib modules (DLL pruned, zero unix_funcs, legacy webcam, --without-opencl, or replaced by Rust winepipewire)
    for pruned_so in \
        windows.media.speech.so \
        kerberos.so \
        netapi32.so \
        winedmo.so \
        avicap32.so \
        opencl.so \
        odbc32.so \
        winebth.so \
        winepulse.so \
        winealsa.so; do
        rm -f "$RUNNER_DIR/files/lib/wine/x86_64-unix/$pruned_so"
    done
else
    echo "[package] DOLPHIN_PROTON_NO_RUST_UNIX=1 set; keeping Wine Unixlib .so intact"
fi

# Bundle migrated `#![no_std]` Win32 PE64 game bridges when staged
BRIDGES_DIR="$ARG_STAGE_DIR/bridges/x86_64-windows"
if [[ -d "$BRIDGES_DIR" ]]; then
    mkdir -p "$RUNNER_DIR/files/bin/win32"
    for exe in dolphin-endfield-bridge.exe dolphin-silver-palace-bridge.exe dolphin-xxmi-bridge.exe; do
        if [[ -f "$BRIDGES_DIR/$exe" ]]; then
            install -Dm755 "$BRIDGES_DIR/$exe" "$RUNNER_DIR/files/bin/win32/$exe"
        fi
    done
fi

# Optional bundled minimal decode-only GStreamer fallback (with static libav)
GST_STAGE_DIR="$ARG_STAGE_DIR/gstreamer"
if [[ -d "$GST_STAGE_DIR/lib" ]]; then
    mkdir -p "$RUNNER_DIR/files/lib/gstreamer"
    cp -a "$GST_STAGE_DIR/lib" "$RUNNER_DIR/files/lib/gstreamer/"
elif [[ "${DOLPHIN_PROTON_REQUIRE_GSTREAMER:-0}" == "1" ]]; then
    echo "Missing staged minimal GStreamer fallback in $GST_STAGE_DIR/lib" >&2
    exit 1
fi

# Drop developer-only static import archives (*.a) and winedbg executables never used at runtime
find "$RUNNER_DIR/files/lib/wine" -type f -name '*.a' -delete
rm -f "$RUNNER_DIR/files/lib/wine/i386-windows/winedbg.exe" "$RUNNER_DIR/files/lib/wine/x86_64-windows/winedbg.exe"

# Prune i386-windows/ to the verified Micro-WoW64 allowlist (opt-out: DOLPHIN_PROTON_FULL_WOW64=1)
if [[ "${DOLPHIN_PROTON_FULL_WOW64:-0}" != "1" && -d "$RUNNER_DIR/files/lib/wine/i386-windows" ]]; then
    python3 "$SCRIPTS_DIR/prune-wow64.py" "$RUNNER_DIR/files/lib/wine/i386-windows"
elif [[ "${DOLPHIN_PROTON_FULL_WOW64:-0}" == "1" ]]; then
    echo "[package] DOLPHIN_PROTON_FULL_WOW64=1 set; skipping Micro-WoW64 prune"
fi

# Strip DWARF debug sections from real ELF and PE binaries (opt-out: DOLPHIN_PROTON_NO_STRIP=1)
if [[ "${DOLPHIN_PROTON_NO_STRIP:-0}" != "1" ]]; then
    if command -v strip >/dev/null 2>&1; then
        strip --strip-unneeded "$RUNNER_DIR/proton" 2>/dev/null || true
        find "$RUNNER_DIR/files/bin" "$RUNNER_DIR/files/lib/wine/x86_64-unix" \
            -type f ! -name 'wine64-preloader' -print0 \
            | xargs -0 -r -n 16 -P "$(nproc)" bash -c '
                for f in "$@"; do
                    if [[ "$(od -An -tx1 -N4 "$f" 2>/dev/null | tr -d " \n")" == "7f454c46" ]]; then
                        strip --strip-debug "$f" 2>/dev/null || true
                    fi
                done
            ' _
        if [[ -d "$RUNNER_DIR/files/lib/gstreamer/lib" ]]; then
            find "$RUNNER_DIR/files/lib/gstreamer/lib" -type f -name '*.so*' -print0 \
                | xargs -0 -r -n 16 -P "$(nproc)" bash -c '
                    for f in "$@"; do
                        if [[ "$(od -An -tx1 -N4 "$f" 2>/dev/null | tr -d " \n")" == "7f454c46" ]]; then
                            strip --strip-unneeded "$f" 2>/dev/null || true
                        fi
                    done
                ' _
        fi
    fi

    PE_STRIP=""
    if command -v x86_64-w64-mingw32-strip >/dev/null 2>&1; then
        PE_STRIP="x86_64-w64-mingw32-strip"
    elif command -v llvm-strip >/dev/null 2>&1; then
        PE_STRIP="llvm-strip"
    fi

    if [[ -n "$PE_STRIP" ]]; then
        find \
            "$RUNNER_DIR/files/lib/wine/x86_64-windows" \
            "$RUNNER_DIR/files/lib/wine/i386-windows" \
            "$RUNNER_DIR/files/lib/dxvk" \
            "$RUNNER_DIR/files/lib/vkd3d-proton" \
            "$RUNNER_DIR/files/lib/nvapi" \
            $( [[ -d "$RUNNER_DIR/files/bin/win32" ]] && printf '%s' "$RUNNER_DIR/files/bin/win32" ) \
            -type f -print0 \
            | xargs -0 -r -n 32 -P "$(nproc)" bash -c '
                strip_bin="$1"
                shift
                for f in "$@"; do
                    if [[ "$(od -An -tx1 -N2 "$f" 2>/dev/null | tr -d " \n")" == "4d5a" ]]; then
                        "$strip_bin" --strip-unneeded "$f" 2>/dev/null || true
                    fi
                done
            ' _ "$PE_STRIP"
    elif [[ "${DOLPHIN_PROTON_REQUIRE_STRIP:-0}" == "1" ]]; then
        echo "ERROR: neither x86_64-w64-mingw32-strip nor llvm-strip found (DOLPHIN_PROTON_REQUIRE_STRIP=1)" >&2
        exit 1
    else
        echo "[package] WARNING: neither x86_64-w64-mingw32-strip nor llvm-strip found; skipping PE stripping" >&2
    fi
fi

# Generate prefix seed before WoW64 stubbing so fresh prefixes do not fall back
# to wineboot -u (which hits syswow64\rundll32.exe c0000135 and breaks WuWa ACE).
# Opt out: DOLPHIN_PROTON_GENERATE_SEED=0
if [[ "${DOLPHIN_PROTON_GENERATE_SEED:-1}" == "1" ]]; then
    python3 "$SCRIPTS_DIR/generate-prefix-seed.py" \
        --runner "$RUNNER_DIR" \
        --out "$RUNNER_DIR/files/share/dolphin-prefix-seed/seed.bin.zlib"
fi

# Replace Micro-WoW64 with 32 verified export-exact PE32 stubs for WuWa ACE
# (opt-out: DOLPHIN_PROTON_FULL_WOW64=1 or DOLPHIN_PROTON_NO_WOW64_STUBS=1)
if [[ "${DOLPHIN_PROTON_FULL_WOW64:-0}" != "1" && "${DOLPHIN_PROTON_NO_WOW64_STUBS:-0}" != "1" && -d "$RUNNER_DIR/files/lib/wine/i386-windows" ]]; then
    STUB_ARGS=("$RUNNER_DIR/files/lib/wine/i386-windows")
    SEED_FILE="$RUNNER_DIR/files/share/dolphin-prefix-seed/seed.bin.zlib"
    if [[ -f "$SEED_FILE" ]]; then
        STUB_ARGS+=(--seed "$SEED_FILE")
    fi
    python3 "$SCRIPTS_DIR/shrink-wow64-stubs.py" "${STUB_ARGS[@]}"
elif [[ "${DOLPHIN_PROTON_NO_WOW64_STUBS:-0}" == "1" ]]; then
    echo "[package] DOLPHIN_PROTON_NO_WOW64_STUBS=1 set; keeping full 68-file Micro-WoW64 DLLs"
fi

TARBALL="$ARG_OUT_DIR/${DOLPHIN_PROTON_TARBALL_NAME}"
if command -v zstd >/dev/null 2>&1; then
    tar -C "$ARG_OUT_DIR" -cf - "$DOLPHIN_PROTON_VERSION" | zstd -T0 -19 -f -o "$TARBALL"
    echo "[package] created $TARBALL"
else
    echo "[package] zstd not found; skipped tarball creation"
fi

echo "[package] assembled $RUNNER_DIR"
