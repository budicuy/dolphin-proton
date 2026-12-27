#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

# 1. Syntax check all shell scripts and PKGBUILD
shopt -s nullglob
for f in scripts/*.sh packaging/arch/PKGBUILD; do
    bash -n "$f"
done

# 2. Ensure release binary exists for packaging smoke test
if [[ ! -x "$REPO_ROOT/target/release/dolphin-proton" ]]; then
    cargo build --release
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

STAGE_DIR="$TMP_DIR/stage"
OUT_DIR="$TMP_DIR/dist"

mkdir -p \
    "$STAGE_DIR/wine/usr/bin" \
    "$STAGE_DIR/wine/usr/lib/wine/x86_64-unix" \
    "$STAGE_DIR/wine/usr/lib/wine/x86_64-windows" \
    "$STAGE_DIR/wine/usr/lib/wine/i386-windows" \
    "$STAGE_DIR/wine/usr/share/wine" \
    "$STAGE_DIR/dxvk/x86_64-windows" \
    "$STAGE_DIR/vkd3d/x86_64-windows" \
    "$STAGE_DIR/nvapi/x86_64-windows" \
    "$STAGE_DIR/icu/x86_64-windows" \
    "$STAGE_DIR/shim/x86_64-windows" \
    "$STAGE_DIR/rust-pe/x86_64-windows" \
    "$STAGE_DIR/rust-unix/x86_64-unix" \
    "$STAGE_DIR/bridges/x86_64-windows"

printf '#!/usr/bin/env bash\nexit 0\n' > "$STAGE_DIR/wine/usr/bin/wine"
printf '#!/usr/bin/env bash\nexit 0\n' > "$STAGE_DIR/wine/usr/bin/wineserver"
printf '#!/usr/bin/env bash\nexit 0\n' > "$STAGE_DIR/wine/usr/lib/wine/x86_64-unix/wine64"
printf '#!/usr/bin/env bash\nexit 0\n' > "$STAGE_DIR/wine/usr/lib/wine/x86_64-unix/wine64-preloader"
chmod +x \
    "$STAGE_DIR/wine/usr/bin/wine" \
    "$STAGE_DIR/wine/usr/bin/wineserver" \
    "$STAGE_DIR/wine/usr/lib/wine/x86_64-unix/wine64" \
    "$STAGE_DIR/wine/usr/lib/wine/x86_64-unix/wine64-preloader"
touch "$STAGE_DIR/wine/usr/lib/wine/x86_64-unix/ntdll.so"
touch "$STAGE_DIR/wine/usr/lib/wine/x86_64-unix/opengl32.so"
for unix_so in crypt32.so dnsapi.so ws2_32.so winspool.so amd_ags_x64.so msv1_0.so mmdevapi.so wineusb.so dwrite.so mountmgr.so secur32.so bcrypt.so nsiproxy.so winebus.so winepipewire.so; do
    touch "$STAGE_DIR/wine/usr/lib/wine/x86_64-unix/$unix_so"
done
for dead_so in windows.media.speech.so kerberos.so netapi32.so winedmo.so avicap32.so opencl.so odbc32.so winebth.so winepulse.so winealsa.so; do
    touch "$STAGE_DIR/wine/usr/lib/wine/x86_64-unix/$dead_so"
done
touch "$STAGE_DIR/wine/usr/lib/wine/x86_64-windows/kernel32.dll"
touch "$STAGE_DIR/wine/usr/lib/wine/x86_64-windows/wined3d.dll"
touch "$STAGE_DIR/wine/usr/lib/wine/x86_64-windows/msxml3.dll"
touch "$STAGE_DIR/wine/usr/lib/wine/x86_64-windows/msxml6.dll"
touch "$STAGE_DIR/wine/usr/lib/wine/x86_64-windows/oledb32.dll"
touch "$STAGE_DIR/wine/usr/lib/wine/x86_64-windows/msdaps.dll"
touch "$STAGE_DIR/wine/usr/lib/wine/x86_64-windows/msisip.dll"
touch "$STAGE_DIR/wine/usr/lib/wine/x86_64-windows/opengl32.dll"
touch "$STAGE_DIR/wine/usr/lib/wine/x86_64-windows/mfh264enc.dll"
touch "$STAGE_DIR/wine/usr/lib/wine/x86_64-windows/l3codecx.ax"
touch "$STAGE_DIR/wine/usr/lib/wine/x86_64-windows/version.dll"
touch "$STAGE_DIR/wine/usr/lib/wine/x86_64-windows/xinput9_1_0.dll"
touch "$STAGE_DIR/wine/usr/lib/wine/x86_64-windows/xinput1_3.dll"
touch "$STAGE_DIR/wine/usr/lib/wine/x86_64-windows/xinput1_4.dll"
touch "$STAGE_DIR/wine/usr/lib/wine/x86_64-windows/xinputuap.dll"
touch "$STAGE_DIR/wine/usr/lib/wine/x86_64-windows/odbc32.dll"
touch "$STAGE_DIR/wine/usr/lib/wine/x86_64-windows/winebth.sys"
touch "$STAGE_DIR/wine/usr/lib/wine/x86_64-windows/bthprops.cpl"
touch "$STAGE_DIR/wine/usr/lib/wine/x86_64-windows/mfwmaaec.dll"
touch "$STAGE_DIR/wine/usr/lib/wine/x86_64-windows/wmvdecod.dll"
touch "$STAGE_DIR/wine/usr/lib/wine/x86_64-windows/wmadmod.dll"
touch "$STAGE_DIR/wine/usr/lib/wine/x86_64-windows/mfasfsrcsnk.dll"
touch "$STAGE_DIR/wine/usr/lib/wine/x86_64-windows/avicap32.dll"
touch "$STAGE_DIR/wine/usr/lib/wine/x86_64-windows/difxapi.dll"
touch "$STAGE_DIR/wine/usr/lib/wine/x86_64-windows/sensapi.dll"
touch "$STAGE_DIR/wine/usr/lib/wine/x86_64-windows/wevtsvc.dll"
for w1a in icmp.dll normaliz.dll security.dll sfc.dll wmi.dll usp10.dll lz32.dll shfolder.dll iprop.dll psapi.dll audioses.dll mferror.dll bcryptprimitives.dll msimg32.dll avrt.dll atlthunk.dll nsi.dll dwmapi.dll powrprof.dll cryptbase.dll userenv.dll wtsapi32.dll hid.dll pdh.dll d2d1.dll evr.dll cryptui.dll wldap32.dll mscms.dll dsound.dll cfgmgr32.dll propsys.dll bcrypt.dll iphlpapi.dll winmm.dll shlwapi.dll; do
    touch "$STAGE_DIR/wine/usr/lib/wine/x86_64-windows/$w1a"
done
touch "$STAGE_DIR/wine/usr/lib/wine/x86_64-windows/dsdmo.dll"
touch "$STAGE_DIR/wine/usr/lib/wine/x86_64-windows/glu32.dll"
touch "$STAGE_DIR/wine/usr/lib/wine/x86_64-windows/avifil32.dll"
touch "$STAGE_DIR/wine/usr/lib/wine/x86_64-windows/dx8vb.dll"
touch "$STAGE_DIR/wine/usr/lib/wine/x86_64-windows/wuapi.dll"
touch "$STAGE_DIR/wine/usr/lib/wine/x86_64-windows/winsqlite3.dll"
touch "$STAGE_DIR/wine/usr/lib/wine/x86_64-windows/msi.dll"
touch "$STAGE_DIR/wine/usr/lib/wine/x86_64-windows/riched20.dll"
touch "$STAGE_DIR/wine/usr/lib/wine/x86_64-windows/msftedit.dll"
touch "$STAGE_DIR/wine/usr/lib/wine/x86_64-windows/d3d11.dll"
touch "$STAGE_DIR/wine/usr/lib/wine/x86_64-windows/d3d12.dll"
touch "$STAGE_DIR/wine/usr/lib/wine/x86_64-windows/mscoree.dll"
touch "$STAGE_DIR/wine/usr/lib/wine/x86_64-windows/libkernel32.a"
touch "$STAGE_DIR/wine/usr/lib/wine/x86_64-windows/winedbg.exe"
touch "$STAGE_DIR/wine/usr/lib/wine/i386-windows/winedbg.exe"
touch "$STAGE_DIR/wine/usr/lib/wine/i386-windows/extra32.dll"

# Populate synthetic Micro-WoW64 allowlist (68 files) and NLS allowlist (24 files + extra c_037.nls)
python3 - "$REPO_ROOT" "$STAGE_DIR" <<'PY'
import importlib.util, sys
from pathlib import Path

repo_root = Path(sys.argv[1])
stage_dir = Path(sys.argv[2])

def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, repo_root / "scripts" / filename)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

wow64 = load("prune_wow64", "prune-wow64.py")
wow64_stubs = load("shrink_wow64_stubs", "shrink-wow64-stubs.py")
i386_dir = stage_dir / "wine/usr/lib/wine/i386-windows"
for entry in wow64.WOW64_ALLOWLIST:
    (i386_dir / entry).write_bytes(
        wow64_stubs.build_pe32_stub(
            {
                "dll_name": entry,
                "base": 1,
                "eat": [("fn", None)],
                "named": [("SmokeExport", 0)],
            }
        )
    )

nls_mod = load("trim_wine_nls", "trim-wine-nls.py")
nls_dir = stage_dir / "wine/usr/share/wine/nls"
nls_dir.mkdir(parents=True, exist_ok=True)
for entry in nls_mod.KEEP_NLS_FILES:
    (nls_dir / entry).touch()
(nls_dir / "c_037.nls").touch()

(stage_dir / "wine/usr/share/wine/winmd").mkdir(parents=True, exist_ok=True)
(stage_dir / "wine/usr/share/wine/winmd/windows.ui.winmd").write_bytes(b"winmd")
(stage_dir / "wine/usr/share/wine/wine.inf").write_text(
    "[NlsFiles]\nc_037.nls\nc_1252.nls\nsortdefault.nls\n"
    "[WinmdFiles]\nwindows.ui.winmd\n"
    "[InfFiles]\nwinebth.inf,\"@%12%\\winebth.sys,-1\"\n"
    "[DefaultInstall.Services]\nAddService=wuauserv,0,wuauService\nAddService=RpcSs,0,RpcSsService\n",
    encoding="utf-8",
)
PY

# Dummy DX11/DX12/NVAPI DLLs + forbidden d3d9.dll/ddraw.dll to verify strict filtering
printf 'd3d11' > "$STAGE_DIR/dxvk/x86_64-windows/d3d11.dll"
printf 'dxgi' > "$STAGE_DIR/dxvk/x86_64-windows/dxgi.dll"
printf 'forbidden' > "$STAGE_DIR/dxvk/x86_64-windows/d3d9.dll"
printf 'd3d12' > "$STAGE_DIR/vkd3d/x86_64-windows/d3d12.dll"
printf 'd3d12core' > "$STAGE_DIR/vkd3d/x86_64-windows/d3d12core.dll"
printf 'nvapi64' > "$STAGE_DIR/nvapi/x86_64-windows/nvapi64.dll"
for dll in icudt68.dll icuin68.dll icuuc68.dll; do
    printf '%s' "$dll" > "$STAGE_DIR/icu/x86_64-windows/$dll"
done
printf 'steam-shim' > "$STAGE_DIR/shim/x86_64-windows/steam.exe"
printf 'rust-wined3d' > "$STAGE_DIR/rust-pe/x86_64-windows/wined3d.dll"
printf 'rust-msxml3' > "$STAGE_DIR/rust-pe/x86_64-windows/msxml3.dll"
printf 'rust-msxml6' > "$STAGE_DIR/rust-pe/x86_64-windows/msxml6.dll"
printf 'rust-oledb32' > "$STAGE_DIR/rust-pe/x86_64-windows/oledb32.dll"
printf 'rust-msdaps' > "$STAGE_DIR/rust-pe/x86_64-windows/msdaps.dll"
printf 'rust-msisip' > "$STAGE_DIR/rust-pe/x86_64-windows/msisip.dll"
printf 'rust-opengl32' > "$STAGE_DIR/rust-pe/x86_64-windows/opengl32.dll"
printf 'rust-mfh264enc' > "$STAGE_DIR/rust-pe/x86_64-windows/mfh264enc.dll"
printf 'rust-l3codecx' > "$STAGE_DIR/rust-pe/x86_64-windows/l3codecx.ax"
printf 'rust-version' > "$STAGE_DIR/rust-pe/x86_64-windows/version.dll"
printf 'rust-xinput9_1_0' > "$STAGE_DIR/rust-pe/x86_64-windows/xinput9_1_0.dll"
printf 'rust-xinput1_3' > "$STAGE_DIR/rust-pe/x86_64-windows/xinput1_3.dll"
printf 'rust-xinput1_4' > "$STAGE_DIR/rust-pe/x86_64-windows/xinput1_4.dll"
printf 'rust-xinputuap' > "$STAGE_DIR/rust-pe/x86_64-windows/xinputuap.dll"
printf 'rust-mfwmaaec' > "$STAGE_DIR/rust-pe/x86_64-windows/mfwmaaec.dll"
printf 'rust-wmvdecod' > "$STAGE_DIR/rust-pe/x86_64-windows/wmvdecod.dll"
printf 'rust-wmadmod' > "$STAGE_DIR/rust-pe/x86_64-windows/wmadmod.dll"
printf 'rust-mfasfsrcsnk' > "$STAGE_DIR/rust-pe/x86_64-windows/mfasfsrcsnk.dll"
printf 'rust-avicap32' > "$STAGE_DIR/rust-pe/x86_64-windows/avicap32.dll"
printf 'rust-difxapi' > "$STAGE_DIR/rust-pe/x86_64-windows/difxapi.dll"
printf 'rust-sensapi' > "$STAGE_DIR/rust-pe/x86_64-windows/sensapi.dll"
printf 'rust-wevtsvc' > "$STAGE_DIR/rust-pe/x86_64-windows/wevtsvc.dll"
for w1a in icmp.dll normaliz.dll security.dll sfc.dll wmi.dll usp10.dll lz32.dll shfolder.dll iprop.dll psapi.dll audioses.dll mferror.dll bcryptprimitives.dll msimg32.dll avrt.dll atlthunk.dll nsi.dll dwmapi.dll powrprof.dll cryptbase.dll userenv.dll wtsapi32.dll hid.dll pdh.dll d2d1.dll evr.dll cryptui.dll wldap32.dll mscms.dll dsound.dll cfgmgr32.dll propsys.dll bcrypt.dll iphlpapi.dll winmm.dll shlwapi.dll; do
    printf 'rust-%s' "${w1a%.dll}" > "$STAGE_DIR/rust-pe/x86_64-windows/$w1a"
done
for so in crypt32.so dnsapi.so ws2_32.so winspool.so amd_ags_x64.so msv1_0.so mmdevapi.so wineusb.so dwrite.so mountmgr.so secur32.so bcrypt.so nsiproxy.so winebus.so winepipewire.so; do
    printf 'rust-%s-so' "${so%.so}" > "$STAGE_DIR/rust-unix/x86_64-unix/$so"
done
for exe in dolphin-endfield-bridge.exe dolphin-silver-palace-bridge.exe dolphin-xxmi-bridge.exe; do
    printf '%s' "$exe" > "$STAGE_DIR/bridges/x86_64-windows/$exe"
done

# Synthetic smoke test uses stub wine binaries; skip live prefix seed generation.
DOLPHIN_PROTON_GENERATE_SEED=0 bash "$REPO_ROOT/scripts/package-runner.sh" \
    --stage-dir "$STAGE_DIR" \
    --out-dir "$OUT_DIR"

source "$REPO_ROOT/versions.env"
RUNNER_DIR="$OUT_DIR/$DOLPHIN_PROTON_VERSION"

[[ -x "$RUNNER_DIR/proton" ]]
[[ -f "$RUNNER_DIR/version" ]]
[[ "$(tr -d '[:space:]' < "$RUNNER_DIR/version")" == "$DOLPHIN_PROTON_VERSION" ]]
[[ -f "$RUNNER_DIR/LICENSE" ]] || { echo "Missing LICENSE in packaged runner"; exit 1; }
[[ -f "$RUNNER_DIR/THIRD_PARTY_NOTICES.md" ]] || { echo "Missing THIRD_PARTY_NOTICES.md in packaged runner"; exit 1; }
[[ -f "$RUNNER_DIR/licenses/LGPL-2.1.txt" ]] || { echo "Missing licenses/LGPL-2.1.txt in packaged runner"; exit 1; }
[[ -f "$RUNNER_DIR/licenses/ICU-68.2-LICENSE.txt" ]] || { echo "Missing licenses/ICU-68.2-LICENSE.txt in packaged runner"; exit 1; }
[[ -f "$RUNNER_DIR/licenses/DXVK-ZLIB.txt" ]] || { echo "Missing licenses/DXVK-ZLIB.txt in packaged runner"; exit 1; }

# Validate dolphin-native.json using python3 or jq
python3 - "$RUNNER_DIR/dolphin-native.json" "$DOLPHIN_PROTON_VERSION" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    data = json.load(f)
assert data["schema_version"] == 1
assert data["runner_mode"] == "native"
assert data["requires_steamrt"] is False
assert data["version"] == sys.argv[2]
PY

# Verify Valve/Heroic VDF metadata exists, matches version & commandline, and has NO require_tool_appid
[[ -f "$RUNNER_DIR/compatibilitytool.vdf" ]] || { echo "Missing compatibilitytool.vdf"; exit 1; }
grep -qF "\"$DOLPHIN_PROTON_VERSION\"" "$RUNNER_DIR/compatibilitytool.vdf" || { echo "compatibilitytool.vdf missing version $DOLPHIN_PROTON_VERSION"; exit 1; }
[[ -f "$RUNNER_DIR/toolmanifest.vdf" ]] || { echo "Missing toolmanifest.vdf"; exit 1; }
grep -qF '"/proton %verb%"' "$RUNNER_DIR/toolmanifest.vdf" || { echo "toolmanifest.vdf missing commandline \"/proton %verb%\""; exit 1; }
if grep -qi 'require_tool_appid' "$RUNNER_DIR/compatibilitytool.vdf" "$RUNNER_DIR/toolmanifest.vdf"; then
    echo "ERROR: VDF metadata must not contain require_tool_appid!"
    exit 1
fi

# Verify required DLLs and preloader_exec symlinks exist and forbidden d3d9.dll was excluded
for path in \
    "files/lib/wine/i386-unix/wine64" \
    "files/lib/wine/i386-unix/wine64-preloader" \
    "files/lib/wine/x86_64-windows/steam.exe" \
    "files/lib/wine/icu/x86_64-windows/icudt68.dll" \
    "files/lib/wine/icu/x86_64-windows/icuin68.dll" \
    "files/lib/wine/icu/x86_64-windows/icuuc68.dll" \
    "files/lib/dxvk/x86_64-windows/d3d11.dll" \
    "files/lib/dxvk/x86_64-windows/dxgi.dll" \
    "files/lib/vkd3d-proton/x86_64-windows/d3d12.dll" \
    "files/lib/vkd3d-proton/x86_64-windows/d3d12core.dll" \
    "files/lib/nvapi/x86_64-windows/nvapi64.dll"; do
    [[ -f "$RUNNER_DIR/$path" ]] || { echo "Missing $path"; exit 1; }
done

if find "$RUNNER_DIR" \( -name 'd3d9.dll' -o -name 'ddraw.dll' -o -name '*.a' -o -name 'winedbg.exe' -o -name 'light.msstyles' -o -name '*.dll16' -o -name 'cards.dll' -o -name 'extra32.dll' -o -name 'c_037.nls' -o -name 'winsqlite3.dll' \) | grep -q .; then
    echo "ERROR: forbidden artifact (d3d9.dll, ddraw.dll, *.a, winedbg.exe, light.msstyles, *.dll16, cards.dll, extra32.dll, c_037.nls, or winsqlite3.dll) found in runner!"
    exit 1
fi

[[ "$(cat "$RUNNER_DIR/files/lib/wine/x86_64-windows/wined3d.dll")" == "rust-wined3d" ]] || { echo "ERROR: wined3d.dll was not overridden by rust-pe"; exit 1; }
[[ "$(cat "$RUNNER_DIR/files/lib/wine/x86_64-windows/msxml3.dll")" == "rust-msxml3" ]] || { echo "ERROR: msxml3.dll was not overridden by rust-pe"; exit 1; }
[[ "$(cat "$RUNNER_DIR/files/lib/wine/x86_64-windows/msxml6.dll")" == "rust-msxml6" ]] || { echo "ERROR: msxml6.dll was not overridden by rust-pe"; exit 1; }
[[ "$(cat "$RUNNER_DIR/files/lib/wine/x86_64-windows/oledb32.dll")" == "rust-oledb32" ]] || { echo "ERROR: oledb32.dll was not overridden by rust-pe"; exit 1; }
[[ "$(cat "$RUNNER_DIR/files/lib/wine/x86_64-windows/msdaps.dll")" == "rust-msdaps" ]] || { echo "ERROR: msdaps.dll was not overridden by rust-pe"; exit 1; }
[[ "$(cat "$RUNNER_DIR/files/lib/wine/x86_64-windows/msisip.dll")" == "rust-msisip" ]] || { echo "ERROR: msisip.dll was not overridden by rust-pe"; exit 1; }
[[ "$(cat "$RUNNER_DIR/files/lib/wine/x86_64-windows/opengl32.dll")" == "rust-opengl32" ]] || { echo "ERROR: opengl32.dll was not overridden by rust-pe"; exit 1; }
[[ "$(cat "$RUNNER_DIR/files/lib/wine/x86_64-windows/mfh264enc.dll")" == "rust-mfh264enc" ]] || { echo "ERROR: mfh264enc.dll was not overridden by rust-pe"; exit 1; }
[[ "$(cat "$RUNNER_DIR/files/lib/wine/x86_64-windows/l3codecx.ax")" == "rust-l3codecx" ]] || { echo "ERROR: l3codecx.ax was not overridden by rust-pe"; exit 1; }
[[ "$(cat "$RUNNER_DIR/files/lib/wine/x86_64-windows/version.dll")" == "rust-version" ]] || { echo "ERROR: version.dll was not overridden by rust-pe"; exit 1; }
[[ "$(cat "$RUNNER_DIR/files/lib/wine/x86_64-windows/xinput9_1_0.dll")" == "rust-xinput9_1_0" ]] || { echo "ERROR: xinput9_1_0.dll was not overridden by rust-pe"; exit 1; }
[[ "$(cat "$RUNNER_DIR/files/lib/wine/x86_64-windows/xinput1_3.dll")" == "rust-xinput1_3" ]] || { echo "ERROR: xinput1_3.dll was not overridden by rust-pe"; exit 1; }
[[ "$(cat "$RUNNER_DIR/files/lib/wine/x86_64-windows/xinput1_4.dll")" == "rust-xinput1_4" ]] || { echo "ERROR: xinput1_4.dll was not overridden by rust-pe"; exit 1; }
[[ "$(cat "$RUNNER_DIR/files/lib/wine/x86_64-windows/xinputuap.dll")" == "rust-xinputuap" ]] || { echo "ERROR: xinputuap.dll was not overridden by rust-pe"; exit 1; }
[[ "$(cat "$RUNNER_DIR/files/lib/wine/x86_64-windows/mfwmaaec.dll")" == "rust-mfwmaaec" ]] || { echo "ERROR: mfwmaaec.dll was not overridden by rust-pe"; exit 1; }
[[ "$(cat "$RUNNER_DIR/files/lib/wine/x86_64-windows/wmvdecod.dll")" == "rust-wmvdecod" ]] || { echo "ERROR: wmvdecod.dll was not overridden by rust-pe"; exit 1; }
[[ "$(cat "$RUNNER_DIR/files/lib/wine/x86_64-windows/wmadmod.dll")" == "rust-wmadmod" ]] || { echo "ERROR: wmadmod.dll was not overridden by rust-pe"; exit 1; }
[[ "$(cat "$RUNNER_DIR/files/lib/wine/x86_64-windows/mfasfsrcsnk.dll")" == "rust-mfasfsrcsnk" ]] || { echo "ERROR: mfasfsrcsnk.dll was not overridden by rust-pe"; exit 1; }
[[ "$(cat "$RUNNER_DIR/files/lib/wine/x86_64-windows/avicap32.dll")" == "rust-avicap32" ]] || { echo "ERROR: avicap32.dll was not overridden by rust-pe"; exit 1; }
[[ "$(cat "$RUNNER_DIR/files/lib/wine/x86_64-windows/difxapi.dll")" == "rust-difxapi" ]] || { echo "ERROR: difxapi.dll was not overridden by rust-pe"; exit 1; }
[[ "$(cat "$RUNNER_DIR/files/lib/wine/x86_64-windows/sensapi.dll")" == "rust-sensapi" ]] || { echo "ERROR: sensapi.dll was not overridden by rust-pe"; exit 1; }
[[ "$(cat "$RUNNER_DIR/files/lib/wine/x86_64-windows/wevtsvc.dll")" == "rust-wevtsvc" ]] || { echo "ERROR: wevtsvc.dll was not overridden by rust-pe"; exit 1; }
for w1a in icmp.dll normaliz.dll security.dll sfc.dll wmi.dll usp10.dll lz32.dll shfolder.dll iprop.dll psapi.dll audioses.dll mferror.dll bcryptprimitives.dll msimg32.dll avrt.dll atlthunk.dll nsi.dll dwmapi.dll powrprof.dll cryptbase.dll userenv.dll wtsapi32.dll hid.dll pdh.dll d2d1.dll evr.dll cryptui.dll wldap32.dll mscms.dll dsound.dll cfgmgr32.dll propsys.dll bcrypt.dll iphlpapi.dll winmm.dll shlwapi.dll; do
    expected="rust-${w1a%.dll}"
    [[ "$(cat "$RUNNER_DIR/files/lib/wine/x86_64-windows/$w1a")" == "$expected" ]] || { echo "ERROR: $w1a was not overridden by rust-pe"; exit 1; }
done
[[ ! -e "$RUNNER_DIR/files/share/wine/winmd/windows.ui.winmd" ]] || { echo "ERROR: dead windows.ui.winmd should be pruned"; exit 1; }
if grep -qiF 'wuauserv' "$RUNNER_DIR/files/share/wine/wine.inf"; then
    echo "ERROR: wuauserv still referenced in packaged wine.inf"
    exit 1
fi
grep -qF 'RpcSs' "$RUNNER_DIR/files/share/wine/wine.inf" || { echo "Missing RpcSs in packaged wine.inf"; exit 1; }
for exe in dolphin-endfield-bridge.exe dolphin-silver-palace-bridge.exe dolphin-xxmi-bridge.exe; do
    [[ -x "$RUNNER_DIR/files/bin/win32/$exe" ]] || { echo "ERROR: missing packaged bridge $exe"; exit 1; }
done
[[ ! -e "$RUNNER_DIR/files/lib/wine/x86_64-unix/opengl32.so" ]] || { echo "ERROR: x86_64-unix/opengl32.so should be pruned"; exit 1; }
[[ -f "$RUNNER_DIR/files/lib/wine/x86_64-windows/odbc32.dll" ]] || { echo "ERROR: odbc32.dll must be kept (imported by mfc140u.dll in WuWa/PGR)"; exit 1; }
[[ -f "$RUNNER_DIR/files/lib/wine/x86_64-windows/bthprops.cpl" ]] || { echo "ERROR: bthprops.cpl must be kept (imported by CEF/GMESDK in all 14 games)"; exit 1; }
[[ -f "$RUNNER_DIR/files/lib/wine/x86_64-windows/riched20.dll" ]] || { echo "ERROR: riched20.dll must be kept (loaded by msftedit.dll for WuWa KRSDK)"; exit 1; }
[[ -f "$RUNNER_DIR/files/lib/wine/x86_64-windows/msftedit.dll" ]] || { echo "ERROR: msftedit.dll must be kept (required by WuWa KRSDK)"; exit 1; }
[[ -f "$RUNNER_DIR/files/lib/wine/x86_64-windows/avifil32.dll" ]] || { echo "ERROR: avifil32.dll must be kept (imported by WuWa opencv_world331.dll)"; exit 1; }
for so in crypt32.so dnsapi.so ws2_32.so winspool.so amd_ags_x64.so msv1_0.so mmdevapi.so wineusb.so dwrite.so mountmgr.so secur32.so bcrypt.so nsiproxy.so winebus.so winepipewire.so; do
    expected="rust-${so%.so}-so"
    [[ "$(cat "$RUNNER_DIR/files/lib/wine/x86_64-unix/$so")" == "$expected" ]] || { echo "ERROR: $so was not overridden by rust-unix"; exit 1; }
done
for dead_so in windows.media.speech.so kerberos.so netapi32.so winedmo.so avicap32.so opencl.so odbc32.so winebth.so winepulse.so winealsa.so; do
    if [[ -e "$RUNNER_DIR/files/lib/wine/x86_64-unix/$dead_so" ]]; then
        echo "ERROR: pruned Unixlib still present: files/lib/wine/x86_64-unix/$dead_so"
        exit 1
    fi
done
for pruned in msi.dll d3d11.dll d3d12.dll mscoree.dll winsqlite3.dll glu32.dll dx8vb.dll wuapi.dll dsdmo.dll winebth.sys; do
    if [[ -e "$RUNNER_DIR/files/lib/wine/x86_64-windows/$pruned" ]]; then
        echo "ERROR: pruned Wine module still present: files/lib/wine/x86_64-windows/$pruned"
        exit 1
    fi
done

WOW64_COUNT="$(find "$RUNNER_DIR/files/lib/wine/i386-windows" -maxdepth 1 -type f | wc -l)"
if [[ "$WOW64_COUNT" -ne 32 ]]; then
    echo "ERROR: expected exactly 32 ACE PE32 stub files in i386-windows, got $WOW64_COUNT"
    exit 1
fi
python3 - "$RUNNER_DIR/files/lib/wine/i386-windows" <<'PY'
import sys
from pathlib import Path

d = Path(sys.argv[1])
for kept in ("ntdll.dll", "kernel32.dll"):
    data = (d / kept).read_bytes()
    assert data[:2] == b"MZ", kept
    assert data[0x40:0x51] == b"Wine builtin DLL\x00", kept
for dropped in ("windowscodecs.dll", "rundll32.exe", "atl100.dll"):
    assert not (d / dropped).exists(), dropped
PY

[[ -f "$RUNNER_DIR/files/share/wine/nls/c_1252.nls" ]] || { echo "Missing kept c_1252.nls"; exit 1; }
if grep -qF 'c_037.nls' "$RUNNER_DIR/files/share/wine/wine.inf"; then
    echo "ERROR: c_037.nls still referenced in packaged wine.inf"
    exit 1
fi
if grep -qiF 'winebth.inf' "$RUNNER_DIR/files/share/wine/wine.inf"; then
    echo "ERROR: winebth.inf still referenced in packaged wine.inf"
    exit 1
fi
grep -qF 'c_1252.nls' "$RUNNER_DIR/files/share/wine/wine.inf" || { echo "Missing c_1252.nls in packaged wine.inf"; exit 1; }

[[ "$( "$RUNNER_DIR/proton" version )" == "$DOLPHIN_PROTON_VERSION" ]]
"$RUNNER_DIR/proton" doctor

# Verify release manifest generation (latest.json + <asset>.sha256)
ARCH_LABEL="${DOLPHIN_MARCH:-x86-64-v3}"
ARCH_LABEL="${ARCH_LABEL//-/_}"
TARBALL_NAME="Dolphin-Proton-${ARCH_LABEL}-${DOLPHIN_PROTON_RELEASE_TAG}-${DOLPHIN_PROTON_RELEASE_DATE}.tar.zst"
TARBALL="$OUT_DIR/${TARBALL_NAME}"
[[ -f "$TARBALL" ]] || { echo "Missing smoke tarball: $TARBALL (is zstd installed?)"; exit 1; }

RELEASE_TAG="${DOLPHIN_PROTON_RELEASE_TAG}"
bash "$REPO_ROOT/scripts/generate-release-manifest.sh" \
    --tarball "$TARBALL" \
    --tag "$RELEASE_TAG" \
    --out-dir "$OUT_DIR" \
    --release-notes "Smoke test release"

SHA256_FILE="${TARBALL}.sha256"
MANIFEST_FILE="$OUT_DIR/latest.json"
[[ -f "$SHA256_FILE" ]] || { echo "Missing checksum file: $SHA256_FILE"; exit 1; }
[[ -f "$MANIFEST_FILE" ]] || { echo "Missing manifest file: $MANIFEST_FILE"; exit 1; }

(cd "$OUT_DIR" && sha256sum -c "$(basename "$SHA256_FILE")")

EXPECTED_SHA256="$(sha256sum "$TARBALL" | awk '{print $1}')"
python3 - "$MANIFEST_FILE" "$DOLPHIN_PROTON_VERSION" "$RELEASE_TAG" "$EXPECTED_SHA256" "$(basename "$TARBALL")" <<'PY'
import json, re, sys
manifest_path, expected_ver, expected_tag, expected_sha, expected_asset = sys.argv[1:6]
with open(manifest_path, "r", encoding="utf-8") as f:
    data = json.load(f)
assert data["schema_version"] == 1, data
assert data["version"] == expected_ver, data
assert data["tag"] == expected_tag, data
assert data["asset_name"] == expected_asset, data
assert re.fullmatch(r"[0-9a-f]{64}", data["sha256"]), data["sha256"]
assert data["sha256"] == expected_sha, (data["sha256"], expected_sha)
assert isinstance(data["size_bytes"], int) and data["size_bytes"] > 0, data["size_bytes"]
assert "budicuy/dolphin-proton/releases/download/" in data["download_url"], data["download_url"]
assert data["download_url"].endswith(f"/{expected_tag}/{expected_asset}"), data["download_url"]
assert data["min_glibc"] == "2.35", data["min_glibc"]
assert isinstance(data["published_at"], str) and data["published_at"].endswith("Z"), data["published_at"]
assert data["release_notes"] == "Smoke test release", data["release_notes"]
PY

echo "packaging_smoke.sh: ALL CHECKS PASSED"
