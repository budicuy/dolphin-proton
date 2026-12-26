#!/usr/bin/env bash
set -euo pipefail

source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"

PATCH_HASH="$(hash_patches "$REPO_ROOT/patches/wine")"
STAMP_KEY="wine:${WINE_REF}:${DOLPHIN_MARCH}:clang-thinlto-wow64-os-trimmed-v2:${PATCH_HASH}"

if stamp_matches "wine" "$STAMP_KEY" && [[ -x "$STAGE_DIR/wine/usr/bin/wine" ]]; then
    echo "[wine] stamp matches ($STAMP_KEY), skipping build"
    exit 0
fi

WINE_SRC="$SRC_DIR/wine-cachyos"
WINE_OBJ="$BUILD_DIR/obj-wine"

ensure_git_checkout "$WINE_REPO" "$WINE_REF" "$WINE_SRC"

shopt -s nullglob
for patch_file in "$REPO_ROOT"/patches/wine/*.patch; do
    echo "[wine] applying patch: $(basename "$patch_file")"
    git -C "$WINE_SRC" apply "$patch_file"
done
shopt -u nullglob

rm -rf "$WINE_OBJ" "$STAGE_DIR/wine"
mkdir -p "$WINE_OBJ" "$STAGE_DIR/wine"

WINE_OPT_FLAGS="-O2 -g0 -pipe -DNDEBUG -DWINE_NO_TRACE_MSGS -DWINE_NO_DEBUG_MSGS"
WINE_HOST_EXTRA_FLAGS=""
if command -v pkg-config >/dev/null 2>&1 && pkg-config --exists gstreamer-1.0; then
    if ! printf '#include <gst/gst.h>\nGstBufferMapInfo m;\n' \
        | clang $(pkg-config --cflags gstreamer-1.0) -fsyntax-only -x c - >/dev/null 2>&1; then
        echo "[wine] GStreamer lacks GstBufferMapInfo (< 1.22); defining fallback GstMapInfo"
        WINE_HOST_EXTRA_FLAGS="-DGstBufferMapInfo=GstMapInfo"
    fi
fi

if [[ -n "$CC_WRAPPER" ]]; then
    export CC="ccache clang -fuse-ld=lld -Qunused-arguments"
    export CXX="ccache clang++ -fuse-ld=lld -Qunused-arguments"
    export x86_64_CC="ccache x86_64-w64-mingw32-clang -fuse-ld=lld -Qunused-arguments"
    export i386_CC="ccache i686-w64-mingw32-clang -fuse-ld=lld -Qunused-arguments"
else
    export CC="clang -fuse-ld=lld -Qunused-arguments"
    export CXX="clang++ -fuse-ld=lld -Qunused-arguments"
    export x86_64_CC="x86_64-w64-mingw32-clang -fuse-ld=lld -Qunused-arguments"
    export i386_CC="i686-w64-mingw32-clang -fuse-ld=lld -Qunused-arguments"
fi
export AR="llvm-ar"
export RANLIB="llvm-ranlib"
export CFLAGS="${WINE_OPT_FLAGS} ${WINE_HOST_EXTRA_FLAGS} -march=${DOLPHIN_MARCH} -mtune=generic -flto=thin"
export CXXFLAGS="${WINE_OPT_FLAGS} ${WINE_HOST_EXTRA_FLAGS} -march=${DOLPHIN_MARCH} -mtune=generic -flto=thin"
export LDFLAGS="-fuse-ld=lld -flto=thin -Wl,-O2"
# Wine PE modules (concrt140/msvcp*) define RTTI symbols via inline asm that ThinLTO DCE strips;
# keep Wine PE on Clang + lld without LTO while Wine Unix, DXVK, VKD3D-Proton, and NVAPI use ThinLTO.
export x86_64_CFLAGS="-Os -g0 -pipe -DNDEBUG -DWINE_NO_TRACE_MSGS -DWINE_NO_DEBUG_MSGS -march=${DOLPHIN_MARCH} -mtune=generic"
export i386_CFLAGS="-Os -g0 -pipe -DNDEBUG -DWINE_NO_TRACE_MSGS -DWINE_NO_DEBUG_MSGS -march=pentium4 -mtune=generic"
export CROSSCFLAGS="${WINE_OPT_FLAGS}"
export CROSSLDFLAGS="-fuse-ld=lld -Wl,-O2"

if [[ ! -x "$WINE_SRC/configure" ]]; then
    echo "[wine] running autogen.sh"
    (cd "$WINE_SRC" && ./autogen.sh)
fi

# Disable non-DX11/12 legacy, IE/MSHTML, desktop GUI, printing/telephony/ODBC, and theme modules.
# Explicitly kept due to transitive hard imports or runtime needs:
#   d3d9 (evr), d3d10_1/d3d10core (d2d1), d3dcompiler_*, wined3d, opengl32,
#   wininet/urlmon/winhttp, winspool_drv/compstui, odbccp32/msi,
#   rasapi32 (ACE ACE-Base64.dll), odbc32 (mfc140u.dll delay-import), and core prefix tools.
WINE_DISABLED_MODULES=(
    # DX1-10 & legacy DirectX
    enable_d3d8=no enable_d3d8thk=no
    enable_d3dx9_24=no enable_d3dx9_25=no enable_d3dx9_26=no enable_d3dx9_27=no enable_d3dx9_28=no
    enable_d3dx9_29=no enable_d3dx9_30=no enable_d3dx9_31=no enable_d3dx9_32=no enable_d3dx9_33=no
    enable_d3dx9_34=no enable_d3dx9_35=no enable_d3dx9_36=no enable_d3dx9_37=no enable_d3dx9_38=no
    enable_d3dx9_39=no enable_d3dx9_40=no enable_d3dx9_41=no enable_d3dx9_42=no enable_d3dx9_43=no
    enable_d3dx10_33=no enable_d3dx10_34=no enable_d3dx10_35=no enable_d3dx10_36=no enable_d3dx10_37=no
    enable_d3dx10_38=no enable_d3dx10_39=no enable_d3dx10_40=no enable_d3dx10_41=no enable_d3dx10_42=no
    enable_d3dx10_43=no
    enable_d3drm=no enable_d3dim=no enable_d3dim700=no enable_d3dxof=no
    enable_ddraw=no enable_ddrawex=no enable_amstream=no enable_dxdiagn=no
    enable_dplay=no enable_dplayx=no enable_dpnet=no enable_dpnaddr=no
    enable_dpnlobby=no enable_dpnhpast=no enable_dpvoice=no enable_dpwsockx=no
    enable_dmusic=no enable_dmband=no enable_dmcompos=no enable_dmime=no
    enable_dmloader=no enable_dmscript=no enable_dmstyle=no enable_dmsynth=no enable_dswave=no
    # IE / MSHTML / ActiveX / Help
    enable_mshtml=no enable_mshtml_tlb=no enable_npmshtml=no enable_ieframe=no
    enable_iexplore=no enable_jscript=no enable_vbscript=no enable_hhctrl_ocx=no
    enable_hh=no enable_winhlp32=no enable_shdocvw=no enable_shdoclc=no
    enable_itss=no enable_itircl=no enable_inetcomm=no enable_actxprxy=no
    # Desktop GUI apps & debugger
    enable_winedbg=no enable_wordpad=no enable_winemine=no enable_clock=no
    enable_progman=no enable_oleview=no enable_winefile=no enable_notepad=no
    enable_write=no enable_wmplayer=no enable_winemenubuilder=no enable_mshta=no
    enable_view=no enable_eject=no enable_uninstaller=no enable_dxdiag=no
    enable_msinfo32=no enable_dism=no enable_powershell=no enable_wscript=no
    enable_cscript=no enable_spoolsv=no enable_termsv=no enable_wevtutil=no
    enable_wmic=no enable_wusa=no enable_presentationfontcache=no enable_regasm=no
    enable_regsvcs=no enable_sdbinst=no enable_secedit=no enable_mofcomp=no
    enable_lodctr=no enable_pnputil=no enable_icacls=no enable_fsutil=no
    # Print/Scan/Fax/Telephony/Smartcard/Speech/ODBC/MAPI
    enable_spoolss=no enable_localspl=no enable_printui=no enable_xpsprint=no
    enable_xpssvcs=no enable_sane_ds=no enable_twain_32=no enable_sti=no
    enable_tapi32=no enable_rasdlg=no enable_snmpapi=no
    enable_inetmib1=no enable_winscard=no enable_ctapi32=no enable_sapi=no
    enable_msdasql=no enable_msado15=no enable_mapi32=no
    enable_winemapi=no enable_irprops_cpl=no
    # Theme
    enable_light_msstyles=no
)

cd "$WINE_OBJ"
"$WINE_SRC/configure" \
    --prefix=/usr \
    --enable-archs=i386,x86_64 \
    --disable-tests \
    --disable-win16 \
    --with-x \
    --with-wayland \
    --with-vulkan \
    --with-gnutls \
    --with-gstreamer \
    --with-freetype \
    --with-fontconfig \
    --with-pulse \
    --with-udev \
    --with-sdl \
    --without-cups \
    --without-sane \
    --without-gphoto \
    --without-capi \
    --without-oss \
    --without-v4l2 \
    --without-pcsclite \
    --without-krb5 \
    --without-netapi \
    --without-opencl \
    --without-osmesa \
    --without-pcap \
    --without-ffmpeg \
    --without-unwind \
    --without-piper \
    --without-vosk \
    --without-gssapi \
    --without-gettext \
    --without-xinerama \
    --without-xxf86vm \
    "${WINE_DISABLED_MODULES[@]}"

# preloader is linked with -nostartfiles -nodefaultlibs -static-pie without LDFLAGS; keep it non-LTO
sed -i -E '/^(loader64|loader)\/preloader\.o:/,/^$/ s/-flto=thin/-fno-lto/g' Makefile

make -j"$(nproc)"
make DESTDIR="$STAGE_DIR/wine" install

write_stamp "wine" "$STAMP_KEY"
echo "[wine] build complete (clang + thinlto)"
