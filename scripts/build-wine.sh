#!/usr/bin/env bash
set -euo pipefail

source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"

PATCH_HASH="$(hash_patches "$REPO_ROOT/patches/wine")"
STAMP_KEY="wine:${WINE_REF}:${DOLPHIN_MARCH}:clang-thinlto-wow64-os-v3:${PATCH_HASH}"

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
export x86_64_CFLAGS="${WINE_OPT_FLAGS} -march=${DOLPHIN_MARCH} -mtune=generic"
export i386_CFLAGS="-Os -g0 -pipe -DNDEBUG -DWINE_NO_TRACE_MSGS -DWINE_NO_DEBUG_MSGS -march=pentium4 -mtune=generic"
export CROSSCFLAGS="${WINE_OPT_FLAGS}"
export CROSSLDFLAGS="-fuse-ld=lld -Wl,-O2"

if [[ ! -x "$WINE_SRC/configure" ]]; then
    echo "[wine] running autogen.sh"
    (cd "$WINE_SRC" && ./autogen.sh)
fi

cd "$WINE_OBJ"
"$WINE_SRC/configure" \
    --prefix=/usr \
    --enable-archs=i386,x86_64 \
    --disable-tests \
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
    --without-unwind

# preloader is linked with -nostartfiles -nodefaultlibs -static-pie without LDFLAGS; keep it non-LTO
sed -i -E '/^(loader64|loader)\/preloader\.o:/,/^$/ s/-flto=thin/-fno-lto/g' Makefile

make -j"$(nproc)"
make DESTDIR="$STAGE_DIR/wine" install

write_stamp "wine" "$STAMP_KEY"
echo "[wine] build complete (clang + thinlto)"
