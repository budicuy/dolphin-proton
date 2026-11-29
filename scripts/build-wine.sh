#!/usr/bin/env bash
set -euo pipefail

source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"

PATCH_HASH="$(hash_patches "$REPO_ROOT/patches/wine")"
STAMP_KEY="wine:${WINE_REF}:${DOLPHIN_MARCH}:portable-x64-nodbg-v2:${PATCH_HASH}"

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

if [[ -n "$CC_WRAPPER" ]]; then
    CCACHE_BIN_DIR="$BUILD_DIR/ccache-bin"
    mkdir -p "$CCACHE_BIN_DIR"
    for tool in gcc g++ x86_64-w64-mingw32-gcc x86_64-w64-mingw32-g++; do
        if command -v "$tool" >/dev/null 2>&1; then
            ln -sf "$(command -v ccache)" "$CCACHE_BIN_DIR/$tool"
        fi
    done
    export PATH="$CCACHE_BIN_DIR:$PATH"
    export CC="ccache gcc"
    export CXX="ccache g++"
else
    export CC="gcc"
    export CXX="g++"
fi
WINE_OPT_FLAGS="-O2 -g0 -pipe -DNDEBUG -DWINE_NO_TRACE_MSGS -DWINE_NO_DEBUG_MSGS"
WINE_HOST_EXTRA_FLAGS=""
if command -v pkg-config >/dev/null 2>&1 && pkg-config --exists gstreamer-1.0; then
    if ! printf '#include <gst/gst.h>\nGstBufferMapInfo m;\n' \
        | gcc $(pkg-config --cflags gstreamer-1.0) -fsyntax-only -x c - >/dev/null 2>&1; then
        echo "[wine] GStreamer lacks GstBufferMapInfo (< 1.22); defining fallback GstMapInfo"
        WINE_HOST_EXTRA_FLAGS="-DGstBufferMapInfo=GstMapInfo"
    fi
fi
export CFLAGS="${WINE_OPT_FLAGS} ${WINE_HOST_EXTRA_FLAGS} -march=${DOLPHIN_MARCH} -mtune=generic"
export CXXFLAGS="${WINE_OPT_FLAGS} ${WINE_HOST_EXTRA_FLAGS} -march=${DOLPHIN_MARCH} -mtune=generic"
export CROSSCFLAGS="${WINE_OPT_FLAGS}"

if [[ ! -x "$WINE_SRC/configure" ]]; then
    echo "[wine] running autogen.sh"
    (cd "$WINE_SRC" && ./autogen.sh)
fi

cd "$WINE_OBJ"
"$WINE_SRC/configure" \
    --prefix=/usr \
    --enable-archs=x86_64 \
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

make -j"$(nproc)"
make DESTDIR="$STAGE_DIR/wine" install

write_stamp "wine" "$STAMP_KEY"
echo "[wine] build complete"
