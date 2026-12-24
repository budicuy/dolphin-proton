#!/usr/bin/env bash
set -euo pipefail

source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"

STAMP_KEY="gstreamer:${GSTREAMER_REF}:ffmpeg:${FFMPEG_REF}:${DOLPHIN_MARCH}:decode-only-static-libav"
OUT_GST_DIR="$STAGE_DIR/gstreamer"

if stamp_matches "gstreamer" "$STAMP_KEY" \
    && [[ -f "$OUT_GST_DIR/lib/libgstreamer-1.0.so.0" ]] \
    && [[ -f "$OUT_GST_DIR/lib/gstreamer-1.0/libgstlibav.so" ]]; then
    echo "[gstreamer] stamp matches ($STAMP_KEY), skipping build"
    exit 0
fi

FFMPEG_SRC="$SRC_DIR/ffmpeg"
FFMPEG_OBJ="$BUILD_DIR/obj-ffmpeg"
FFMPEG_PREFIX="$BUILD_DIR/install-ffmpeg"

GST_SRC="$SRC_DIR/gstreamer"
GST_OBJ="$BUILD_DIR/obj-gstreamer"
GST_PREFIX="$BUILD_DIR/install-gstreamer"

# 1. Build minimal decode-only static FFmpeg so gst-libav has zero DT_NEEDED on host libav*
ensure_git_checkout "$FFMPEG_REPO" "$FFMPEG_REF" "$FFMPEG_SRC"
rm -rf "$FFMPEG_OBJ" "$FFMPEG_PREFIX"
mkdir -p "$FFMPEG_OBJ" "$FFMPEG_PREFIX"

if [[ -n "$CC_WRAPPER" ]]; then
    FF_CC="ccache clang"
else
    FF_CC="clang"
fi

echo "[gstreamer] configuring minimal static FFmpeg (${FFMPEG_REF})"
(
    cd "$FFMPEG_OBJ"
    "$FFMPEG_SRC/configure" \
        --prefix="$FFMPEG_PREFIX" \
        --cc="$FF_CC" \
        --extra-cflags="-O2 -g0 -DNDEBUG -march=${DOLPHIN_MARCH} -mtune=generic -fPIC" \
        --extra-ldflags="-Wl,-O2" \
        --enable-static \
        --disable-shared \
        --enable-pic \
        --disable-autodetect \
        --enable-zlib \
        --disable-programs \
        --disable-doc \
        --disable-debug \
        --disable-everything \
        --disable-avdevice \
        --disable-network \
        --disable-hwaccels \
        --disable-encoders \
        --disable-muxers \
        --disable-filters \
        --disable-bsfs \
        --disable-protocols \
        --disable-indevs \
        --disable-outdevs \
        --enable-swscale \
        --enable-swresample \
        --enable-avcodec \
        --enable-avformat \
        --enable-avutil \
        --enable-protocol=file \
        --enable-protocol=pipe \
        --enable-demuxer=mov,matroska,avi,wav,asf,mpegts,ogg,mp3,flac \
        --enable-parser=h264,hevc,vp8,vp9,aac,mpegaudio,vorbis,opus,flac \
        --enable-bsf=h264_mp4toannexb,hevc_mp4toannexb,aac_adtstoasc \
        --enable-decoder=h264,hevc,vp8,vp9,av1,mpeg4,mpeg2video,wmv3,vc1,aac,mp3,vorbis,opus,flac,wmav2,ac3,pcm_s16le,pcm_s24le,pcm_s32le,pcm_f32le,pcm_u8
    make -j"$(nproc)"
    make install
)

# 2. Build minimal GStreamer (core + base + good decode plugins + static libav)
ensure_git_checkout "$GSTREAMER_REPO" "$GSTREAMER_REF" "$GST_SRC"
# Skip docs subdirs across enabled subprojects (GStreamer 1.28 meson calls subdir('docs')
# unconditionally and fails looking up plugins_cache_generator when doc=disabled).
for sub in gstreamer gst-plugins-base gst-plugins-good gst-libav; do
    sed -i "s/^subdir('docs')/# subdir('docs') disabled by build-gstreamer.sh/" "$GST_SRC/subprojects/$sub/meson.build"
done
rm -rf "$GST_OBJ" "$GST_PREFIX" "$OUT_GST_DIR"
mkdir -p "$GST_OBJ" "$GST_PREFIX" "$OUT_GST_DIR/lib/gstreamer-1.0"

export PKG_CONFIG_PATH="$FFMPEG_PREFIX/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
export CFLAGS="-O2 -g0 -DNDEBUG -march=${DOLPHIN_MARCH} -mtune=generic"
export LDFLAGS="-Wl,-O2 -Wl,--allow-multiple-definition"

if [[ -n "$CC_WRAPPER" ]]; then
    export CC="ccache clang"
    export CXX="ccache clang++"
else
    export CC="clang"
    export CXX="clang++"
fi

echo "[gstreamer] configuring minimal GStreamer (${GSTREAMER_REF})"
meson setup "$GST_OBJ" "$GST_SRC" \
    --prefix="$GST_PREFIX" \
    --libdir=lib \
    --buildtype=release \
    --strip \
    -Db_ndebug=true \
    -Ddefault_library=shared \
    -Dbase=enabled \
    -Dgood=enabled \
    -Dlibav=enabled \
    -Dbad=disabled \
    -Dugly=disabled \
    -Dges=disabled \
    -Drtsp_server=disabled \
    -Ddevtools=disabled \
    -Dpython=disabled \
    -Dsharp=disabled \
    -Drs=disabled \
    -Dtests=disabled \
    -Dexamples=disabled \
    -Dgst-examples=disabled \
    -Dgst-full=disabled \
    -Dtls=disabled \
    -Dlibnice=disabled \
    -Ddoc=disabled \
    -Dgstreamer:doc=disabled \
    -Dgst-plugins-base:doc=disabled \
    -Dgst-plugins-good:doc=disabled \
    -Dgst-libav:doc=disabled \
    -Dnls=disabled \
    -Dtools=disabled \
    -Dintrospection=disabled \
    -Dgpl=disabled \
    -Dorc-source=system \
    -Dglib-asserts=disabled \
    -Dglib-checks=disabled \
    -Dgstreamer:ptp-helper-permissions=none \
    -Dgstreamer:tracer_hooks=false \
    -Dgstreamer:check=disabled \
    -Dgstreamer:libunwind=disabled \
    -Dgstreamer:libdw=disabled \
    -Dgst-plugins-base:gl=disabled \
    -Dgst-plugins-base:x11=disabled \
    -Dgst-plugins-base:alsa=disabled \
    -Dgst-plugins-base:ogg=enabled \
    -Dgst-plugins-base:vorbis=enabled \
    -Dgst-plugins-base:opus=disabled \
    -Dgst-plugins-base:pango=disabled \
    -Dgst-plugins-base:theora=disabled \
    -Dgst-plugins-base:cdparanoia=disabled \
    -Dgst-plugins-base:libvisual=disabled \
    -Dgst-plugins-base:tremor=disabled \
    -Dgst-plugins-good:gtk3=disabled \
    -Dgst-plugins-good:qt5=disabled \
    -Dgst-plugins-good:qt6=disabled \
    -Dgst-plugins-good:pulse=disabled \
    -Dgst-plugins-good:jack=disabled \
    -Dgst-plugins-good:v4l2=disabled \
    -Dgst-plugins-good:ximagesrc=disabled \
    -Dgst-plugins-good:soup=disabled \
    -Dgst-plugins-good:vpx=disabled \
    -Dgst-plugins-good:flac=disabled \
    -Dgst-plugins-good:lame=disabled \
    -Dgst-plugins-good:mpg123=disabled \
    -Dgst-plugins-good:speex=disabled \
    -Dgst-plugins-good:twolame=disabled \
    -Dgst-plugins-good:wavpack=disabled \
    -Dgst-plugins-good:dv=disabled \
    -Dgst-plugins-good:dv1394=disabled \
    -Dgst-plugins-good:cairo=disabled \
    -Dgst-plugins-good:gdk-pixbuf=disabled \
    -Dgst-plugins-good:jpeg=disabled \
    -Dgst-plugins-good:png=disabled \
    -Dgst-plugins-good:taglib=disabled \
    -Dgst-plugins-good:shout2=disabled \
    -Dgst-plugins-good:aalib=disabled \
    -Dgst-plugins-good:libcaca=disabled \
    -Dgst-plugins-good:rpi-header-dir=disabled

ninja -C "$GST_OBJ" -j"$(nproc)"
ninja -C "$GST_OBJ" install

# 3. Copy only the minimal runtime shared library closure and decode-only plugins
KEEP_LIBS=(
    libgstreamer-1.0
    libgstallocators-1.0
    libgstapp-1.0
    libgstaudio-1.0
    libgstbase-1.0
    libgstpbutils-1.0
    libgstriff-1.0
    libgstrtp-1.0
    libgsttag-1.0
    libgstvideo-1.0
)

for lib_base in "${KEEP_LIBS[@]}"; do
    cp -a "$GST_PREFIX"/lib/"${lib_base}".so.0* "$OUT_GST_DIR/lib/"
done

KEEP_PLUGINS=(
    libgstcoreelements.so
    libgsttypefindfunctions.so
    libgstplayback.so
    libgstapp.so
    libgstaudioconvert.so
    libgstaudioresample.so
    libgstvideoconvertscale.so
    libgstrawparse.so
    libgstogg.so
    libgstvorbis.so
    libgstisomp4.so
    libgstmatroska.so
    libgstavi.so
    libgstwavparse.so
    libgstaudioparsers.so
    libgstid3demux.so
    libgstapetag.so
    libgstlibav.so
)

for plugin in "${KEEP_PLUGINS[@]}"; do
    src_plugin="$GST_PREFIX/lib/gstreamer-1.0/$plugin"
    if [[ -f "$src_plugin" ]]; then
        cp -a "$src_plugin" "$OUT_GST_DIR/lib/gstreamer-1.0/"
    fi
done

write_stamp "gstreamer" "$STAMP_KEY"
echo "[gstreamer] build complete (minimal decode-only + static libav)"
