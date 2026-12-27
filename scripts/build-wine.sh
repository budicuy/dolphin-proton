#!/usr/bin/env bash
set -euo pipefail

source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"

FULL_ICONS="${DOLPHIN_PROTON_FULL_ICONS:-0}"
PATCH_HASH="$(hash_patches "$REPO_ROOT/patches/wine")"
STAMP_KEY="wine:${WINE_REF}:${DOLPHIN_MARCH}:clang-thinlto-wow64-ultra-slim-icons${FULL_ICONS}-v15:${PATCH_HASH}"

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
#   d3d9 (evr), d3d10_1/d3d10core (d2d1), d3dcompiler_43/47, wined3d, opengl32,
#   wininet/urlmon/winhttp, winspool_drv/compstui, odbccp32/msi, msdmo (winegstreamer),
#   msvcp90/msvcr90 (installed game import), xaudio2_7/8/9, x3daudio1_7, xapofx1_5,
#   msxml3/6, dinput8, xinput1_3/1_4/9_1_0,
#   rasapi32 (ACE ACE-Base64.dll), odbc32 (mfc140u.dll delay-import),
#   atl100 (setupapi/fakedll.c IRegistrar during wineboot), and core prefix tools.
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
    # Legacy MSVC VC6-VC2013 & ATL (keeping msvcp90/msvcr90/140*/msvcrt/ucrtbase)
    enable_crtdll=no enable_msvcrtd=no enable_msvcirt=no enable_msvcrt20=no enable_msvcrt40=no
    enable_msvcp60=no enable_msvcp70=no enable_msvcp71=no enable_msvcp80=no
    enable_msvcp100=no enable_msvcp110=no enable_msvcp120=no enable_msvcp120_app=no
    enable_msvcr70=no enable_msvcr71=no enable_msvcr80=no
    enable_msvcr100=no enable_msvcr110=no enable_msvcr120=no enable_msvcr120_app=no
    enable_vcomp=no enable_vcomp90=no enable_vcomp100=no enable_vcomp110=no enable_vcomp120=no
    enable_atl=no enable_atl80=no enable_atl90=no enable_atl110=no
    # Legacy XACT & old XAudio2 (keeping xaudio2_7/8/9, x3daudio1_7, xapofx1_5)
    enable_xactengine2_0=no enable_xactengine2_4=no enable_xactengine2_7=no enable_xactengine2_9=no
    enable_xactengine3_0=no enable_xactengine3_1=no enable_xactengine3_2=no enable_xactengine3_3=no
    enable_xactengine3_4=no enable_xactengine3_5=no enable_xactengine3_6=no enable_xactengine3_7=no
    enable_xaudio2_0=no enable_xaudio2_1=no enable_xaudio2_2=no enable_xaudio2_3=no
    enable_xaudio2_4=no enable_xaudio2_5=no enable_xaudio2_6=no
    enable_x3daudio1_0=no enable_x3daudio1_1=no enable_x3daudio1_2=no enable_x3daudio1_3=no
    enable_x3daudio1_4=no enable_x3daudio1_5=no enable_x3daudio1_6=no
    enable_xapofx1_1=no enable_xapofx1_2=no enable_xapofx1_3=no enable_xapofx1_4=no
    # Legacy d3dcompiler/d3dx11/d3d10 (keeping d3dcompiler_43/47, d3d10_1, d3d10core)
    enable_d3dcompiler_33=no enable_d3dcompiler_34=no enable_d3dcompiler_35=no enable_d3dcompiler_36=no
    enable_d3dcompiler_37=no enable_d3dcompiler_38=no enable_d3dcompiler_39=no enable_d3dcompiler_40=no
    enable_d3dcompiler_41=no enable_d3dcompiler_42=no enable_d3dcompiler_46=no
    enable_d3dx11_42=no enable_d3dx11_43=no enable_d3d10=no
    # Legacy DirectShow & Codec/MCI (keeping msdmo for winegstreamer)
    enable_quartz=no enable_qedit=no enable_qasf=no enable_qdvd=no enable_qcap=no
    enable_mp3dmod=no enable_devenum=no enable_l3codeca_acm=no enable_imaadp32_acm=no
    enable_msg711_acm=no enable_msgsm32_acm=no enable_msadp32_acm=no enable_wmphoto=no
    enable_mciavi32=no enable_mcicda=no enable_mciqtz32=no enable_mciseq=no enable_mciwave=no
    enable_msvidc32=no enable_msrle32=no enable_iccvid=no enable_midimap=no
    # Legacy Print PS, Old XML, Old Input, CLI & CPL (keeping winspool.drv, msxml3/6, dinput8, xinput1_3/1_4/9_1_0)
    enable_wineps_drv=no enable_msxml=no enable_msxml2=no enable_msxml4=no
    enable_dinput=no enable_xinput1_1=no enable_xinput1_2=no
    enable_netsh=no enable_ping=no enable_ipconfig=no enable_xcopy=no enable_robocopy=no
    enable_findstr=no enable_fc=no enable_hostname=no enable_subst=no enable_systeminfo=no
    enable_where=no enable_whoami=no enable_shutdown=no enable_schtasks=no enable_sc=no
    enable_net=no enable_cabarc=no enable_expand=no enable_extrac32=no enable_cacls=no
    enable_find=no enable_klist=no enable_makecab=no enable_netstat=no enable_sort=no
    enable_timeout=no enable_appwiz_cpl=no enable_desk_cpl=no enable_inetcpl_cpl=no enable_joy_cpl=no
    # Wave-3 non-game apps & legacy utilities (keeping winecfg, regedit, cmd, reg, msiexec, rundll32, explorer, wineboot)
    enable_cards=no enable_dplaysvr=no enable_dpnsvr=no enable_dpvsetup=no
    enable_aspnet_regiis=no enable_dotnetfx35=no enable_ngen=no enable_belauncher=no
    enable_msidb=no enable_unlodctr=no enable_setx=no enable_attrib=no
    enable_arp=no enable_certutil=no enable_icinfo=no enable_runas=no
    enable_regini=no enable_winver=no enable_taskmgr=no enable_control=no
    # Zero-importer DB DLL across Wine, wine.inf, and all 14 supported games
    enable_winsqlite3=no
    # Wave-2 zero-game-hit modules (d3d11/d3d12 overridden by DXVK/VKD3D-Proton; mscoree/fusion disabled)
    # NOTE (c7a7165): riched20, msftedit, and avifil32 MUST stay enabled (WuWa KRSDK & opencv_world331).
    enable_msi=no enable_msiexec=no enable_winemsibuilder=no
    enable_riched32=no enable_atiadlxx=no
    enable_dhtmled_ocx=no enable_mscoree=no enable_fusion=no
    enable_gameux=no enable_scrobj=no enable_activeds=no
    enable_adsldp=no enable_ieproxy=no enable_wmp=no
    enable_d3dcompiler_43=no enable_opcservices=no enable_mstask=no
    enable_d3d11=no enable_d3d12=no
    # Ring-1 zero-game-hit legacy/enterprise modules (keeping opengl32 enabled for wined3d build link)
    enable_glu32=no enable_wuapi=no enable_wshom_ocx=no
    enable_dx8vb=no enable_uianimation=no enable_qmgr=no enable_hlink=no
    enable_wiaservc=no enable_explorerframe=no enable_msimtf=no enable_comsvcs=no
    enable_netcfgx=no enable_directmanipulation=no enable_browseui=no enable_uiribbon=no
    enable_inseng=no enable_dsuiext=no enable_dsquery=no enable_dispex=no
    enable_diasymreader=no enable_xolehlp=no enable_mmcndmgr=no
    enable_objsel=no enable_infosoft=no enable_mtxdm=no enable_windows_media_speech=no
    enable_taskschd=no enable_unicows=no enable_appxdeploymentclient=no
    # Ring-2C legacy DirectSound DMO effects (0 importers, 0 wine.inf)
    enable_dsdmo=no
    # Phase 0 Ember 2 Rust #![no_std] PE64 replacements (keep difxapi enabled for i386 WoW64 allowlist/stub source; x64 overridden by Rust)
    enable_avicap32=no enable_sensapi=no enable_wevtsvc=no
    # Phase 1 Wave 1A-Quick Rust #![no_std] PE64 replacements
    # (keep normaliz/psapi enabled for i386 WoW64 source and msimg32 for uxtheme delay-import; all 15 x64 DLLs overridden by Rust)
    enable_icmp=no enable_security=no enable_sfc=no enable_wmi=no
    enable_usp10=no enable_lz32=no enable_shfolder=no enable_iprop=no
    enable_audioses=no enable_mferror=no enable_bcryptprimitives=no enable_avrt=no
    # Phase 1 Wave 1A-Core-1 Rust #![no_std] PE64 replacements
    # (keep nsi/cryptbase enabled for i386 WoW64 source; all 5 x64 DLLs overridden by Rust)
    enable_atlthunk=no enable_dwmapi=no enable_powrprof=no
    # Phase 1 Wave 1A-Core-2 Rust #![no_std] PE64 replacements
    # (keep userenv/hid enabled for i386 WoW64 & Wine link; all 4 x64 DLLs overridden by Rust)
    enable_wtsapi32=no enable_pdh=no
    # Phase 0 full audit dead-weight (168 verified 0-hit modules, docs/phase0-full-audit.md)
    enable_acledit=no enable_aclui=no enable_activeds_tlb=no enable_adsldpc=no
    enable_amsi=no enable_atmlib=no enable_authz=no enable_bcp47langs=no
    enable_capabilityaccessmanagerclient=no enable_cdosys=no enable_chcp_com=no enable_comcat=no
    enable_connect=no enable_coremessaging=no enable_cryptext=no enable_cryptowinrt=no
    enable_cryptxml=no enable_ctl3d32=no enable_dataexchange=no enable_davclnt=no
    enable_dciman32=no enable_dllhost=no enable_dmusic32=no enable_dpnhupnp=no
    enable_drmclien=no enable_dxtrans=no enable_feclient=no enable_fntcache=no
    enable_fwpuclnt=no enable_gamingtcui=no enable_geolocation=no enable_getminidump=no
    enable_gpkcsp=no enable_graphicscapture=no enable_hvsimanagementapi=no enable_ia2comproxy=no
    enable_icmui=no enable_igd10iumd64=no enable_inkobj=no enable_iyuv_32=no
    enable_ksproxy_ax=no enable_ksuser=no enable_ktmw32=no enable_loadperf=no
    enable_localui=no enable_magnification=no enable_mapistub=no enable_mf3216=no
    enable_mgmtapi=no enable_mprapi=no enable_mscorwks=no enable_msctfmonitor=no
    enable_msctfp=no enable_msdelta=no enable_msdrm=no enable_msident=no
    enable_msimsg=no enable_msisys_ocx=no enable_msnet32=no enable_mspatcha=no
    enable_msports=no enable_msscript_ocx=no enable_msttsengine=no enable_msvcm80=no
    enable_msvcm90=no enable_nddeapi=no enable_ninput=no enable_ntdsapi=no
    enable_ntprint=no enable_nvcuda=no enable_odbcbcp=no enable_odbccp32=no
    enable_odbccu32=no enable_olecli32=no enable_olepro32=no enable_olesvr32=no
    enable_olethk32=no enable_photometadatahandler=no enable_pidgen=no enable_prntvpt=no
    enable_pstorec=no enable_pwrshplugin=no enable_qmgrprxy=no enable_query=no
    enable_regapi=no enable_regedit=no enable_resutils=no enable_rometadata=no
    enable_rsabase=no enable_rtutils=no enable_samlib=no enable_sas=no
    enable_scarddlg=no enable_scardsvr=no enable_sccbase=no enable_schedsvc=no
    enable_scrrun=no enable_serialui=no enable_servicemodelreg=no enable_slbcsp=no
    enable_slc=no enable_sppc=no enable_srclient=no enable_srvcli=no
    enable_srvsvc=no enable_strmdll=no enable_svrapi=no enable_t2embed=no
    enable_taskkill=no enable_tasklist=no enable_threadpoolwinrt=no enable_traffic=no
    enable_twaindsm=no enable_twinapi_appcore=no enable_tzres=no enable_updspapi=no
    enable_url=no enable_utildll=no enable_vdmdbg=no enable_vga=no
    enable_virtdisk=no enable_vssapi=no enable_wdscore=no enable_webservices=no
    enable_wimgapi=no enable_winbio=no enable_winbrand=no enable_windows_applicationmodel=no
    enable_windows_devices_bluetooth=no enable_windows_devices_enumeration=no
    enable_windows_devices_usb=no enable_windows_gaming_ui_gamebar=no
    enable_windows_globalization=no enable_windows_media_devices=no
    enable_windows_media_mediacontrol=no enable_windows_media_playback_backgroundmediaplayer=no
    enable_windows_media_playback_mediaplayer=no enable_windows_networking_connectivity=no
    enable_windows_networking=no enable_windows_networking_hostname=no
    enable_windows_perception_stub=no enable_windows_security_authentication_onlineid=no
    enable_windows_security_credentials_ui_userconsentverifier=no
    enable_windows_storage_applicationdata=no enable_windows_storage=no
    enable_windows_system_profile_systemid=no enable_windows_system_profile_systemmanufacturers=no
    enable_windows_ui_core_textinput=no enable_windows_ui_xaml=no
    enable_windows_web=no enable_windowscodecsext=no enable_winecfg=no
    enable_wineconsole=no enable_winepath=no enable_wing32=no
    enable_winmgmt=no enable_winnls32=no enable_wintypes=no
    enable_wlanui=no enable_wmasf=no enable_wmiutils=no
    enable_wmvcore=no enable_wnaspi32=no enable_wofutil=no
    enable_wsdapi=no enable_wsnmp32=no enable_wuaueng=no enable_wuauserv=no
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
    --with-udev \
    --with-sdl \
    --without-pulse \
    --without-alsa \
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

if [[ "$FULL_ICONS" != "1" ]]; then
    python3 "$REPO_ROOT/scripts/shrink-shell32-icons.py" "$WINE_SRC/dlls/shell32/resources"
else
    echo "[wine] DOLPHIN_PROTON_FULL_ICONS=1 set; keeping full shell32 icons"
fi

make -j"$(nproc)"
make DESTDIR="$STAGE_DIR/wine" install

write_stamp "wine" "$STAMP_KEY"
echo "[wine] build complete (clang + thinlto)"
