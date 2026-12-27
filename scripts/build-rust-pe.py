#!/usr/bin/env python3
"""Unified `#![no_std]` Rust PE64 compiler driver for Dolphin Proton (`win32/{exe,dll}`)."""

from __future__ import annotations

import argparse
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

TARGET_TRIPLE = "x86_64-pc-windows-msvc"
WINE_BUILTIN_SIG = b"Wine builtin DLL\x00".ljust(32, b"\x00")


@dataclass(frozen=True)
class PeTarget:
    name: str
    kind: str  # "exe" or "dll"
    source: str  # relative to repo root
    output_name: str
    subsystem: str = "CONSOLE"
    entry: str = "mainCRTStartup"
    import_defs: tuple[str, ...] = ()
    export_def: str | None = None
    include_syms: tuple[str, ...] = ()
    extra_rustc_args: tuple[str, ...] = ()
    wine_builtin: bool = False
    default_stage_subdir: str = "rust-pe/x86_64-windows"


TARGETS: dict[str, PeTarget] = {
    "steam": PeTarget(
        name="steam",
        kind="exe",
        source="win32/exe/steam/main.rs",
        output_name="steam.exe",
        subsystem="CONSOLE",
        entry="mainCRTStartup",
        import_defs=("win32/exe/steam/kernel32.def",),
        default_stage_subdir="shim/x86_64-windows",
    ),
    "wined3d": PeTarget(
        name="wined3d",
        kind="dll",
        source="win32/dll/wined3d/lib.rs",
        output_name="wined3d.dll",
        entry="_DllMainCRTStartup",
        export_def="win32/dll/wined3d/exports.def",
        include_syms=(
            "wined3d_stub_zero",
            "wined3d_stub_notavail",
            "wined3d_stub_enotimpl",
            "wined3d_stub_neg1",
        ),
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "msxml3": PeTarget(
        name="msxml3",
        kind="dll",
        source="win32/dll/com_stub/lib.rs",
        output_name="msxml3.dll",
        entry="_DllMainCRTStartup",
        export_def="win32/dll/msxml3/exports.def",
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "msxml6": PeTarget(
        name="msxml6",
        kind="dll",
        source="win32/dll/com_stub/lib.rs",
        output_name="msxml6.dll",
        entry="_DllMainCRTStartup",
        export_def="win32/dll/msxml6/exports.def",
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "oledb32": PeTarget(
        name="oledb32",
        kind="dll",
        source="win32/dll/com_stub/lib.rs",
        output_name="oledb32.dll",
        entry="_DllMainCRTStartup",
        export_def="win32/dll/oledb32/exports.def",
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "msdaps": PeTarget(
        name="msdaps",
        kind="dll",
        source="win32/dll/com_stub/lib.rs",
        output_name="msdaps.dll",
        entry="_DllMainCRTStartup",
        export_def="win32/dll/msdaps/exports.def",
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "msisip": PeTarget(
        name="msisip",
        kind="dll",
        source="win32/dll/msisip/lib.rs",
        output_name="msisip.dll",
        entry="_DllMainCRTStartup",
        export_def="win32/dll/msisip/exports.def",
        include_syms=("msisip_stub_false",),
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "opengl32": PeTarget(
        name="opengl32",
        kind="dll",
        source="win32/dll/opengl32/lib.rs",
        output_name="opengl32.dll",
        entry="_DllMainCRTStartup",
        export_def="win32/dll/opengl32/exports.def",
        include_syms=("opengl32_stub_zero",),
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "mfh264enc": PeTarget(
        name="mfh264enc",
        kind="dll",
        source="win32/dll/com_stub/lib.rs",
        output_name="mfh264enc.dll",
        entry="_DllMainCRTStartup",
        export_def="win32/dll/mfh264enc/exports.def",
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "l3codecx": PeTarget(
        name="l3codecx",
        kind="dll",
        source="win32/dll/com_stub/lib.rs",
        output_name="l3codecx.ax",
        entry="_DllMainCRTStartup",
        export_def="win32/dll/l3codecx/exports.def",
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "version": PeTarget(
        name="version",
        kind="dll",
        source="win32/dll/version/lib.rs",
        output_name="version.dll",
        entry="_DllMainCRTStartup",
        export_def="win32/dll/version/exports.def",
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "xinput9_1_0": PeTarget(
        name="xinput9_1_0",
        kind="dll",
        source="win32/dll/xinput9_1_0/lib.rs",
        output_name="xinput9_1_0.dll",
        entry="_DllMainCRTStartup",
        import_defs=("win32/dll/xinput9_1_0/kernel32.def",),
        export_def="win32/dll/xinput9_1_0/exports.def",
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "xinput1_3": PeTarget(
        name="xinput1_3",
        kind="dll",
        source="win32/dll/xinput/lib.rs",
        output_name="xinput1_3.dll",
        entry="_DllMainCRTStartup",
        import_defs=(
            "win32/dll/xinput/kernel32.def",
            "win32/dll/xinput/hid.def",
            "win32/dll/xinput/setupapi.def",
            "win32/dll/xinput/advapi32.def",
            "win32/dll/xinput/user32.def",
        ),
        export_def="win32/dll/xinput1_3/exports.def",
        extra_rustc_args=("--cfg", 'xinput_ver="3"'),
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "xinput1_4": PeTarget(
        name="xinput1_4",
        kind="dll",
        source="win32/dll/xinput/lib.rs",
        output_name="xinput1_4.dll",
        entry="_DllMainCRTStartup",
        import_defs=(
            "win32/dll/xinput/kernel32.def",
            "win32/dll/xinput/hid.def",
            "win32/dll/xinput/setupapi.def",
            "win32/dll/xinput/advapi32.def",
            "win32/dll/xinput/user32.def",
        ),
        export_def="win32/dll/xinput1_4/exports.def",
        extra_rustc_args=("--cfg", 'xinput_ver="4"'),
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "xinputuap": PeTarget(
        name="xinputuap",
        kind="dll",
        source="win32/dll/xinput/lib.rs",
        output_name="xinputuap.dll",
        entry="_DllMainCRTStartup",
        import_defs=(
            "win32/dll/xinput/kernel32.def",
            "win32/dll/xinput/hid.def",
            "win32/dll/xinput/setupapi.def",
            "win32/dll/xinput/advapi32.def",
            "win32/dll/xinput/user32.def",
        ),
        export_def="win32/dll/xinputuap/exports.def",
        extra_rustc_args=("--cfg", 'xinput_ver="uap"'),
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "endfield": PeTarget(
        name="endfield",
        kind="exe",
        source="win32/exe/endfield/main.rs",
        output_name="dolphin-endfield-bridge.exe",
        subsystem="WINDOWS",
        entry="mainCRTStartup",
        import_defs=("win32/exe/endfield/kernel32.def",),
        default_stage_subdir="bridges/x86_64-windows",
    ),
    "silver_palace": PeTarget(
        name="silver_palace",
        kind="exe",
        source="win32/exe/silver_palace/main.rs",
        output_name="dolphin-silver-palace-bridge.exe",
        subsystem="WINDOWS",
        entry="mainCRTStartup",
        import_defs=("win32/exe/silver_palace/kernel32.def",),
        default_stage_subdir="bridges/x86_64-windows",
    ),
    "xxmi": PeTarget(
        name="xxmi",
        kind="exe",
        source="win32/exe/xxmi/main.rs",
        output_name="dolphin-xxmi-bridge.exe",
        subsystem="CONSOLE",
        entry="mainCRTStartup",
        import_defs=("win32/exe/xxmi/kernel32.def", "win32/exe/xxmi/user32.def"),
        default_stage_subdir="bridges/x86_64-windows",
    ),
    "mfwmaaec": PeTarget(
        name="mfwmaaec",
        kind="dll",
        source="win32/dll/com_stub/lib.rs",
        output_name="mfwmaaec.dll",
        entry="_DllMainCRTStartup",
        export_def="win32/dll/mfwmaaec/exports.def",
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "wmvdecod": PeTarget(
        name="wmvdecod",
        kind="dll",
        source="win32/dll/com_stub/lib.rs",
        output_name="wmvdecod.dll",
        entry="_DllMainCRTStartup",
        export_def="win32/dll/wmvdecod/exports.def",
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "wmadmod": PeTarget(
        name="wmadmod",
        kind="dll",
        source="win32/dll/com_stub/lib.rs",
        output_name="wmadmod.dll",
        entry="_DllMainCRTStartup",
        export_def="win32/dll/wmadmod/exports.def",
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "mfasfsrcsnk": PeTarget(
        name="mfasfsrcsnk",
        kind="dll",
        source="win32/dll/com_stub/lib.rs",
        output_name="mfasfsrcsnk.dll",
        entry="_DllMainCRTStartup",
        export_def="win32/dll/mfasfsrcsnk/exports.def",
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "avicap32": PeTarget(
        name="avicap32",
        kind="dll",
        source="win32/dll/avicap32/lib.rs",
        output_name="avicap32.dll",
        entry="_DllMainCRTStartup",
        export_def="win32/dll/avicap32/exports.def",
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "difxapi": PeTarget(
        name="difxapi",
        kind="dll",
        source="win32/dll/difxapi/lib.rs",
        output_name="difxapi.dll",
        entry="_DllMainCRTStartup",
        export_def="win32/dll/difxapi/exports.def",
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "sensapi": PeTarget(
        name="sensapi",
        kind="dll",
        source="win32/dll/sensapi/lib.rs",
        output_name="sensapi.dll",
        entry="_DllMainCRTStartup",
        export_def="win32/dll/sensapi/exports.def",
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "wevtsvc": PeTarget(
        name="wevtsvc",
        kind="dll",
        source="win32/dll/wevtsvc/lib.rs",
        output_name="wevtsvc.dll",
        entry="_DllMainCRTStartup",
        import_defs=(
            "win32/dll/wevtsvc/advapi32.def",
            "win32/dll/wevtsvc/kernel32.def",
        ),
        export_def="win32/dll/wevtsvc/exports.def",
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "icmp": PeTarget(
        name="icmp",
        kind="dll",
        source="win32/dll/forwarder_stub/lib.rs",
        output_name="icmp.dll",
        entry="_DllMainCRTStartup",
        export_def="win32/dll/icmp/exports.def",
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "normaliz": PeTarget(
        name="normaliz",
        kind="dll",
        source="win32/dll/forwarder_stub/lib.rs",
        output_name="normaliz.dll",
        entry="_DllMainCRTStartup",
        export_def="win32/dll/normaliz/exports.def",
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "security": PeTarget(
        name="security",
        kind="dll",
        source="win32/dll/forwarder_stub/lib.rs",
        output_name="security.dll",
        entry="_DllMainCRTStartup",
        export_def="win32/dll/security/exports.def",
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "sfc": PeTarget(
        name="sfc",
        kind="dll",
        source="win32/dll/forwarder_stub/lib.rs",
        output_name="sfc.dll",
        entry="_DllMainCRTStartup",
        export_def="win32/dll/sfc/exports.def",
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "wmi": PeTarget(
        name="wmi",
        kind="dll",
        source="win32/dll/forwarder_stub/lib.rs",
        output_name="wmi.dll",
        entry="_DllMainCRTStartup",
        export_def="win32/dll/wmi/exports.def",
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "usp10": PeTarget(
        name="usp10",
        kind="dll",
        source="win32/dll/forwarder_stub/lib.rs",
        output_name="usp10.dll",
        entry="_DllMainCRTStartup",
        export_def="win32/dll/usp10/exports.def",
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "lz32": PeTarget(
        name="lz32",
        kind="dll",
        source="win32/dll/forwarder_stub/lib.rs",
        output_name="lz32.dll",
        entry="_DllMainCRTStartup",
        export_def="win32/dll/lz32/exports.def",
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "shfolder": PeTarget(
        name="shfolder",
        kind="dll",
        source="win32/dll/forwarder_stub/lib.rs",
        output_name="shfolder.dll",
        entry="_DllMainCRTStartup",
        export_def="win32/dll/shfolder/exports.def",
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "iprop": PeTarget(
        name="iprop",
        kind="dll",
        source="win32/dll/forwarder_stub/lib.rs",
        output_name="iprop.dll",
        entry="_DllMainCRTStartup",
        export_def="win32/dll/iprop/exports.def",
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "psapi": PeTarget(
        name="psapi",
        kind="dll",
        source="win32/dll/forwarder_stub/lib.rs",
        output_name="psapi.dll",
        entry="_DllMainCRTStartup",
        export_def="win32/dll/psapi/exports.def",
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "audioses": PeTarget(
        name="audioses",
        kind="dll",
        source="win32/dll/forwarder_stub/lib.rs",
        output_name="audioses.dll",
        entry="_DllMainCRTStartup",
        export_def=None,
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "mferror": PeTarget(
        name="mferror",
        kind="dll",
        source="win32/dll/forwarder_stub/lib.rs",
        output_name="mferror.dll",
        entry="_DllMainCRTStartup",
        export_def=None,
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "bcryptprimitives": PeTarget(
        name="bcryptprimitives",
        kind="dll",
        source="win32/dll/bcryptprimitives/lib.rs",
        output_name="bcryptprimitives.dll",
        entry="_DllMainCRTStartup",
        import_defs=("win32/dll/bcryptprimitives/advapi32.def",),
        export_def="win32/dll/bcryptprimitives/exports.def",
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "msimg32": PeTarget(
        name="msimg32",
        kind="dll",
        source="win32/dll/msimg32/lib.rs",
        output_name="msimg32.dll",
        entry="_DllMainCRTStartup",
        import_defs=("win32/dll/msimg32/kernel32.def",),
        export_def="win32/dll/msimg32/exports.def",
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "avrt": PeTarget(
        name="avrt",
        kind="dll",
        source="win32/dll/avrt/lib.rs",
        output_name="avrt.dll",
        entry="_DllMainCRTStartup",
        import_defs=("win32/dll/avrt/kernel32.def",),
        export_def="win32/dll/avrt/exports.def",
        include_syms=("avrt_unimplemented_stub",),
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "atlthunk": PeTarget(
        name="atlthunk",
        kind="dll",
        source="win32/dll/atlthunk/lib.rs",
        output_name="atlthunk.dll",
        entry="_DllMainCRTStartup",
        import_defs=("win32/dll/atlthunk/kernel32.def",),
        export_def="win32/dll/atlthunk/exports.def",
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "nsi": PeTarget(
        name="nsi",
        kind="dll",
        source="win32/dll/nsi/lib.rs",
        output_name="nsi.dll",
        entry="_DllMainCRTStartup",
        import_defs=("win32/dll/nsi/kernel32.def",),
        export_def="win32/dll/nsi/exports.def",
        include_syms=("nsi_stub_unimpl",),
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "dwmapi": PeTarget(
        name="dwmapi",
        kind="dll",
        source="win32/dll/dwmapi/lib.rs",
        output_name="dwmapi.dll",
        entry="_DllMainCRTStartup",
        import_defs=(
            "win32/dll/dwmapi/kernel32.def",
            "win32/dll/dwmapi/ntdll.def",
            "win32/dll/dwmapi/user32.def",
        ),
        export_def="win32/dll/dwmapi/exports.def",
        include_syms=(
            "dwmapi_stub_ok",
            "dwmapi_stub_enotimpl",
            "dwmapi_stub_comp_disabled",
        ),
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "powrprof": PeTarget(
        name="powrprof",
        kind="dll",
        source="win32/dll/powrprof/lib.rs",
        output_name="powrprof.dll",
        entry="_DllMainCRTStartup",
        import_defs=(
            "win32/dll/powrprof/advapi32.def",
            "win32/dll/powrprof/kernel32.def",
            "win32/dll/powrprof/ntdll.def",
        ),
        export_def="win32/dll/powrprof/exports.def",
        include_syms=(
            "powr_stub_false",
            "powr_stub_true",
            "powr_stub_fnf",
            "powr_stub_write_unimpl",
            "powr_stub_unimpl_dword",
            "powr_stub_success_dword",
            "powr_stub_desktop_role",
            "powr_stub_enotimpl_hr",
        ),
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "cryptbase": PeTarget(
        name="cryptbase",
        kind="dll",
        source="win32/dll/cryptbase/lib.rs",
        output_name="cryptbase.dll",
        entry="_DllMainCRTStartup",
        import_defs=(
            "win32/dll/cryptbase/kernel32.def",
            "win32/dll/cryptbase/ntdll.def",
        ),
        export_def="win32/dll/cryptbase/exports.def",
        include_syms=("cryptbase_stub_notimpl",),
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "userenv": PeTarget(
        name="userenv",
        kind="dll",
        source="win32/dll/userenv/lib.rs",
        output_name="userenv.dll",
        entry="_DllMainCRTStartup",
        import_defs=(
            "win32/dll/userenv/advapi32.def",
            "win32/dll/userenv/kernel32.def",
            "win32/dll/userenv/ntdll.def",
        ),
        export_def="win32/dll/userenv/exports.def",
        include_syms=(
            "USERENV_138",
            "userenv_stub_false",
            "userenv_stub_true",
            "userenv_stub_enotimpl",
            "userenv_stub_access_denied",
        ),
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "wtsapi32": PeTarget(
        name="wtsapi32",
        kind="dll",
        source="win32/dll/wtsapi32/lib.rs",
        output_name="wtsapi32.dll",
        entry="_DllMainCRTStartup",
        import_defs=(
            "win32/dll/wtsapi32/advapi32.def",
            "win32/dll/wtsapi32/kernel32.def",
            "win32/dll/wtsapi32/ntdll.def",
        ),
        export_def="win32/dll/wtsapi32/exports.def",
        include_syms=(
            "wts_stub_void",
            "wts_stub_true",
            "wts_stub_false",
            "wts_stub_null",
            "wts_stub_not_impl_false",
            "wts_stub_not_impl_null",
        ),
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "hid": PeTarget(
        name="hid",
        kind="dll",
        source="win32/dll/hid/lib.rs",
        output_name="hid.dll",
        entry="_DllMainCRTStartup",
        import_defs=("win32/dll/hid/kernel32.def",),
        export_def="win32/dll/hid/exports.def",
        include_syms=(
            "hid_stub_false",
            "hid_stub_zero",
            "hidp_stub_not_impl",
        ),
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "pdh": PeTarget(
        name="pdh",
        kind="dll",
        source="win32/dll/pdh/lib.rs",
        output_name="pdh.dll",
        entry="_DllMainCRTStartup",
        import_defs=("win32/dll/pdh/kernel32.def",),
        export_def="win32/dll/pdh/exports.def",
        include_syms=("pdh_stub_not_impl",),
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "d2d1": PeTarget(
        name="d2d1",
        kind="dll",
        source="win32/dll/d2d1/lib.rs",
        output_name="d2d1.dll",
        entry="_DllMainCRTStartup",
        export_def="win32/dll/d2d1/exports.def",
        include_syms=("d2d1_stub_enotimpl",),
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "evr": PeTarget(
        name="evr",
        kind="dll",
        source="win32/dll/evr/lib.rs",
        output_name="evr.dll",
        entry="_DllMainCRTStartup",
        export_def="win32/dll/evr/exports.def",
        include_syms=(
            "evr_stub_ok",
            "evr_stub_class_not_avail",
            "evr_stub_enotimpl",
        ),
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "cryptui": PeTarget(
        name="cryptui",
        kind="dll",
        source="win32/dll/cryptui/lib.rs",
        output_name="cryptui.dll",
        entry="_DllMainCRTStartup",
        import_defs=("win32/dll/cryptui/kernel32.def",),
        export_def="win32/dll/cryptui/exports.def",
        include_syms=(
            "cryptui_stub_ok",
            "cryptui_stub_cancelled",
        ),
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "wldap32": PeTarget(
        name="wldap32",
        kind="dll",
        source="win32/dll/wldap32/lib.rs",
        output_name="wldap32.dll",
        entry="_DllMainCRTStartup",
        export_def="win32/dll/wldap32/exports.def",
        include_syms=(
            "wldap32_stub_null",
            "wldap32_stub_zero",
            "wldap32_stub_not_supported",
        ),
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "mscms": PeTarget(
        name="mscms",
        kind="dll",
        source="win32/dll/mscms/lib.rs",
        output_name="mscms.dll",
        entry="_DllMainCRTStartup",
        import_defs=("win32/dll/mscms/kernel32.def",),
        export_def="win32/dll/mscms/exports.def",
        include_syms=(
            "mscms_stub_ok",
            "mscms_stub_not_impl",
        ),
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "dsound": PeTarget(
        name="dsound",
        kind="dll",
        source="win32/dll/dsound/lib.rs",
        output_name="dsound.dll",
        entry="_DllMainCRTStartup",
        export_def="win32/dll/dsound/exports.def",
        include_syms=(
            "dsound_stub_ok",
            "dsound_stub_nodriver",
            "dsound_stub_class_not_avail",
        ),
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "cfgmgr32": PeTarget(
        name="cfgmgr32",
        kind="dll",
        source="win32/dll/cfgmgr32/lib.rs",
        output_name="cfgmgr32.dll",
        entry="_DllMainCRTStartup",
        import_defs=(
            "win32/dll/cfgmgr32/advapi32.def",
            "win32/dll/cfgmgr32/kernel32.def",
            "win32/dll/cfgmgr32/ntdll.def",
            "win32/dll/cfgmgr32/sechost.def",
        ),
        export_def="win32/dll/cfgmgr32/exports.def",
        include_syms=(
            "cfgmgr32_stub_not_impl",
            "cfgmgr32_stub_hr_not_impl",
            "cfgmgr32_stub_zero",
        ),
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "propsys": PeTarget(
        name="propsys",
        kind="dll",
        source="win32/dll/propsys/lib.rs",
        output_name="propsys.dll",
        entry="_DllMainCRTStartup",
        import_defs=(
            "win32/dll/propsys/kernel32.def",
            "win32/dll/propsys/ntdll.def",
            "win32/dll/propsys/ole32.def",
            "win32/dll/propsys/oleaut32.def",
        ),
        export_def="win32/dll/propsys/exports.def",
        include_syms=(
            "propsys_stub_enotimpl",
            "propsys_stub_zero",
        ),
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "bcrypt": PeTarget(
        name="bcrypt",
        kind="dll",
        source="win32/dll/bcrypt/lib.rs",
        output_name="bcrypt.dll",
        entry="_DllMainCRTStartup",
        import_defs=(
            "win32/dll/bcrypt/advapi32.def",
            "win32/dll/bcrypt/kernel32.def",
            "win32/dll/bcrypt/ntdll.def",
        ),
        export_def="win32/dll/bcrypt/exports.def",
        include_syms=("bcrypt_stub_not_impl",),
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "iphlpapi": PeTarget(
        name="iphlpapi",
        kind="dll",
        source="win32/dll/iphlpapi/lib.rs",
        output_name="iphlpapi.dll",
        entry="_DllMainCRTStartup",
        import_defs=(
            "win32/dll/iphlpapi/advapi32.def",
            "win32/dll/iphlpapi/dnsapi.def",
            "win32/dll/iphlpapi/kernel32.def",
            "win32/dll/iphlpapi/nsi.def",
            "win32/dll/iphlpapi/ntdll.def",
            "win32/dll/iphlpapi/ws2_32.def",
        ),
        export_def="win32/dll/iphlpapi/exports.def",
        include_syms=("iphlpapi_stub_not_impl",),
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "winmm": PeTarget(
        name="winmm",
        kind="dll",
        source="win32/dll/winmm/lib.rs",
        output_name="winmm.dll",
        entry="_DllMainCRTStartup",
        import_defs=(
            "win32/dll/winmm/advapi32.def",
            "win32/dll/winmm/dinput8.def",
            "win32/dll/winmm/kernel32.def",
            "win32/dll/winmm/msacm32.def",
            "win32/dll/winmm/ntdll.def",
            "win32/dll/winmm/ole32.def",
            "win32/dll/winmm/user32.def",
        ),
        export_def="win32/dll/winmm/exports.def",
        include_syms=("winmm_stub_zero",),
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
    "shlwapi": PeTarget(
        name="shlwapi",
        kind="dll",
        source="win32/dll/shlwapi/lib.rs",
        output_name="shlwapi.dll",
        entry="_DllMainCRTStartup",
        import_defs=(
            "win32/dll/shlwapi/advapi32.def",
            "win32/dll/shlwapi/gdi32.def",
            "win32/dll/shlwapi/kernel32.def",
            "win32/dll/shlwapi/kernelbase.def",
            "win32/dll/shlwapi/ole32.def",
            "win32/dll/shlwapi/oleaut32.def",
            "win32/dll/shlwapi/shcore.def",
            "win32/dll/shlwapi/shell32.def",
            "win32/dll/shlwapi/user32.def",
        ),
        export_def="win32/dll/shlwapi/exports.def",
        include_syms=(
            "shlwapi_stub_enotimpl",
            "shlwapi_stub_false",
            "shlwapi_stub_zero",
        ),
        wine_builtin=True,
        default_stage_subdir="rust-pe/x86_64-windows",
    ),
}


def find_tool(name: str, repo_root: Path) -> str:
    candidates = []
    llvm_dir = os.environ.get("LLVM_MINGW_DIR")
    if llvm_dir:
        candidates.append(Path(llvm_dir) / "bin" / name)
    candidates.append(repo_root / "build/toolchains/llvm-mingw/bin" / name)
    for cand in candidates:
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    found = shutil.which(name)
    if found:
        return found
    raise FileNotFoundError(f"Required tool not found: {name}")


def stamp_wine_builtin_signature(pe_path: Path) -> None:
    """Writes Wine's 32-byte `Wine builtin DLL\\0` marker into the PE DOS stub (0x40..0x60)."""
    data = bytearray(pe_path.read_bytes())
    if len(data) < 0x64 or data[:2] != b"MZ":
        raise ValueError(f"{pe_path} is not a valid PE image (missing MZ header)")
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew < 0x60 or e_lfanew + 4 > len(data):
        raise ValueError(
            f"{pe_path} e_lfanew=0x{e_lfanew:x} lacks 32-byte space for Wine builtin signature"
        )
    if data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError(f"{pe_path} missing PE signature at 0x{e_lfanew:x}")
    data[0x40:0x60] = WINE_BUILTIN_SIG
    pe_path.write_bytes(data)


def compile_target(
    spec: PeTarget,
    repo_root: Path,
    dest_path: Path,
    rustc: str,
    lld_link: str,
    llvm_dlltool: str,
) -> Path:
    src_path = repo_root / spec.source
    if not src_path.is_file():
        raise FileNotFoundError(f"Missing source file: {src_path}")

    dest_path.parent.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env.pop("RUSTFLAGS", None)
    env.pop("CARGO_ENCODED_RUSTFLAGS", None)

    with tempfile.TemporaryDirectory(prefix=f"dolphin-rust-pe-{spec.name}-") as tmp:
        tmp_dir = Path(tmp)
        lib_dir = tmp_dir / "libs"
        lib_dir.mkdir()

        import_libs: list[Path] = []
        for rel_def in spec.import_defs:
            def_path = repo_root / rel_def
            if not def_path.is_file():
                raise FileNotFoundError(f"Missing import def: {def_path}")
            out_lib = lib_dir / f"{def_path.stem}.lib"
            subprocess.run(
                [
                    llvm_dlltool,
                    "-m",
                    "i386:x86-64",
                    "-d",
                    str(def_path),
                    "-l",
                    str(out_lib),
                ],
                check=True,
            )
            import_libs.append(out_lib)

        out_artifact = tmp_dir / spec.output_name
        if spec.kind == "dll":
            # Compile to a COFF object first and link directly with `lld-link /DEF:` so the
            # export table contains strictly the symbols listed in `exports.def` (no rustc
            # auto-exported `_DllMainCRTStartup`, `_fltused`, `memcpy`, etc.).
            obj_path = tmp_dir / f"{spec.name}.obj"
            rustc_obj_cmd = [
                rustc,
                str(src_path),
                "--edition",
                "2024",
                "--target",
                TARGET_TRIPLE,
                "--crate-name",
                spec.name,
                "--crate-type",
                "lib",
                "--emit=obj",
                "-C",
                "opt-level=z",
                "-C",
                "codegen-units=1",
                "-C",
                "panic=abort",
                *spec.extra_rustc_args,
                "-o",
                str(obj_path),
            ]
            subprocess.run(rustc_obj_cmd, env=env, check=True)

            link_cmd = [
                lld_link,
                "/DLL",
                "/NODEFAULTLIB",
                f"/ENTRY:{spec.entry}",
                "/OPT:REF",
                "/OPT:ICF",
                f"/OUT:{out_artifact}",
            ]
            for sym in spec.include_syms:
                link_cmd.append(f"/INCLUDE:{sym}")
            if spec.export_def:
                exp_def = repo_root / spec.export_def
                if not exp_def.is_file():
                    raise FileNotFoundError(f"Missing export def: {exp_def}")
                link_cmd.append(f"/DEF:{exp_def}")
            link_cmd.append(str(obj_path))
            for imp_lib in import_libs:
                link_cmd.append(str(imp_lib))

            link_res = subprocess.run(link_cmd, env=env, capture_output=True, text=True)
            if link_res.returncode != 0:
                print(
                    f"[rust-pe] warning: direct obj+lld-link failed for {spec.name} "
                    f"(falling back to cdylib): {link_res.stderr.strip()}",
                    file=sys.stderr,
                )
                cdylib_cmd = [
                    rustc,
                    str(src_path),
                    "--edition",
                    "2024",
                    "--target",
                    TARGET_TRIPLE,
                    "--crate-name",
                    spec.name,
                    "--crate-type",
                    "cdylib",
                    "-C",
                    "opt-level=z",
                    "-C",
                    "lto=fat",
                    "-C",
                    "codegen-units=1",
                    "-C",
                    "panic=abort",
                    *spec.extra_rustc_args,
                    "-C",
                    "strip=symbols",
                    "-C",
                    f"linker={lld_link}",
                    "-C",
                    "link-arg=/NODEFAULTLIB",
                    "-C",
                    f"link-arg=/ENTRY:{spec.entry}",
                    "-C",
                    "link-arg=/OPT:REF",
                    "-C",
                    "link-arg=/OPT:ICF",
                    "-C",
                    "link-arg=/DLL",
                    "-o",
                    str(out_artifact),
                ]
                for sym in spec.include_syms:
                    cdylib_cmd.extend(["-C", f"link-arg=/INCLUDE:{sym}"])
                if spec.export_def:
                    cdylib_cmd.extend(["-C", f"link-arg=/DEF:{repo_root / spec.export_def}"])
                if import_libs:
                    cdylib_cmd.extend(["-L", f"native={lib_dir}"])
                subprocess.run(cdylib_cmd, env=env, check=True)
        else:
            cmd = [
                rustc,
                str(src_path),
                "--edition",
                "2024",
                "--target",
                TARGET_TRIPLE,
                "--crate-name",
                spec.name,
                "--crate-type",
                "bin",
                "-C",
                "opt-level=z",
                "-C",
                "lto=fat",
                "-C",
                "codegen-units=1",
                "-C",
                "panic=abort",
                "-C",
                "strip=symbols",
                "-C",
                f"linker={lld_link}",
                "-C",
                "link-arg=/NODEFAULTLIB",
                "-C",
                f"link-arg=/ENTRY:{spec.entry}",
                "-C",
                "link-arg=/OPT:REF",
                "-C",
                "link-arg=/OPT:ICF",
                "-C",
                f"link-arg=/SUBSYSTEM:{spec.subsystem}",
                "-o",
                str(out_artifact),
            ]
            if spec.import_defs:
                cmd.extend(["-L", f"native={lib_dir}"])
            subprocess.run(cmd, env=env, check=True)

        if spec.wine_builtin:
            stamp_wine_builtin_signature(out_artifact)
        shutil.copy2(out_artifact, dest_path)

    return dest_path


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--target",
        default="all",
        choices=["all", *TARGETS.keys()],
        help="Target to compile (default: all)",
    )
    parser.add_argument(
        "--stage-dir",
        type=Path,
        default=None,
        help="Stage root directory; writes into <stage-dir>/<target.default_stage_subdir>/<output_name>",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="Flat output directory for all compiled PE files (overrides --stage-dir)",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Repository root path",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    repo_root = args.repo_root.resolve()
    rustc = os.environ.get("RUSTC") or find_tool("rustc", repo_root)
    lld_link = find_tool("lld-link", repo_root)
    llvm_dlltool = find_tool("llvm-dlltool", repo_root)

    selected = list(TARGETS.values()) if args.target == "all" else [TARGETS[args.target]]
    stage_dir = args.stage_dir or (repo_root / "build/stage")

    for spec in selected:
        if args.out_dir is not None:
            dest = args.out_dir / spec.output_name
        else:
            dest = stage_dir / spec.default_stage_subdir / spec.output_name
        built = compile_target(spec, repo_root, dest, rustc, lld_link, llvm_dlltool)
        size = built.stat().st_size
        print(f"[rust-pe] built {spec.name} -> {built} ({size} bytes)")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
