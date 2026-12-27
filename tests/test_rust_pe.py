#!/usr/bin/env python3
"""Unit tests verifying `#![no_std]` Rust PE64 targets (`steam.exe`, `wined3d.dll`, `msxml3.dll`)."""

from __future__ import annotations

import os
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
BUILD_SCRIPT = REPO_ROOT / "scripts/build-rust-pe.py"
MAIN_REPO_ROOT = (
    REPO_ROOT.parent.parent if REPO_ROOT.parent.name == ".worktrees" else REPO_ROOT
)
WINE_BUILTIN_SIG = b"Wine builtin DLL\x00".ljust(32, b"\x00")


def _find_llvm_tool(name: str) -> str | None:
    candidates = []
    llvm_dir = os.environ.get("LLVM_MINGW_DIR")
    if llvm_dir:
        candidates.append(Path(llvm_dir) / "bin" / name)
    candidates.append(REPO_ROOT / "build/toolchains/llvm-mingw/bin" / name)
    candidates.append(MAIN_REPO_ROOT / "build/toolchains/llvm-mingw/bin" / name)
    for cand in candidates:
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    return shutil.which(name)


def _find_readobj() -> str:
    found = _find_llvm_tool("llvm-readobj")
    if found:
        return found
    raise FileNotFoundError("llvm-readobj not found")


def _parse_pe_header(path: Path) -> tuple[int, int, int, bytes]:
    data = path.read_bytes()
    assert data[:2] == b"MZ", f"{path} missing MZ header"
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    assert data[pe_off : pe_off + 4] == b"PE\x00\x00", f"{path} missing PE signature"
    machine = struct.unpack_from("<H", data, pe_off + 4)[0]
    opt_magic = struct.unpack_from("<H", data, pe_off + 24)[0]
    return machine, opt_magic, pe_off, data[0x40:0x60]


def _parse_imports(readobj: str, path: Path) -> dict[str, set[str]]:
    out = subprocess.check_output([readobj, "--coff-imports", str(path)], text=True)
    imports: dict[str, set[str]] = {}
    cur_dll: str | None = None
    for line in out.splitlines():
        s = line.strip()
        if s.startswith("Name: "):
            cur_dll = s.split("Name: ", 1)[1].strip().lower()
            imports.setdefault(cur_dll, set())
        elif s.startswith("Symbol: ") and cur_dll is not None:
            sym = s.split("Symbol: ", 1)[1].split("(", 1)[0].strip()
            imports[cur_dll].add(sym)
    return imports


def _parse_exports(readobj: str, path: Path) -> list[tuple[int, str, str]]:
    out = subprocess.check_output([readobj, "--coff-exports", str(path)], text=True)
    exports: list[tuple[int, str, str]] = []
    cur_ord: int | None = None
    cur_name: str | None = None
    for line in out.splitlines():
        s = line.strip()
        if s.startswith("Ordinal: "):
            cur_ord = int(s.split("Ordinal: ", 1)[1].strip())
            cur_name = None
        elif s == "Name:" or s.startswith("Name: "):
            cur_name = s[5:].strip()
        elif (
            (s.startswith("RVA: ") or s.startswith("ForwardedTo: "))
            and cur_ord is not None
            and cur_name is not None
        ):
            target = s.split(": ", 1)[1].strip()
            if target != "0x0":
                exports.append((cur_ord, cur_name, target))
            cur_ord = None
            cur_name = None
    return exports


class RustPeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory(prefix="test-rust-pe-")
        cls.out_dir = Path(cls._tmp.name)
        cls.readobj = _find_readobj()
        subprocess.run(
            [
                "python3",
                str(BUILD_SCRIPT),
                "--target",
                "all",
                "--out-dir",
                str(cls.out_dir),
            ],
            check=True,
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def test_steam_exe_header_size_and_imports(self) -> None:
        path = self.out_dir / "steam.exe"
        self.assertTrue(path.is_file())
        self.assertLess(path.stat().st_size, 16 * 1024)
        machine, opt_magic, _pe_off, sig = _parse_pe_header(path)
        self.assertEqual(machine, 0x8664)  # IMAGE_FILE_MACHINE_AMD64
        self.assertEqual(opt_magic, 0x020B)  # PE32+
        self.assertNotEqual(sig, WINE_BUILTIN_SIG)
        imports = _parse_imports(self.readobj, path)
        self.assertEqual(set(imports.keys()), {"kernel32.dll"})
        self.assertIn("CreateProcessW", imports["kernel32.dll"])
        self.assertIn("GetProcAddress", imports["kernel32.dll"])

    def test_com_stub_dlls_header_size_exports_and_zero_imports(self) -> None:
        expected_exports = {
            "DllCanUnloadNow",
            "DllGetClassObject",
            "DllRegisterServer",
            "DllUnregisterServer",
        }
        for dll_name in (
            "msxml3.dll",
            "msxml6.dll",
            "oledb32.dll",
            "msdaps.dll",
            "mfh264enc.dll",
            "mfwmaaec.dll",
            "wmvdecod.dll",
            "wmadmod.dll",
        ):
            path = self.out_dir / dll_name
            self.assertTrue(path.is_file(), f"missing {dll_name}")
            self.assertLess(path.stat().st_size, 12 * 1024)
            machine, opt_magic, pe_off, sig = _parse_pe_header(path)
            self.assertEqual(machine, 0x8664)
            self.assertEqual(opt_magic, 0x020B)
            self.assertGreaterEqual(pe_off, 0x60)
            self.assertEqual(sig, WINE_BUILTIN_SIG)
            self.assertEqual(_parse_imports(self.readobj, path), {})
            exports = _parse_exports(self.readobj, path)
            self.assertEqual({name for _, name, _ in exports}, expected_exports)

        for ax_name in ("l3codecx.ax", "mfasfsrcsnk.dll"):
            l3_path = self.out_dir / ax_name
            self.assertTrue(l3_path.is_file())
            self.assertLess(l3_path.stat().st_size, 12 * 1024)
            machine, opt_magic, pe_off, sig = _parse_pe_header(l3_path)
            self.assertEqual(machine, 0x8664)
            self.assertEqual(opt_magic, 0x020B)
            self.assertGreaterEqual(pe_off, 0x60)
            self.assertEqual(sig, WINE_BUILTIN_SIG)
            self.assertEqual(_parse_imports(self.readobj, l3_path), {})
            self.assertEqual(
                {name for _, name, _ in _parse_exports(self.readobj, l3_path)},
                {"DllGetClassObject", "DllRegisterServer", "DllUnregisterServer"},
            )

    def test_opengl32_dll_exports_all_361_ordinals_and_zero_imports(self) -> None:
        path = self.out_dir / "opengl32.dll"
        self.assertTrue(path.is_file())
        self.assertLess(path.stat().st_size, 40 * 1024)
        machine, opt_magic, pe_off, sig = _parse_pe_header(path)
        self.assertEqual(machine, 0x8664)
        self.assertEqual(opt_magic, 0x020B)
        self.assertGreaterEqual(pe_off, 0x60)
        self.assertEqual(sig, WINE_BUILTIN_SIG)
        self.assertEqual(_parse_imports(self.readobj, path), {})
        exports = _parse_exports(self.readobj, path)
        self.assertEqual(len(exports), 361)
        by_ord = {ord_num: (name, rva) for ord_num, name, rva in exports}
        self.assertEqual(set(by_ord.keys()), set(range(1, 362)))
        for ord_num in range(1, 362):
            self.assertNotEqual(by_ord[ord_num][1], "0x0")
        names = {name for _, name, _ in exports}
        for req in ("glGetError", "wglCreateContext", "wglGetProcAddress"):
            self.assertIn(req, names)

    def test_msisip_dll_exports_ordinals_and_zero_imports(self) -> None:
        path = self.out_dir / "msisip.dll"
        self.assertTrue(path.is_file())
        self.assertLess(path.stat().st_size, 12 * 1024)
        machine, opt_magic, pe_off, sig = _parse_pe_header(path)
        self.assertEqual(machine, 0x8664)
        self.assertEqual(opt_magic, 0x020B)
        self.assertGreaterEqual(pe_off, 0x60)
        self.assertEqual(sig, WINE_BUILTIN_SIG)
        self.assertEqual(_parse_imports(self.readobj, path), {})
        exports = _parse_exports(self.readobj, path)
        by_ord = {ord_num: name for ord_num, name, _ in exports}
        self.assertEqual(
            by_ord,
            {
                5: "MsiSIPIsMyTypeOfFile",
                6: "MsiSIPGetSignedDataMsg",
                7: "MsiSIPPutSignedDataMsg",
                8: "MsiSIPRemoveSignedDataMsg",
                9: "MsiSIPCreateIndirectData",
                10: "MsiSIPVerifyIndirectData",
                11: "DllRegisterServer",
                12: "DllUnregisterServer",
            },
        )

    def test_wined3d_dll_exports_all_371_ordinals_and_zero_imports(self) -> None:
        path = self.out_dir / "wined3d.dll"
        self.assertTrue(path.is_file())
        self.assertLess(path.stat().st_size, 40 * 1024)
        machine, opt_magic, pe_off, sig = _parse_pe_header(path)
        self.assertEqual(machine, 0x8664)
        self.assertEqual(opt_magic, 0x020B)
        self.assertGreaterEqual(pe_off, 0x60)
        self.assertEqual(sig, WINE_BUILTIN_SIG)
        imports = _parse_imports(self.readobj, path)
        self.assertEqual(imports, {})

        exports = _parse_exports(self.readobj, path)
        self.assertEqual(len(exports), 371)
        by_ord = {ord_num: (name, rva) for ord_num, name, rva in exports}
        self.assertEqual(set(by_ord.keys()), set(range(1, 372)))
        for ord_num in range(1, 372):
            self.assertNotEqual(by_ord[ord_num][1], "0x0")

        # Verify against real Wine x64 DLL importers when a built baseline exists.
        x64_dir = MAIN_REPO_ROOT / "dist/dolphin-proton-0.3.0/files/lib/wine/x86_64-windows"
        if not x64_dir.is_dir():
            return
        exported_names = {name for _, name, _ in exports}
        for importer in (
            "d3d9.dll",
            "d3d11.dll",
            "d3d12.dll",
            "dxgi.dll",
            "dxcore.dll",
            "d3dcompiler_43.dll",
            "d3dcompiler_47.dll",
        ):
            imp_path = x64_dir / importer
            if not imp_path.is_file():
                continue
            imp_map = _parse_imports(self.readobj, imp_path)
            needed = imp_map.get("wined3d.dll", set())
            missing = needed - exported_names
            self.assertEqual(
                missing,
                set(),
                f"{importer} imports missing wined3d.dll symbols: {sorted(missing)}",
            )

    def test_version_dll_forwarders_and_rust_impls(self) -> None:
        path = self.out_dir / "version.dll"
        self.assertTrue(path.is_file())
        self.assertLess(path.stat().st_size, 12 * 1024)
        machine, opt_magic, pe_off, sig = _parse_pe_header(path)
        self.assertEqual((machine, opt_magic, sig), (0x8664, 0x020B, WINE_BUILTIN_SIG))
        self.assertGreaterEqual(pe_off, 0x60)
        self.assertEqual(_parse_imports(self.readobj, path), {})
        exports = _parse_exports(self.readobj, path)
        by_ord = {ord_num: (name, tgt) for ord_num, name, tgt in exports}
        self.assertEqual(set(by_ord.keys()), set(range(1, 17)))
        self.assertEqual(by_ord[8], ("GetFileVersionInfoW", "kernelbase.GetFileVersionInfoW"))
        self.assertEqual(by_ord[14], ("VerLanguageNameW", "kernel32.VerLanguageNameW"))
        self.assertTrue(by_ord[11][1].startswith("0x"))  # VerInstallFileA
        self.assertTrue(by_ord[12][1].startswith("0x"))  # VerInstallFileW

    def test_xinput9_1_0_dll_exports_and_minimal_imports(self) -> None:
        path = self.out_dir / "xinput9_1_0.dll"
        self.assertTrue(path.is_file())
        self.assertLess(path.stat().st_size, 12 * 1024)
        machine, opt_magic, pe_off, sig = _parse_pe_header(path)
        self.assertEqual((machine, opt_magic, sig), (0x8664, 0x020B, WINE_BUILTIN_SIG))
        self.assertGreaterEqual(pe_off, 0x60)
        imports = _parse_imports(self.readobj, path)
        self.assertEqual(set(imports.keys()), {"kernel32.dll"})
        self.assertIn("InitOnceExecuteOnce", imports["kernel32.dll"])
        exports = _parse_exports(self.readobj, path)
        self.assertEqual(
            {o: n for o, n, _ in exports},
            {
                1: "XInputGetCapabilities",
                2: "XInputGetDSoundAudioDeviceGuids",
                3: "XInputSetState",
                4: "XInputGetState",
            },
        )

    def test_xinput1_3_1_4_uap_dlls_exports_and_imports(self) -> None:
        expected_specs = {
            "xinput1_3.dll": {
                2: "XInputGetState",
                3: "XInputSetState",
                4: "XInputGetCapabilities",
                5: "XInputEnable",
                6: "XInputGetDSoundAudioDeviceGuids",
                7: "XInputGetBatteryInformation",
                8: "XInputGetKeystroke",
                100: "XInputGetStateEx",
            },
            "xinput1_4.dll": {
                2: "XInputGetState",
                3: "XInputSetState",
                4: "XInputGetCapabilities",
                5: "XInputEnable",
                7: "XInputGetBatteryInformation",
                8: "XInputGetKeystroke",
                10: "XInputGetAudioDeviceIds",
                100: "XInputGetStateEx",
                108: "XInputGetCapabilitiesEx",
            },
            "xinputuap.dll": {
                2: "XInputEnable",
                3: "XInputGetAudioDeviceIds",
                4: "XInputGetBatteryInformation",
                5: "XInputGetCapabilities",
                6: "XInputGetKeystroke",
                7: "XInputGetState",
                8: "XInputSetState",
            },
        }
        allowed_dlls = {"kernel32.dll", "hid.dll", "setupapi.dll", "advapi32.dll", "user32.dll"}
        for dll_name, expected_by_ord in expected_specs.items():
            with self.subTest(dll=dll_name):
                path = self.out_dir / dll_name
                self.assertTrue(path.is_file(), f"missing {dll_name}")
                self.assertLess(path.stat().st_size, 64 * 1024)
                machine, opt_magic, pe_off, sig = _parse_pe_header(path)
                self.assertEqual((machine, opt_magic, sig), (0x8664, 0x020B, WINE_BUILTIN_SIG))
                self.assertGreaterEqual(pe_off, 0x60)
                imports = _parse_imports(self.readobj, path)
                self.assertTrue(set(imports.keys()).issubset(allowed_dlls), imports.keys())
                self.assertNotIn("ucrtbase.dll", imports)
                self.assertNotIn("msvcrt.dll", imports)
                self.assertNotIn("ntdll.dll", imports)
                exports = _parse_exports(self.readobj, path)
                self.assertEqual({o: n for o, n, _ in exports}, expected_by_ord)

    def test_migrated_win32_bridges(self) -> None:
        for exe, expected_dlls in (
            ("dolphin-endfield-bridge.exe", {"kernel32.dll"}),
            ("dolphin-silver-palace-bridge.exe", {"kernel32.dll"}),
            ("dolphin-xxmi-bridge.exe", {"kernel32.dll", "user32.dll"}),
        ):
            path = self.out_dir / exe
            self.assertTrue(path.is_file(), f"missing {exe}")
            self.assertLess(path.stat().st_size, 20 * 1024)
            machine, opt_magic, _pe_off, sig = _parse_pe_header(path)
            self.assertEqual((machine, opt_magic), (0x8664, 0x020B))
            self.assertNotEqual(sig, WINE_BUILTIN_SIG)
            self.assertEqual(set(_parse_imports(self.readobj, path).keys()), expected_dlls)

    def test_phase0_ember2_dlls(self) -> None:
        expected_specs = {
            "avicap32.dll": (
                set(),
                {
                    1: "capCreateCaptureWindowA",
                    2: "capCreateCaptureWindowW",
                    3: "capGetDriverDescriptionA",
                    4: "capGetDriverDescriptionW",
                },
            ),
            "difxapi.dll": (
                set(),
                {
                    1: "DIFXAPISetLogCallbackA",
                    2: "DIFXAPISetLogCallbackW",
                    3: "DriverPackageGetPathA",
                    4: "DriverPackageGetPathW",
                    5: "DriverPackageInstallA",
                    6: "DriverPackageInstallW",
                    7: "DriverPackagePreinstallA",
                    8: "DriverPackagePreinstallW",
                    9: "DriverPackageUninstallA",
                    10: "DriverPackageUninstallW",
                    11: "SetDifxLogCallbackA",
                    12: "SetDifxLogCallbackW",
                },
            ),
            "sensapi.dll": (
                set(),
                {
                    1: "IsDestinationReachableA",
                    2: "IsDestinationReachableW",
                    3: "IsNetworkAlive",
                },
            ),
            "wevtsvc.dll": (
                {"advapi32.dll", "kernel32.dll"},
                {
                    1: "ServiceMain",
                },
            ),
        }
        for dll_name, (allowed_dlls, expected_by_ord) in expected_specs.items():
            with self.subTest(dll=dll_name):
                path = self.out_dir / dll_name
                self.assertTrue(path.is_file(), f"missing {dll_name}")
                self.assertLess(path.stat().st_size, 16 * 1024)
                machine, opt_magic, pe_off, sig = _parse_pe_header(path)
                self.assertEqual((machine, opt_magic, sig), (0x8664, 0x020B, WINE_BUILTIN_SIG))
                self.assertGreaterEqual(pe_off, 0x60)
                imports = _parse_imports(self.readobj, path)
                self.assertEqual(set(imports.keys()), allowed_dlls)
                self.assertNotIn("ucrtbase.dll", imports)
                self.assertNotIn("msvcrt.dll", imports)
                exports = _parse_exports(self.readobj, path)
                self.assertEqual({o: n for o, n, _ in exports}, expected_by_ord)

    def test_phase1a_quick_forwarder_and_empty_dlls(self) -> None:
        baseline_win = MAIN_REPO_ROOT / "dist/dolphin-proton-0.3.0/files/lib/wine/x86_64-windows"
        expected_counts = {
            "icmp.dll": 8,
            "normaliz.dll": 5,
            "security.dll": 36,
            "sfc.dll": 16,
            "wmi.dll": 45,
            "usp10.dll": 44,
            "lz32.dll": 12,
            "shfolder.dll": 2,
            "iprop.dll": 8,
            "psapi.dll": 27,
            "audioses.dll": 0,
            "mferror.dll": 0,
        }
        for dll_name, count in expected_counts.items():
            with self.subTest(dll=dll_name):
                path = self.out_dir / dll_name
                self.assertTrue(path.is_file(), f"missing {dll_name}")
                self.assertLess(path.stat().st_size, 8 * 1024)
                machine, opt_magic, pe_off, sig = _parse_pe_header(path)
                self.assertEqual((machine, opt_magic, sig), (0x8664, 0x020B, WINE_BUILTIN_SIG))
                self.assertGreaterEqual(pe_off, 0x60)
                self.assertEqual(_parse_imports(self.readobj, path), {})
                exports = _parse_exports(self.readobj, path)
                self.assertEqual(len(exports), count)
                if count > 0 and (baseline_win / dll_name).is_file():
                    base_exports = _parse_exports(self.readobj, baseline_win / dll_name)
                    if dll_name == "psapi.dll":
                        expected = [
                            (o, n, f"kernel32.K32{n}") for o, n, _ in base_exports
                        ]
                        self.assertEqual(exports, expected)
                    else:
                        self.assertEqual(exports, base_exports)

    def test_phase1a_quick_logic_dlls(self) -> None:
        # bcryptprimitives.dll
        bp = self.out_dir / "bcryptprimitives.dll"
        self.assertTrue(bp.is_file())
        self.assertLess(bp.stat().st_size, 8 * 1024)
        machine, opt_magic, pe_off, sig = _parse_pe_header(bp)
        self.assertEqual((machine, opt_magic, sig), (0x8664, 0x020B, WINE_BUILTIN_SIG))
        self.assertGreaterEqual(pe_off, 0x60)
        self.assertEqual(set(_parse_imports(self.readobj, bp).keys()), {"advapi32.dll"})
        self.assertEqual(
            {o: n for o, n, _ in _parse_exports(self.readobj, bp)},
            {1: "ProcessPrng"},
        )

        # msimg32.dll
        ms = self.out_dir / "msimg32.dll"
        self.assertTrue(ms.is_file())
        self.assertLess(ms.stat().st_size, 8 * 1024)
        machine, opt_magic, pe_off, sig = _parse_pe_header(ms)
        self.assertEqual((machine, opt_magic, sig), (0x8664, 0x020B, WINE_BUILTIN_SIG))
        self.assertGreaterEqual(pe_off, 0x60)
        self.assertEqual(set(_parse_imports(self.readobj, ms).keys()), {"kernel32.dll"})
        ms_exp = {o: (n, t) for o, n, t in _parse_exports(self.readobj, ms)}
        self.assertEqual(ms_exp[1][0], "vSetDdrawflag")
        self.assertEqual(ms_exp[2], ("AlphaBlend", "gdi32.GdiAlphaBlend"))
        self.assertEqual(ms_exp[3][0], "DllInitialize")
        self.assertEqual(ms_exp[4], ("GradientFill", "gdi32.GdiGradientFill"))
        self.assertEqual(ms_exp[5], ("TransparentBlt", "gdi32.GdiTransparentBlt"))

        # avrt.dll
        av = self.out_dir / "avrt.dll"
        self.assertTrue(av.is_file())
        self.assertLess(av.stat().st_size, 16 * 1024)
        machine, opt_magic, pe_off, sig = _parse_pe_header(av)
        self.assertEqual((machine, opt_magic, sig), (0x8664, 0x020B, WINE_BUILTIN_SIG))
        self.assertGreaterEqual(pe_off, 0x60)
        self.assertEqual(set(_parse_imports(self.readobj, av).keys()), {"kernel32.dll"})
        self.assertEqual(
            {o: n for o, n, _ in _parse_exports(self.readobj, av)},
            {
                1: "AvQuerySystemResponsiveness",
                2: "AvRevertMmThreadCharacteristics",
                3: "AvRtCreateThreadOrderingGroup",
                4: "AvRtCreateThreadOrderingGroupExA",
                5: "AvRtCreateThreadOrderingGroupExW",
                6: "AvRtDeleteThreadOrderingGroup",
                7: "AvRtJoinThreadOrderingGroup",
                8: "AvRtLeaveThreadOrderingGroup",
                9: "AvRtWaitOnThreadOrderingGroup",
                10: "AvSetMmMaxThreadCharacteristicsA",
                11: "AvSetMmMaxThreadCharacteristicsW",
                12: "AvSetMmThreadCharacteristicsA",
                13: "AvSetMmThreadCharacteristicsW",
                14: "AvSetMmThreadPriority",
            },
        )

    def test_phase1a_core1_dlls(self) -> None:
        baseline_win = MAIN_REPO_ROOT / "dist/dolphin-proton-0.3.0/files/lib/wine/x86_64-windows"
        specs = {
            "atlthunk.dll": ({"kernel32.dll"}, 4),
            "nsi.dll": ({"kernel32.dll"}, 26),
            "dwmapi.dll": ({"kernel32.dll", "ntdll.dll", "user32.dll"}, 84),
            "powrprof.dll": ({"advapi32.dll", "kernel32.dll", "ntdll.dll"}, 34),
            "cryptbase.dll": ({"kernel32.dll", "ntdll.dll"}, 11),
        }
        for dll_name, (allowed_dlls, expected_count) in specs.items():
            with self.subTest(dll=dll_name):
                path = self.out_dir / dll_name
                self.assertTrue(path.is_file(), f"missing {dll_name}")
                self.assertLess(path.stat().st_size, 24 * 1024)
                machine, opt_magic, pe_off, sig = _parse_pe_header(path)
                self.assertEqual((machine, opt_magic, sig), (0x8664, 0x020B, WINE_BUILTIN_SIG))
                self.assertGreaterEqual(pe_off, 0x60)
                imports = _parse_imports(self.readobj, path)
                self.assertNotIn("ucrtbase.dll", imports)
                self.assertNotIn("msvcrt.dll", imports)
                self.assertTrue(set(imports.keys()).issubset(allowed_dlls), imports.keys())
                exports = _parse_exports(self.readobj, path)
                self.assertEqual(len(exports), expected_count)
                if (baseline_win / dll_name).is_file():
                    base_exps = _parse_exports(self.readobj, baseline_win / dll_name)
                    self.assertEqual(
                        [(o, n) for o, n, _ in exports],
                        [(o, n) for o, n, _ in base_exps],
                    )

    def test_phase1a_core2_dlls(self) -> None:
        baseline_win = MAIN_REPO_ROOT / "dist/dolphin-proton-0.3.0/files/lib/wine/x86_64-windows"
        specs = {
            "userenv.dll": ({"advapi32.dll", "kernel32.dll", "ntdll.dll"}, 23),
            "wtsapi32.dll": ({"advapi32.dll", "kernel32.dll", "ntdll.dll"}, 52),
            "hid.dll": ({"kernel32.dll"}, 44),
            "pdh.dll": ({"kernel32.dll"}, 163),
        }
        for dll_name, (allowed_dlls, expected_count) in specs.items():
            with self.subTest(dll=dll_name):
                path = self.out_dir / dll_name
                self.assertTrue(path.is_file(), f"missing {dll_name}")
                self.assertLess(path.stat().st_size, 32 * 1024)
                machine, opt_magic, pe_off, sig = _parse_pe_header(path)
                self.assertEqual((machine, opt_magic, sig), (0x8664, 0x020B, WINE_BUILTIN_SIG))
                self.assertGreaterEqual(pe_off, 0x60)
                imports = _parse_imports(self.readobj, path)
                self.assertNotIn("ucrtbase.dll", imports)
                self.assertNotIn("msvcrt.dll", imports)
                self.assertTrue(set(imports.keys()).issubset(allowed_dlls), imports.keys())
                exports = _parse_exports(self.readobj, path)
                self.assertEqual(len(exports), expected_count)
                if (baseline_win / dll_name).is_file():
                    base_exps = _parse_exports(self.readobj, baseline_win / dll_name)
                    self.assertEqual(
                        [(o, n) for o, n, _ in exports],
                        [(o, n) for o, n, _ in base_exps],
                    )

    def test_phase1c_quick_dlls(self) -> None:
        baseline_win = MAIN_REPO_ROOT / "dist/dolphin-proton-0.3.0/files/lib/wine/x86_64-windows"
        # Note: baseline wldap32.dll spans ordinals 10..333 (324 table slots):
        # 245 real named exports plus 79 empty RVA=0x0 ordinal gaps filtered by _parse_exports.
        specs = {
            "d2d1.dll": (set(), 12),
            "evr.dll": (set(), 28),
            "cryptui.dll": ({"kernel32.dll"}, 48),
            "wldap32.dll": (set(), 245),
            "mscms.dll": ({"kernel32.dll"}, 104),
            "dsound.dll": (set(), 14),
        }
        for dll_name, (allowed_dlls, expected_count) in specs.items():
            with self.subTest(dll=dll_name):
                path = self.out_dir / dll_name
                self.assertTrue(path.is_file(), f"missing {dll_name}")
                self.assertLess(path.stat().st_size, 24 * 1024)
                machine, opt_magic, pe_off, sig = _parse_pe_header(path)
                self.assertEqual((machine, opt_magic, sig), (0x8664, 0x020B, WINE_BUILTIN_SIG))
                self.assertGreaterEqual(pe_off, 0x60)
                imports = _parse_imports(self.readobj, path)
                self.assertNotIn("ucrtbase.dll", imports)
                self.assertNotIn("msvcrt.dll", imports)
                self.assertTrue(set(imports.keys()).issubset(allowed_dlls), imports.keys())
                exports = _parse_exports(self.readobj, path)
                self.assertEqual(len(exports), expected_count)
                base_exps = _parse_exports(self.readobj, baseline_win / dll_name)
                self.assertEqual(
                    [(o, n) for o, n, _ in exports],
                    [(o, n) for o, n, _ in base_exps],
                )

    def test_phase1b_core_dlls(self) -> None:
        baseline_win = MAIN_REPO_ROOT / "dist/dolphin-proton-0.3.0/files/lib/wine/x86_64-windows"
        # Note: baseline propsys.dll spans ordinals 3..422 (420 table slots):
        # 208 active exports (incl. 21 active NONAME) plus 212 empty RVA=0x0 ordinal gaps
        # filtered by _parse_exports.
        specs = {
            "bcrypt.dll": (
                {"advapi32.dll", "kernel32.dll", "ntdll.dll"},
                62,
                64 * 1024,
            ),
            "cfgmgr32.dll": (
                {"advapi32.dll", "kernel32.dll", "ntdll.dll", "sechost.dll"},
                276,
                64 * 1024,
            ),
            "propsys.dll": (
                {"kernel32.dll", "ntdll.dll", "ole32.dll", "oleaut32.dll"},
                208,
                64 * 1024,
            ),
            "iphlpapi.dll": (
                {"advapi32.dll", "dnsapi.dll", "kernel32.dll", "nsi.dll", "ntdll.dll", "ws2_32.dll"},
                181,
                96 * 1024,
            ),
            "winmm.dll": (
                {
                    "advapi32.dll",
                    "dinput8.dll",
                    "kernel32.dll",
                    "msacm32.dll",
                    "ntdll.dll",
                    "ole32.dll",
                    "user32.dll",
                },
                189,
                96 * 1024,
            ),
            "shlwapi.dll": (
                {
                    "advapi32.dll",
                    "gdi32.dll",
                    "kernel32.dll",
                    "kernelbase.dll",
                    "ole32.dll",
                    "oleaut32.dll",
                    "shcore.dll",
                    "shell32.dll",
                    "user32.dll",
                },
                851,
                96 * 1024,
            ),
        }
        for dll_name, (allowed_dlls, expected_count, max_size) in specs.items():
            with self.subTest(dll=dll_name):
                path = self.out_dir / dll_name
                self.assertTrue(path.is_file(), f"missing {dll_name}")
                self.assertLess(path.stat().st_size, max_size)
                machine, opt_magic, pe_off, sig = _parse_pe_header(path)
                self.assertEqual((machine, opt_magic, sig), (0x8664, 0x020B, WINE_BUILTIN_SIG))
                self.assertGreaterEqual(pe_off, 0x60)
                imports = _parse_imports(self.readobj, path)
                self.assertNotIn("ucrtbase.dll", imports)
                self.assertNotIn("msvcrt.dll", imports)
                self.assertTrue(set(imports.keys()).issubset(allowed_dlls), imports.keys())
                exports = _parse_exports(self.readobj, path)
                self.assertEqual(len(exports), expected_count)
                base_exps = _parse_exports(self.readobj, baseline_win / dll_name)
                self.assertEqual(
                    [(o, n) for o, n, _ in exports],
                    [(o, n) for o, n, _ in base_exps],
                )
                if dll_name == "shlwapi.dll":
                    # Preserve Wine's exact forwarder-vs-RVA split (217 PE forwarders,
                    # 634 executable code RVAs); turning `-import` entries into forwarder
                    # strings crashes Stella Sora with a null-execute page fault.
                    fwd_ords = {o for o, _, t in exports if not t.startswith("0x")}
                    base_fwd_ords = {o for o, _, t in base_exps if not t.startswith("0x")}
                    self.assertEqual(fwd_ords, base_fwd_ords)
                    self.assertEqual(len(fwd_ords), 217)
                    self.assertEqual(len(exports) - len(fwd_ords), 634)
                    export_cache: dict[str, tuple[set[str], set[int]]] = {}
                    for ord_num, exp_name, target in exports:
                        if target.startswith("0x"):
                            continue
                        tgt_dll, tgt_sym = target.split(".", 1)
                        tgt_key = tgt_dll.lower()
                        if tgt_key not in export_cache:
                            tgt_path = self.out_dir / f"{tgt_key}.dll"
                            if not tgt_path.is_file():
                                tgt_path = baseline_win / f"{tgt_key}.dll"
                            self.assertTrue(
                                tgt_path.is_file(),
                                f"shlwapi @{ord_num} {exp_name} forwards to missing DLL {tgt_key}.dll",
                            )
                            tgt_exps = _parse_exports(self.readobj, tgt_path)
                            export_cache[tgt_key] = (
                                {n for _, n, _ in tgt_exps if n},
                                {o for o, _, _ in tgt_exps},
                            )
                        tgt_names, tgt_ords = export_cache[tgt_key]
                        if tgt_sym.startswith("#"):
                            self.assertIn(
                                int(tgt_sym[1:]),
                                tgt_ords,
                                f"shlwapi @{ord_num} {exp_name} -> {target} missing ordinal",
                            )
                        else:
                            self.assertIn(
                                tgt_sym,
                                tgt_names,
                                f"shlwapi @{ord_num} {exp_name} -> {target} missing symbol",
                            )
                    for core_dll in ("kernelbase.dll", "shcore.dll"):
                        core_path = baseline_win / core_dll
                        core_imports = _parse_imports(self.readobj, core_path)
                        self.assertNotIn(
                            "shlwapi.dll",
                            core_imports,
                            f"{core_dll} statically imports shlwapi.dll (cycle)",
                        )
                        core_exports = _parse_exports(self.readobj, core_path)
                        back_fwds = [
                            (o, n, t)
                            for o, n, t in core_exports
                            if not t.startswith("0x") and t.lower().startswith("shlwapi.")
                        ]
                        self.assertEqual(
                            back_fwds,
                            [],
                            f"{core_dll} forwards back to shlwapi.dll: {back_fwds}",
                        )

    def test_builtin_signature_and_exports_survive_llvm_strip(self) -> None:
        strip_bin = _find_llvm_tool("llvm-strip")
        if not strip_bin:
            self.skipTest("llvm-strip not found")
        with tempfile.TemporaryDirectory(prefix="test-rust-pe-strip-") as tmp:
            for name, expected_count in (
                ("msxml3.dll", 4),
                ("msxml6.dll", 4),
                ("oledb32.dll", 4),
                ("msdaps.dll", 4),
                ("msisip.dll", 8),
                ("mfh264enc.dll", 4),
                ("l3codecx.ax", 3),
                ("version.dll", 16),
                ("xinput9_1_0.dll", 4),
                ("xinput1_3.dll", 8),
                ("xinput1_4.dll", 9),
                ("xinputuap.dll", 7),
                ("mfwmaaec.dll", 4),
                ("wmvdecod.dll", 4),
                ("wmadmod.dll", 4),
                ("mfasfsrcsnk.dll", 3),
                ("avicap32.dll", 4),
                ("difxapi.dll", 12),
                ("sensapi.dll", 3),
                ("wevtsvc.dll", 1),
                ("icmp.dll", 8),
                ("normaliz.dll", 5),
                ("security.dll", 36),
                ("sfc.dll", 16),
                ("wmi.dll", 45),
                ("usp10.dll", 44),
                ("lz32.dll", 12),
                ("shfolder.dll", 2),
                ("iprop.dll", 8),
                ("psapi.dll", 27),
                ("audioses.dll", 0),
                ("mferror.dll", 0),
                ("bcryptprimitives.dll", 1),
                ("msimg32.dll", 5),
                ("avrt.dll", 14),
                ("atlthunk.dll", 4),
                ("nsi.dll", 26),
                ("dwmapi.dll", 84),
                ("powrprof.dll", 34),
                ("cryptbase.dll", 11),
                ("userenv.dll", 23),
                ("wtsapi32.dll", 52),
                ("hid.dll", 44),
                ("pdh.dll", 163),
                ("opengl32.dll", 361),
                ("wined3d.dll", 371),
                ("d2d1.dll", 12),
                ("evr.dll", 28),
                ("cryptui.dll", 48),
                ("wldap32.dll", 245),
                ("mscms.dll", 104),
                ("dsound.dll", 14),
                ("cfgmgr32.dll", 276),
                ("propsys.dll", 208),
                ("bcrypt.dll", 62),
                ("iphlpapi.dll", 181),
                ("winmm.dll", 189),
                ("shlwapi.dll", 851),
            ):
                copy_path = Path(tmp) / name
                shutil.copy2(self.out_dir / name, copy_path)
                subprocess.run([strip_bin, "--strip-unneeded", str(copy_path)], check=True)
                _machine, _opt_magic, pe_off, sig = _parse_pe_header(copy_path)
                self.assertGreaterEqual(pe_off, 0x60)
                self.assertEqual(sig, WINE_BUILTIN_SIG)
                self.assertEqual(len(_parse_exports(self.readobj, copy_path)), expected_count)


if __name__ == "__main__":
    unittest.main()
