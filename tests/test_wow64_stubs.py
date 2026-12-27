"""Unit tests for pure-Python PE32 export-exact WoW64 stub generator."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest
import zlib

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_script(module_name: str, filename: str):
    path = REPO_ROOT / "scripts" / filename
    spec = importlib.util.spec_from_file_location(module_name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _find_readobj() -> str | None:
    found = shutil.which("llvm-readobj")
    if found:
        return found
    for root in (REPO_ROOT, REPO_ROOT.parent.parent):
        cand = root / "build/toolchains/llvm-mingw/bin/llvm-readobj"
        if cand.is_file():
            return str(cand)
    return None


def _parse_readobj_exports(readobj_bin: str, path: Path) -> set[tuple[int, str, str]]:
    res = subprocess.run(
        [readobj_bin, "--coff-exports", str(path)],
        capture_output=True,
        text=True,
        check=True,
    )
    exports: set[tuple[int, str, str]] = set()
    in_export = False
    ordinal = -1
    name = ""
    fwd = ""
    for line in res.stdout.splitlines():
        s = line.strip()
        if s == "Export {":
            in_export = True
            ordinal = -1
            name = ""
            fwd = ""
        elif s == "}" and in_export:
            exports.add((ordinal, name, fwd))
            in_export = False
        elif in_export:
            if s.startswith("Ordinal:"):
                ordinal = int(s.split(":", 1)[1].strip())
            elif s.startswith("Name:"):
                name = s.split(":", 1)[1].strip()
            elif s.startswith("ForwardedTo:"):
                fwd = s.split(":", 1)[1].strip()
    return exports


def _make_seed(seed_path: Path, copies: list[list[str]], blob: bytes = b"REGDATA") -> None:
    manifest = {
        "schema_version": 1,
        "dirs": ["drive_c/windows/syswow64"],
        "symlinks": [["dosdevices/c:", "../drive_c"]],
        "copies": copies,
        "files": [{"path": "system.reg", "len": len(blob), "template": True}],
    }
    manifest_bytes = json.dumps(manifest, separators=(",", ":")).encode("utf-8")
    payload = b"DPFXSEED\x01" + struct.pack("<I", len(manifest_bytes)) + manifest_bytes + blob
    seed_path.write_bytes(zlib.compress(payload, level=9))


def _read_seed(seed_path: Path) -> tuple[dict[str, object], bytes]:
    payload = zlib.decompress(seed_path.read_bytes())
    assert payload.startswith(b"DPFXSEED\x01")
    mlen = struct.unpack_from("<I", payload, 9)[0]
    manifest = json.loads(payload[13 : 13 + mlen].decode("utf-8"))
    return manifest, payload[13 + mlen :]


class Wow64StubsTests(unittest.TestCase):
    def test_ace_allowlist_has_exact_32_subset_of_micro_wow64(self) -> None:
        stubs = _load_script("shrink_wow64_stubs", "shrink-wow64-stubs.py")
        wow64 = _load_script("prune_wow64", "prune-wow64.py")
        self.assertEqual(len(stubs.ACE_WOW64_STUBS), 32)
        self.assertTrue(stubs.ACE_WOW64_STUBS.issubset(wow64.WOW64_ALLOWLIST))

    def test_synthetic_pe32_roundtrip_idempotent_and_readobj(self) -> None:
        stubs = _load_script("shrink_wow64_stubs", "shrink-wow64-stubs.py")
        export_info = {
            "dll_name": "TESTMOD.dll",
            "base": 10,
            "eat": [
                ("fn", None),  # ord 10 (named: ZetaFunc)
                None,  # ord 11 (gap)
                ("fn", None),  # ord 12 (ordinal-only)
                ("fwd", "NTDLL.RtlAllocateHeap"),  # ord 13 (named: AlphaFwd)
                ("fwd", "NTDLL.RtlAllocateHeap"),  # ord 14 (dedup fwd, named: BetaFwd)
            ],
            "named": [
                ("ZetaFunc", 0),
                ("BetaFwd", 4),
                ("AlphaFwd", 3),
            ],
        }
        pe1 = stubs.build_pe32_stub(export_info)
        self.assertEqual(pe1[:2], b"MZ")
        self.assertEqual(struct.unpack_from("<I", pe1, 0x3C)[0], 0x80)
        self.assertEqual(pe1[0x40:0x60], b"Wine builtin DLL\x00".ljust(32, b"\x00"))
        self.assertEqual(pe1[0x80:0x84], b"PE\x00\x00")
        self.assertEqual(struct.unpack_from("<H", pe1, 0x84)[0], 0x014C)
        self.assertEqual(struct.unpack_from("<H", pe1, 0x98)[0], 0x010B)

        parsed = stubs.parse_pe32_exports(pe1)
        self.assertEqual(parsed["dll_name"], "TESTMOD.dll")
        self.assertEqual(parsed["base"], 10)
        self.assertEqual(parsed["eat"], export_info["eat"])
        self.assertEqual(
            parsed["named"],
            [("AlphaFwd", 3), ("BetaFwd", 4), ("ZetaFunc", 0)],
        )

        # Second build must be byte-for-byte identical.
        pe2 = stubs.build_pe32_stub(parsed)
        self.assertEqual(pe1, pe2)

        readobj = _find_readobj()
        if readobj:
            with tempfile.TemporaryDirectory() as td:
                dll_path = Path(td) / "testmod.dll"
                dll_path.write_bytes(pe1)
                hdr = subprocess.run(
                    [readobj, "--file-headers", str(dll_path)],
                    capture_output=True,
                    text=True,
                    check=True,
                ).stdout
                self.assertIn("IMAGE_FILE_MACHINE_I386", hdr)
                self.assertIn("Format: COFF-i386", hdr)
                self.assertIn("Magic: 0x10B", hdr)

                exports = _parse_readobj_exports(readobj, dll_path)
                self.assertEqual(
                    exports,
                    {
                        (10, "ZetaFunc", ""),
                        (11, "", ""),
                        (12, "", ""),
                        (13, "AlphaFwd", "NTDLL.RtlAllocateHeap"),
                        (14, "BetaFwd", "NTDLL.RtlAllocateHeap"),
                    },
                )

    def test_empty_export_stub_roundtrip(self) -> None:
        stubs = _load_script("shrink_wow64_stubs", "shrink-wow64-stubs.py")
        pe = stubs.build_pe32_stub({"dll_name": "", "base": 1, "eat": [], "named": []})
        parsed = stubs.parse_pe32_exports(pe)
        self.assertEqual(parsed, {"dll_name": "", "base": 1, "eat": [], "named": []})

    def test_pe_strip_preserves_stub_exports_and_wine_signature(self) -> None:
        stubs = _load_script("shrink_wow64_stubs", "shrink-wow64-stubs.py")
        pe = stubs.build_pe32_stub(
            {
                "dll_name": "kernel32.dll",
                "base": 1,
                "eat": [("fn", None), ("fwd", "NTDLL.RtlGetLastWin32Error")],
                "named": [("GetLastError", 1), ("FakeFn", 0)],
            }
        )
        strip_tools = [
            tool for tool in ("x86_64-w64-mingw32-strip", "llvm-strip") if shutil.which(tool)
        ]
        if not strip_tools:
            self.skipTest("No PE strip tool available")

        with tempfile.TemporaryDirectory() as td:
            for tool in strip_tools:
                dll_path = Path(td) / f"{tool}.dll"
                dll_path.write_bytes(pe)
                subprocess.run([tool, "--strip-unneeded", str(dll_path)], check=True)
                stripped = dll_path.read_bytes()
                self.assertEqual(stripped[0x40:0x60], b"Wine builtin DLL\x00".ljust(32, b"\x00"))
                parsed = stubs.parse_pe32_exports(stripped)
                self.assertEqual(parsed["dll_name"], "kernel32.dll")
                self.assertEqual(parsed["named"], [("FakeFn", 0), ("GetLastError", 1)])
                self.assertEqual(parsed["eat"], [("fn", None), ("fwd", "NTDLL.RtlGetLastWin32Error")])

    def test_shrink_wow64_dir_and_seed_filtering(self) -> None:
        stubs = _load_script("shrink_wow64_stubs", "shrink-wow64-stubs.py")
        wow64 = _load_script("prune_wow64", "prune-wow64.py")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            i386_dir = root / "i386-windows"
            i386_dir.mkdir()
            for name in wow64.WOW64_ALLOWLIST:
                fn_name = "KERNEL32.DLL" if name == "kernel32.dll" else name
                raw = stubs.build_pe32_stub(
                    {
                        "dll_name": fn_name,
                        "base": 1,
                        "eat": [("fn", None)],
                        "named": [("DummyExport", 0)],
                    }
                )
                (i386_dir / fn_name).write_bytes(raw)

            seed_path = root / "seed.bin.zlib"
            _make_seed(
                seed_path,
                copies=[
                    ["drive_c/windows/system32/ntdll.dll", "x64", "ntdll.dll"],
                    ["drive_c/windows/system32/c_1252.nls", "nls", "c_1252.nls"],
                    ["drive_c/windows/syswow64/ntdll.dll", "i386", "ntdll.dll"],
                    ["drive_c/windows/syswow64/windowscodecs.dll", "i386", "windowscodecs.dll"],
                    ["drive_c/windows/syswow64/rundll32.exe", "i386", "rundll32.exe"],
                ],
                blob=b"CUSTOM_REG_PAYLOAD",
            )

            stats = stubs.shrink_wow64_dir(i386_dir, seed_path=seed_path)
            self.assertEqual(stats["stubbed"], 32)
            self.assertEqual(stats["removed"], 36)
            self.assertEqual(stats["dropped_seed_i386"], 2)
            remaining = {p.name.lower() for p in i386_dir.iterdir()}
            self.assertEqual(remaining, set(stubs.ACE_WOW64_STUBS))
            self.assertTrue((i386_dir / "KERNEL32.DLL").is_file())
            self.assertFalse((i386_dir / "windowscodecs.dll").exists())
            self.assertFalse((i386_dir / "rundll32.exe").exists())

            manifest, blob = _read_seed(seed_path)
            self.assertEqual(blob, b"CUSTOM_REG_PAYLOAD")
            self.assertEqual(manifest["dirs"], ["drive_c/windows/syswow64"])
            self.assertEqual(manifest["symlinks"], [["dosdevices/c:", "../drive_c"]])
            self.assertEqual(
                manifest["copies"],
                [
                    ["drive_c/windows/system32/ntdll.dll", "x64", "ntdll.dll"],
                    ["drive_c/windows/system32/c_1252.nls", "nls", "c_1252.nls"],
                    ["drive_c/windows/syswow64/ntdll.dll", "i386", "ntdll.dll"],
                ],
            )

    def test_shrink_fails_fast_before_mutation(self) -> None:
        stubs = _load_script("shrink_wow64_stubs", "shrink-wow64-stubs.py")
        with tempfile.TemporaryDirectory() as td:
            i386_dir = Path(td) / "i386-windows"
            i386_dir.mkdir()
            for name in stubs.ACE_WOW64_STUBS:
                if name == "ntdll.dll":
                    (i386_dir / name).write_bytes(b"NOT_A_PE")
                else:
                    (i386_dir / name).write_bytes(
                        stubs.build_pe32_stub(
                            {"dll_name": name, "base": 1, "eat": [], "named": []}
                        )
                    )
            extra = i386_dir / "windowscodecs.dll"
            extra.write_bytes(b"KEEP_ON_ERROR")
            with self.assertRaises(ValueError):
                stubs.shrink_wow64_dir(i386_dir)
            self.assertTrue(extra.is_file())

    def test_real_wine_32_dlls_exact_exports_if_present(self) -> None:
        stubs = _load_script("shrink_wow64_stubs", "shrink-wow64-stubs.py")
        readobj = _find_readobj()
        if not readobj:
            self.skipTest("llvm-readobj not found")

        candidates = [
            REPO_ROOT / "dist/dolphin-proton-0.3.0/files/lib/wine/i386-windows",
            REPO_ROOT.parent.parent / "dist/dolphin-proton-0.3.0/files/lib/wine/i386-windows",
        ]
        src_dir = next(
            (
                c
                for c in candidates
                if c.is_dir()
                and (c / "ntdll.dll").is_file()
                and (c / "ntdll.dll").stat().st_size > 100_000
            ),
            None,
        )
        if src_dir is None:
            self.skipTest("Prebuilt real Wine i386-windows/ not present")

        with tempfile.TemporaryDirectory() as td:
            work_dir = Path(td) / "i386-windows"
            shutil.copytree(src_dir, work_dir)
            stats = stubs.shrink_wow64_dir(work_dir)
            self.assertEqual(stats["stubbed"], 32)
            self.assertLess(stats["after_bytes"], 700 * 1024)
            for name in sorted(stubs.ACE_WOW64_STUBS):
                orig_exports = _parse_readobj_exports(readobj, src_dir / name)
                stub_exports = _parse_readobj_exports(readobj, work_dir / name)
                self.assertEqual(orig_exports, stub_exports, f"Export mismatch in {name}")


if __name__ == "__main__":
    unittest.main()
