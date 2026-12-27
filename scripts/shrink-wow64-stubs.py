#!/usr/bin/env python3
"""Replace Micro-WoW64 i386-windows/ with 32 minimal export-exact PE32 stubs.

Verified by kernel inotify trace and 3-minute live Wuthering Waves (AkiWorld_WP)
combat testing against AntiCheatExpert (ACE). Zero external toolchain required.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import struct
import sys
import zlib

SEED_MAGIC = b"DPFXSEED\x01"
WINE_BUILTIN_SIG = b"Wine builtin DLL\x00".ljust(32, b"\x00")

# Exact 32 DLLs opened and read as data by 64-bit ACE during WuWa gameplay.
ACE_WOW64_STUBS: frozenset[str] = frozenset(
    {
        "advapi32.dll",
        "cfgmgr32.dll",
        "combase.dll",
        "comctl32.dll",
        "comdlg32.dll",
        "coml2.dll",
        "difxapi.dll",
        "gdi32.dll",
        "gdiplus.dll",
        "imagehlp.dll",
        "imm32.dll",
        "kernel32.dll",
        "kernelbase.dll",
        "msctf.dll",
        "msvcrt.dll",
        "normaliz.dll",
        "nsi.dll",
        "ntdll.dll",
        "ole32.dll",
        "oleaut32.dll",
        "psapi.dll",
        "rpcrt4.dll",
        "sechost.dll",
        "setupapi.dll",
        "shcore.dll",
        "shell32.dll",
        "shlwapi.dll",
        "ucrtbase.dll",
        "user32.dll",
        "win32u.dll",
        "wldap32.dll",
        "ws2_32.dll",
    }
)


def _align_up(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


def _rva_to_off(sections: list[tuple[int, int, int, int]], rva: int) -> int:
    for va, vsize, raw_size, raw_ptr in sections:
        span = max(vsize, raw_size)
        if va <= rva < va + span:
            off = raw_ptr + (rva - va)
            if off < raw_ptr + raw_size:
                return off
            raise ValueError(f"RVA 0x{rva:x} falls in zero-filled section tail")
    raise ValueError(f"Unmapped RVA 0x{rva:x}")


def _read_cstr(data: bytes, off: int) -> str:
    end = data.find(b"\x00", off)
    if end < 0:
        raise ValueError(f"Unterminated C string at offset 0x{off:x}")
    return data[off:end].decode("ascii")


def parse_pe32_exports(data: bytes) -> dict[str, object]:
    """Parse IMAGE_EXPORT_DIRECTORY from a PE32 (i386) image."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError("Not a valid MZ/PE32 image")

    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise ValueError("Missing PE signature")

    machine, num_sections, _, _, _, opt_size, _ = struct.unpack_from(
        "<HHIIIHH", data, pe_off + 4
    )
    if machine != 0x014C:
        raise ValueError(f"Expected PE32 machine 0x014C, got 0x{machine:04X}")

    opt_off = pe_off + 24
    if opt_off + opt_size > len(data) or opt_size < 96:
        raise ValueError("Truncated PE32 optional header")

    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic != 0x010B:
        raise ValueError(f"Expected PE32 optional header magic 0x010B, got 0x{magic:04X}")

    num_rva_and_sizes = struct.unpack_from("<I", data, opt_off + 92)[0]
    exp_rva, exp_sz = (0, 0)
    if num_rva_and_sizes >= 1 and opt_size >= 104:
        exp_rva, exp_sz = struct.unpack_from("<II", data, opt_off + 96)

    sec_off = opt_off + opt_size
    if sec_off + num_sections * 40 > len(data):
        raise ValueError("Truncated PE32 section table")

    sections: list[tuple[int, int, int, int]] = []
    for i in range(num_sections):
        vsize, va, raw_size, raw_ptr = struct.unpack_from(
            "<IIII", data, sec_off + i * 40 + 8
        )
        sections.append((va, vsize, raw_size, raw_ptr))

    if exp_rva == 0 or exp_sz == 0:
        return {"dll_name": "", "base": 1, "eat": [], "named": []}

    eoff = _rva_to_off(sections, exp_rva)
    if eoff + 40 > len(data):
        raise ValueError("Truncated IMAGE_EXPORT_DIRECTORY")

    _, _, _, _, name_rva, base, nfuncs, nnames, eat_rva, npt_rva, ot_rva = (
        struct.unpack_from("<IIHHIIIIIII", data, eoff)
    )
    dll_name = _read_cstr(data, _rva_to_off(sections, name_rva)) if name_rva else ""

    eat: list[tuple[str, str | None] | None] = []
    if nfuncs:
        eat_off = _rva_to_off(sections, eat_rva)
        for i in range(nfuncs):
            rva = struct.unpack_from("<I", data, eat_off + i * 4)[0]
            if rva == 0:
                eat.append(None)
            elif exp_rva <= rva < exp_rva + exp_sz:
                fwd = _read_cstr(data, _rva_to_off(sections, rva))
                eat.append(("fwd", fwd))
            else:
                eat.append(("fn", None))

    named: list[tuple[str, int]] = []
    if nnames:
        npt_off = _rva_to_off(sections, npt_rva)
        ot_off = _rva_to_off(sections, ot_rva)
        for i in range(nnames):
            str_rva = struct.unpack_from("<I", data, npt_off + i * 4)[0]
            ord_idx = struct.unpack_from("<H", data, ot_off + i * 2)[0]
            if ord_idx >= nfuncs:
                raise ValueError(
                    f"Export ordinal index {ord_idx} out of range (nfuncs={nfuncs})"
                )
            named.append((_read_cstr(data, _rva_to_off(sections, str_rva)), ord_idx))

    return {"dll_name": dll_name, "base": base, "eat": eat, "named": named}


def build_pe32_stub(export_info: dict[str, object]) -> bytes:
    """Emit a deterministic, export-exact minimal PE32 DLL with Wine builtin signature."""
    dll_name = str(export_info["dll_name"])
    base = int(export_info["base"])
    eat: list[tuple[str, str | None] | None] = list(export_info["eat"])  # type: ignore[arg-type]
    named: list[tuple[str, int]] = sorted(
        list(export_info["named"]),  # type: ignore[arg-type]
        key=lambda item: item[0].encode("ascii"),
    )

    nfuncs = len(eat)
    nnames = len(named)
    has_export_dir = bool(nfuncs or dll_name)

    text_rva = 0x1000
    text_raw_ptr = 0x200
    text_raw_size = 0x200
    # DllMain@12: mov eax, 1; ret 12 (0x1000)
    # padding: int3 x8 (0x1008)
    # stub_zero: xor eax, eax; ret (0x1010)
    text_code = b"\xb8\x01\x00\x00\x00\xc2\x0c\x00" + (b"\xcc" * 8) + b"\x31\xc0\xc3"
    stub_zero_rva = text_rva + 0x10
    text_section = text_code.ljust(text_raw_size, b"\x00")

    edata_rva = 0x2000
    edata_raw_ptr = 0x400

    if has_export_dir:
        eat_off = 0x28
        npt_off = eat_off + nfuncs * 4
        ot_off = npt_off + nnames * 4
        str_buf = bytearray()

        def add_str(value: str) -> int:
            off = ot_off + nnames * 2 + len(str_buf)
            str_buf.extend(value.encode("ascii") + b"\x00")
            return off

        dll_name_off = add_str(dll_name)
        name_offs = [add_str(exp_name) for exp_name, _ in named]

        fwd_str_offs: dict[str, int] = {}
        eat_entries: list[int] = []
        for entry in eat:
            if entry is None:
                eat_entries.append(0)
            elif entry[0] == "fn":
                eat_entries.append(stub_zero_rva)
            elif entry[0] == "fwd":
                target = entry[1]
                assert target is not None
                if target not in fwd_str_offs:
                    fwd_str_offs[target] = add_str(target)
                eat_entries.append(edata_rva + fwd_str_offs[target])
            else:
                raise ValueError(f"Unknown EAT entry kind: {entry!r}")

        eat_rva = (edata_rva + eat_off) if nfuncs else 0
        npt_rva = (edata_rva + npt_off) if nnames else 0
        ot_rva = (edata_rva + ot_off) if nnames else 0

        edata = bytearray()
        edata.extend(
            struct.pack(
                "<IIHHIIIIIII",
                0,  # Characteristics
                0,  # TimeDateStamp
                0,  # MajorVersion
                0,  # MinorVersion
                edata_rva + dll_name_off,
                base,
                nfuncs,
                nnames,
                eat_rva,
                npt_rva,
                ot_rva,
            )
        )
        for val in eat_entries:
            edata.extend(struct.pack("<I", val))
        for off in name_offs:
            edata.extend(struct.pack("<I", edata_rva + off))
        for _, ord_idx in named:
            edata.extend(struct.pack("<H", ord_idx))
        edata.extend(str_buf)
        edata_vsize = len(edata)
        data_dir_0 = (edata_rva, edata_vsize)
    else:
        edata = bytearray(0x28)
        edata_vsize = len(edata)
        data_dir_0 = (0, 0)

    edata_raw_size = _align_up(max(edata_vsize, 1), 0x200)
    edata_section = bytes(edata).ljust(edata_raw_size, b"\x00")
    size_of_image = _align_up(edata_rva + edata_vsize, 0x1000)

    # DOS header (0x00..0x80)
    dos_header = bytearray(0x80)
    dos_header[0:2] = b"MZ"
    struct.pack_into("<I", dos_header, 0x3C, 0x80)
    dos_header[0x40:0x60] = WINE_BUILTIN_SIG

    # PE signature + COFF header (0x80..0x98)
    coff_header = b"PE\x00\x00" + struct.pack(
        "<HHIIIHH",
        0x014C,  # Machine: i386
        2,  # NumberOfSections
        0,  # TimeDateStamp
        0,  # PointerToSymbolTable
        0,  # NumberOfSymbols
        0xE0,  # SizeOfOptionalHeader
        0x2102,  # Characteristics: EXECUTABLE_IMAGE | 32BIT_MACHINE | DLL
    )

    # PE32 Optional Header (0x98..0x178, 224 bytes)
    opt_header = bytearray()
    opt_header.extend(
        struct.pack(
            "<HBBIIIIII",
            0x010B,  # Magic: PE32
            14,  # MajorLinkerVersion
            0,  # MinorLinkerVersion
            text_raw_size,  # SizeOfCode
            edata_raw_size,  # SizeOfInitializedData
            0,  # SizeOfUninitializedData
            text_rva,  # AddressOfEntryPoint (DllMain@12)
            text_rva,  # BaseOfCode
            edata_rva,  # BaseOfData
        )
    )
    opt_header.extend(
        struct.pack(
            "<IIIHHHHHHIIIIHHIIIIII",
            0x10000000,  # ImageBase
            0x1000,  # SectionAlignment
            0x200,  # FileAlignment
            6,  # MajorOperatingSystemVersion
            0,  # MinorOperatingSystemVersion
            0,  # MajorImageVersion
            0,  # MinorImageVersion
            6,  # MajorSubsystemVersion
            0,  # MinorSubsystemVersion
            0,  # Win32VersionValue
            size_of_image,
            0x200,  # SizeOfHeaders
            0,  # CheckSum
            3,  # Subsystem: WINDOWS_CUI
            0x0100,  # DllCharacteristics: NX_COMPAT
            0x100000,  # SizeOfStackReserve
            0x1000,  # SizeOfStackCommit
            0x100000,  # SizeOfHeapReserve
            0x1000,  # SizeOfHeapCommit
            0,  # LoaderFlags
            16,  # NumberOfRvaAndSizes
        )
    )
    opt_header.extend(struct.pack("<II", data_dir_0[0], data_dir_0[1]))
    opt_header.extend(b"\x00" * (15 * 8))
    assert len(opt_header) == 0xE0

    # Section table (0x178..0x1C8)
    sec_text = struct.pack(
        "<8sIIIIIIHHI",
        b".text",
        len(text_code),
        text_rva,
        text_raw_size,
        text_raw_ptr,
        0,
        0,
        0,
        0,
        0x60000020,  # CNT_CODE | MEM_EXECUTE | MEM_READ
    )
    sec_edata = struct.pack(
        "<8sIIIIIIHHI",
        b".edata",
        edata_vsize,
        edata_rva,
        edata_raw_size,
        edata_raw_ptr,
        0,
        0,
        0,
        0,
        0x40000040,  # CNT_INITIALIZED_DATA | MEM_READ
    )

    headers = (bytes(dos_header) + coff_header + bytes(opt_header) + sec_text + sec_edata).ljust(
        0x200, b"\x00"
    )
    return headers + text_section + edata_section


def filter_prefix_seed(
    seed_path: Path,
    kept_i386_lower: frozenset[str] | set[str],
) -> dict[str, int]:
    """Drop removed i386 copy entries from seed.bin.zlib in-place (atomic replace)."""
    if not seed_path.is_file():
        raise FileNotFoundError(f"Prefix seed not found: {seed_path}")

    compressed_before = seed_path.read_bytes()
    payload = zlib.decompress(compressed_before)
    if not payload.startswith(SEED_MAGIC) or len(payload) < len(SEED_MAGIC) + 4:
        raise ValueError(f"Invalid prefix seed header in {seed_path}")

    hdr_end = len(SEED_MAGIC) + 4
    manifest_len = struct.unpack_from("<I", payload, len(SEED_MAGIC))[0]
    manifest_end = hdr_end + manifest_len
    if manifest_end > len(payload):
        raise ValueError(f"Truncated prefix seed manifest in {seed_path}")

    manifest = json.loads(payload[hdr_end:manifest_end].decode("utf-8"))
    file_blobs = payload[manifest_end:]

    kept_copies: list[object] = []
    dropped_i386 = 0
    for item in manifest.get("copies", []):
        if (
            isinstance(item, list)
            and len(item) >= 3
            and item[1] == "i386"
            and str(item[2]).lower() not in kept_i386_lower
        ):
            dropped_i386 += 1
            continue
        kept_copies.append(item)

    manifest["copies"] = kept_copies
    manifest_bytes = json.dumps(manifest, separators=(",", ":")).encode("utf-8")
    new_payload = (
        SEED_MAGIC + struct.pack("<I", len(manifest_bytes)) + manifest_bytes + file_blobs
    )
    compressed_after = zlib.compress(new_payload, level=9)

    tmp_path = seed_path.with_name(f".{seed_path.name}.tmp-{os.getpid()}")
    tmp_path.write_bytes(compressed_after)
    os.replace(tmp_path, seed_path)

    return {
        "kept_copies": len(kept_copies),
        "dropped_i386": dropped_i386,
        "before_bytes": len(compressed_before),
        "after_bytes": len(compressed_after),
    }


def _validate_and_collect(
    i386_dir: Path,
    keep_stubs: frozenset[str],
) -> tuple[list[Path], dict[str, Path]]:
    entries = sorted(i386_dir.iterdir(), key=lambda p: p.name.lower())
    keep_lower = {name.lower() for name in keep_stubs}
    matches: dict[str, list[Path]] = {name: [] for name in keep_lower}
    for entry in entries:
        lower = entry.name.lower()
        if lower in matches:
            matches[lower].append(entry)

    missing: list[str] = []
    duplicates: list[str] = []
    resolved: dict[str, Path] = {}
    for name in sorted(keep_lower):
        found = matches[name]
        real_files = [p for p in found if p.is_file() and not p.is_symlink()]
        if not real_files:
            missing.append(name)
        elif len(found) > 1:
            duplicates.append(f"{name} ({', '.join(p.name for p in found)})")
        else:
            resolved[name] = real_files[0]

    if missing:
        raise FileNotFoundError(
            f"Missing {len(missing)} required ACE WoW64 DLL(s) in {i386_dir}: "
            + ", ".join(missing)
        )
    if duplicates:
        raise ValueError(
            f"Duplicate case-variant ACE WoW64 entries in {i386_dir}: "
            + "; ".join(duplicates)
        )
    return entries, resolved


def shrink_wow64_dir(
    i386_dir: Path,
    keep_stubs: frozenset[str] = ACE_WOW64_STUBS,
    seed_path: Path | None = None,
    dry_run: bool = False,
) -> dict[str, int]:
    """Replace kept ACE DLLs with minimal export-exact PE32 stubs and delete the rest."""
    if not i386_dir.is_dir():
        raise FileNotFoundError(f"i386-windows directory not found: {i386_dir}")
    if seed_path is not None and not seed_path.is_file():
        raise FileNotFoundError(f"Prefix seed not found: {seed_path}")

    keep_lower = {name.lower() for name in keep_stubs}
    entries, resolved = _validate_and_collect(i386_dir, keep_stubs)

    # Parse and synthesize all stubs in memory before mutating disk.
    built_stubs: dict[Path, bytes] = {}
    before_bytes = 0
    after_bytes = 0
    for name in sorted(keep_lower):
        target = resolved[name]
        raw = target.read_bytes()
        before_bytes += len(raw)
        stub = build_pe32_stub(parse_pe32_exports(raw))
        built_stubs[target] = stub
        after_bytes += len(stub)

    to_remove: list[Path] = []
    for entry in entries:
        if entry.name.lower() not in keep_lower:
            to_remove.append(entry)
            if not entry.is_symlink() and entry.is_file():
                before_bytes += entry.stat().st_size

    dropped_seed_i386 = 0
    if not dry_run:
        for target, stub in built_stubs.items():
            tmp = target.with_name(f".{target.name}.tmp-{os.getpid()}")
            tmp.write_bytes(stub)
            os.replace(tmp, target)

        for entry in to_remove:
            if entry.is_dir() and not entry.is_symlink():
                shutil.rmtree(entry)
            else:
                entry.unlink()

        if seed_path is not None:
            seed_stats = filter_prefix_seed(seed_path, keep_lower)
            dropped_seed_i386 = seed_stats["dropped_i386"]

    return {
        "stubbed": len(built_stubs),
        "removed": len(to_remove),
        "before_bytes": before_bytes,
        "after_bytes": after_bytes,
        "dropped_seed_i386": dropped_seed_i386,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Replace Micro-WoW64 i386-windows/ with 32 minimal export-exact PE32 stubs."
    )
    parser.add_argument("i386_dir", type=Path, help="Path to files/lib/wine/i386-windows")
    parser.add_argument(
        "--seed",
        type=Path,
        default=None,
        help="Optional path to seed.bin.zlib to prune removed i386 copy entries",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate and report sizes without modifying files",
    )
    args = parser.parse_args(argv)

    stats = shrink_wow64_dir(args.i386_dir, seed_path=args.seed, dry_run=args.dry_run)
    action = "would remove" if args.dry_run else "removed"
    seed_msg = (
        f", dropped_seed_i386={stats['dropped_seed_i386']}"
        if args.seed is not None and not args.dry_run
        else ""
    )
    print(
        f"[wow64-stubs] stubbed {stats['stubbed']} PE32 DLLs "
        f"({stats['before_bytes']} B -> {stats['after_bytes']} B), "
        f"{action} {stats['removed']} files{seed_msg}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
