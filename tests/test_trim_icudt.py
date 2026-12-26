"""Unit tests for scripts/trim-icudt.py."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest
import zipfile

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "scripts" / "trim-icudt.py"

SPEC = importlib.util.spec_from_file_location("trim_icudt", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
trim_icudt = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(trim_icudt)


def make_synthetic_header() -> bytes:
    """Build a valid 144-byte UData CmnD header matching icudt68l layout."""
    hdr = bytearray(144)
    struct.pack_into("<HBB", hdr, 0, 144, 0xDA, 0x27)
    struct.pack_into("<HHBBB", hdr, 4, 20, 0, 0, 0, 2)
    hdr[12:16] = b"CmnD"
    return bytes(hdr)


def make_synthetic_pe(rdata: bytes) -> bytes:
    """Build a minimal PE32+ image containing a single `.rdata` section."""
    pe_off = 0x80
    opt_header_size = 0xF0
    sec_table_off = pe_off + 24 + opt_header_size
    rptr = 0x400
    rsize = (len(rdata) + 0x1FF) & ~0x1FF
    buf = bytearray(rptr + rsize)
    buf[:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, pe_off)
    buf[pe_off : pe_off + 4] = b"PE\x00\x00"
    struct.pack_into("<H", buf, pe_off + 6, 1)  # NumberOfSections
    struct.pack_into("<H", buf, pe_off + 20, opt_header_size)
    buf[sec_table_off : sec_table_off + 8] = b".rdata\x00\x00"
    struct.pack_into("<IIII", buf, sec_table_off + 8, len(rdata), 0x1000, rsize, rptr)
    buf[rptr : rptr + len(rdata)] = rdata
    return bytes(buf)


class TrimIcudtTests(unittest.TestCase):
    def test_pack_parse_roundtrip_sorted_and_aligned(self) -> None:
        header = make_synthetic_header()
        # Intentionally unsorted input
        items = [
            ("icudt68l/zone/en_US.res", b"ZONE-EN" * 3),
            ("icudt68l/coll/ucadata.icu", b"\x01\x02\x03\x04\x05"),
            ("icudt68l/en_US.res", b"EN-US-RES"),
            ("icudt68l/brkitr/line.brk", b"BRK"),
        ]
        packed = trim_icudt.pack_cmnd(header, items)
        toc_off = struct.unpack_from("<H", packed, 0)[0]
        count = struct.unpack_from("<I", packed, toc_off)[0]
        self.assertEqual(count, len(items))

        names: list[str] = []
        for i in range(count):
            name_off, data_off = struct.unpack_from("<II", packed, toc_off + 4 + i * 8)
            nul = packed.index(b"\x00", toc_off + name_off)
            names.append(packed[toc_off + name_off : nul].decode("ascii"))
            self.assertEqual(
                data_off % 16,
                0,
                f"Payload offset {data_off} for {names[-1]} is not 16-byte aligned",
            )

        self.assertEqual(names, sorted(names, key=lambda n: n.encode("ascii")))

        out_hdr, parsed = trim_icudt.parse_cmnd(packed)
        self.assertEqual(out_hdr, header)
        parsed_map = dict(parsed)
        for name, orig_payload in items:
            self.assertTrue(
                parsed_map[name].startswith(orig_payload),
                f"Payload mismatch for {name}",
            )
            pad = parsed_map[name][len(orig_payload) :]
            self.assertEqual(pad, b"\x00" * len(pad))

    def test_should_keep_item_required_and_dropped(self) -> None:
        must_keep = [
            "root.res",
            "pool.res",
            "res_index.res",
            "supplementalData.res",
            "zoneinfo64.res",
            "windowsZones.res",
            "en_US.res",
            "id_ID.res",
            "ja_JP.res",
            "zh_Hans_CN.res",
            "zh_Hant_TW.res",
            "ko_KR.res",
            "coll/ucadata.icu",
            "coll/zh.res",
            "windows-1252.cnv",
            "gb18030.cnv",
            "cnvalias.icu",
            "brkitr/line.brk",
            "brkitr/root.res",
            "brkitr/cjdict.dict",
            "ibm-1373_P100-2002.cnv",
            "unit/en_US.res",
        ]
        for rel in must_keep:
            self.assertTrue(
                trim_icudt.should_keep_item(rel),
                f"Expected required ICU item to be kept: {rel}",
            )

        must_drop = [
            "af.res",
            "en_ZW.res",
            "translit/root.res",
            "rbnf/en.res",
            "ibm-1047_P100-1995.cnv",
            "unit/fr.res",
        ]
        for rel in must_drop:
            self.assertFalse(
                trim_icudt.should_keep_item(rel),
                f"Expected unused ICU item to be dropped: {rel}",
            )

    def test_extract_rdata_cmnd_rejects_bad_inputs(self) -> None:
        with self.assertRaises(ValueError):
            trim_icudt.extract_rdata_cmnd(b"not a pe file")

        bad_magic = bytearray(make_synthetic_header())
        bad_magic[2:4] = b"\x00\x00"
        with self.assertRaises(ValueError):
            trim_icudt.extract_rdata_cmnd(make_synthetic_pe(bytes(bad_magic)))

        bad_fmt = bytearray(make_synthetic_header())
        bad_fmt[12:16] = b"NOPE"
        with self.assertRaises(ValueError):
            trim_icudt.extract_rdata_cmnd(make_synthetic_pe(bytes(bad_fmt)))

        bad_hdr_size = bytearray(make_synthetic_header())
        struct.pack_into("<H", bad_hdr_size, 0, 140)
        with self.assertRaises(ValueError):
            trim_icudt.extract_rdata_cmnd(make_synthetic_pe(bytes(bad_hdr_size)))

    def test_real_icudt68_trim_if_present(self) -> None:
        zip_path = REPO_ROOT / "build/src/icu/icu4c-68_2-Win64-MSVC2019.zip"
        dist_dll = (
            REPO_ROOT
            / "dist/dolphin-proton-0.2.4/files/lib/wine/icu/x86_64-windows/icudt68.dll"
        )
        if not zip_path.is_file() and not dist_dll.is_file():
            self.skipTest("No local ICU 68.2 source zip or baseline icudt68.dll found")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            if zip_path.is_file():
                in_dll = tmp_dir / "icudt68.dll"
                with zipfile.ZipFile(zip_path) as zf:
                    in_dll.write_bytes(zf.read("bin64/icudt68.dll"))
            else:
                in_dll = dist_dll

            out_dat = tmp_dir / "icudt68l.dat"
            stats = trim_icudt.trim_icudt_dll(in_dll, out_dat)

            self.assertLess(stats["trimmed_bytes"], 10 * 1024 * 1024)
            self.assertGreaterEqual(stats["trimmed_items"], 200)
            self.assertEqual(out_dat.stat().st_size, stats["trimmed_bytes"])

            icupkg = shutil.which("icupkg")
            if icupkg is not None:
                res = subprocess.run(
                    [icupkg, "-l", str(out_dat)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res.returncode, 0, f"icupkg failed: {res.stderr}")
                listed = [line for line in res.stdout.splitlines() if line.strip()]
                self.assertEqual(len(listed), stats["trimmed_items"])


if __name__ == "__main__":
    unittest.main()
