#!/usr/bin/env python3
"""Deterministic ICU 68.2 data package (icudt68.dll -> icudt68l.dat) trimmer.

Extracts the `.rdata` UData `CmnD` package from the official MSVC `icudt68.dll`,
filters items to canonical game/OS locales and core Unicode/charset tables,
re-sorts the TOC strictly by ASCII bytes (required for ICU binary search),
preserves 16-byte payload alignment relative to the TOC offset, and writes a
standalone `icudt68l.dat` suitable for `.incbin` repacking into `icudt68.dll`.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import struct
import sys

ICU_PKG_PREFIX = "icudt68l/"

KEEP_EXACT = frozenset(
    {
        "root",
        "pool",
        "res_index",
        "en",
        "en_001",
        "en_150",
        "en_US",
        "en_US_POSIX",
        "en_GB",
        "id",
        "id_ID",
        "in",
        "in_ID",
        "ja",
        "ja_JP",
        "zh",
        "zh_CN",
        "zh_TW",
        "zh_HK",
        "zh_SG",
        "zh_Hans",
        "zh_Hans_CN",
        "zh_Hans_SG",
        "zh_Hant",
        "zh_Hant_TW",
        "zh_Hant_HK",
        "ko",
        "ko_KR",
        "de",
        "de_DE",
        "fr",
        "fr_FR",
        "es",
        "es_ES",
        "es_419",
        "pt",
        "pt_BR",
        "pt_PT",
        "ru",
        "ru_RU",
        "vi",
        "vi_VN",
        "th",
        "th_TH",
    }
)

KEEP_UNIT_STEMS = frozenset({"root", "pool", "res_index", "en", "en_US"})

KEEP_CNV_PREFIXES = (
    "windows-",
    "iso-8859-",
    "gb",
    "big5",
    "shift_jis",
    "euc-jp",
    "euc-kr",
    "ibm-932",
    "ibm-942",
    "ibm-943",
    "ibm-949",
    "ibm-950",
    "ibm-1363",
    "ibm-1373",
    "ibm-1386",
    "ibm-5346",
    "ibm-5347",
    "ibm-5348",
    "ibm-5349",
    "ibm-5350",
    "ibm-5351",
    "ibm-5352",
    "ibm-5353",
    "ibm-5354",
    "utf",
)

_LOCALE_STEM_RE = re.compile(r"^[a-z]{2,3}(_[A-Za-z0-9]+)*$")


def _align16_pad(size: int) -> bytes:
    rem = size % 16
    return b"" if rem == 0 else b"\x00" * (16 - rem)


def extract_rdata_cmnd(pe_bytes: bytes) -> bytes:
    """Extract and validate the `.rdata` UData `CmnD` blob from a PE DLL."""
    if len(pe_bytes) < 0x40 or pe_bytes[:2] != b"MZ":
        raise ValueError("Input is not a valid PE image (missing MZ header)")

    pe_off = struct.unpack_from("<I", pe_bytes, 0x3C)[0]
    if pe_off + 24 > len(pe_bytes) or pe_bytes[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise ValueError("Input is not a valid PE image (missing PE signature)")

    num_sections = struct.unpack_from("<H", pe_bytes, pe_off + 6)[0]
    opt_header_size = struct.unpack_from("<H", pe_bytes, pe_off + 20)[0]
    sec_table_off = pe_off + 24 + opt_header_size
    if sec_table_off + num_sections * 40 > len(pe_bytes):
        raise ValueError("PE section table extends past end of file")

    rdata_slice: bytes | None = None
    for idx in range(num_sections):
        sec_off = sec_table_off + idx * 40
        name = pe_bytes[sec_off : sec_off + 8].rstrip(b"\x00")
        vsize, _vaddr, rsize, rptr = struct.unpack_from("<IIII", pe_bytes, sec_off + 8)
        if name == b".rdata":
            if vsize == 0:
                raise ValueError("PE .rdata section is empty")
            end_off = rptr + vsize
            if end_off > len(pe_bytes) or rptr + rsize > len(pe_bytes):
                raise ValueError("PE .rdata section extends past end of file")
            rdata_slice = pe_bytes[rptr:end_off]
            break

    if rdata_slice is None:
        raise ValueError("PE image does not contain a .rdata section")

    if len(rdata_slice) < 20:
        raise ValueError("Extracted .rdata section is too small for UData header")

    hdr_size = struct.unpack_from("<H", rdata_slice, 0)[0]
    magic = rdata_slice[2:4]
    data_format = rdata_slice[12:16]
    if magic != b"\xda\x27":
        raise ValueError(f"Invalid UData magic bytes: {magic.hex()}")
    if data_format != b"CmnD":
        raise ValueError(f"Invalid UData format (expected CmnD): {data_format!r}")
    if hdr_size < 20 or hdr_size % 16 != 0 or hdr_size + 4 > len(rdata_slice):
        raise ValueError(f"Invalid UData header size: {hdr_size}")

    return rdata_slice


def parse_cmnd(dat_bytes: bytes) -> tuple[bytes, list[tuple[str, bytes]]]:
    """Parse an ICU `CmnD` common data blob into `(header, [(name, payload), ...])`."""
    if len(dat_bytes) < 20:
        raise ValueError("CmnD blob is too small")

    hdr_size = struct.unpack_from("<H", dat_bytes, 0)[0]
    if dat_bytes[2:4] != b"\xda\x27" or dat_bytes[12:16] != b"CmnD":
        raise ValueError("Invalid UData CmnD header")
    if hdr_size < 20 or hdr_size % 16 != 0 or hdr_size + 4 > len(dat_bytes):
        raise ValueError(f"Invalid UData header size: {hdr_size}")

    header = dat_bytes[:hdr_size]
    toc_off = hdr_size
    count = struct.unpack_from("<I", dat_bytes, toc_off)[0]
    toc_end = toc_off + 4 + count * 8
    if toc_end > len(dat_bytes):
        raise ValueError("CmnD TOC extends past end of data")

    raw_entries: list[tuple[int, str]] = []
    seen_names: set[str] = set()
    for i in range(count):
        name_off, data_off = struct.unpack_from("<II", dat_bytes, toc_off + 4 + i * 8)
        abs_name_off = toc_off + name_off
        try:
            nul = dat_bytes.index(b"\x00", abs_name_off)
        except ValueError as exc:
            raise ValueError(f"Unterminated TOC name at index {i}") from exc
        name = dat_bytes[abs_name_off:nul].decode("ascii")
        if not name.startswith(ICU_PKG_PREFIX):
            raise ValueError(f"Unexpected ICU item name (expected {ICU_PKG_PREFIX}*): {name}")
        if name in seen_names:
            raise ValueError(f"Duplicate ICU item name: {name}")
        seen_names.add(name)
        if toc_off + data_off > len(dat_bytes):
            raise ValueError(f"Item data offset out of range for {name}: {data_off}")
        raw_entries.append((data_off, name))

    unique_offsets = sorted({off for off, _ in raw_entries})
    total_rel = len(dat_bytes) - toc_off
    offset_spans: dict[int, tuple[int, int]] = {}
    for idx, off in enumerate(unique_offsets):
        nxt = unique_offsets[idx + 1] if idx + 1 < len(unique_offsets) else total_rel
        offset_spans[off] = (off, nxt)

    items: list[tuple[str, bytes]] = []
    for data_off, name in raw_entries:
        start_rel, end_rel = offset_spans[data_off]
        items.append((name, dat_bytes[toc_off + start_rel : toc_off + end_rel]))

    return header, items


def should_keep_item(rel_name: str) -> bool:
    """Return True if an `icudt68l/`-relative item should be retained."""
    if rel_name.startswith(ICU_PKG_PREFIX):
        rel_name = rel_name[len(ICU_PKG_PREFIX) :]

    if rel_name.endswith((".icu", ".nrm", ".spp", ".cfu")):
        return True

    if rel_name.startswith(("translit/", "rbnf/")):
        return False

    if rel_name.endswith(".cnv"):
        return rel_name.lower().startswith(KEEP_CNV_PREFIXES)

    if rel_name.startswith("brkitr/"):
        if rel_name.endswith(".res"):
            stem = rel_name.rsplit("/", 1)[-1][:-4]
            return stem in KEEP_EXACT
        return True

    if "/" in rel_name:
        subdir, fname = rel_name.split("/", 1)
        if not fname.endswith(".res"):
            return True
        stem = fname[:-4]
        if subdir == "unit":
            return stem in KEEP_UNIT_STEMS
        return stem in KEEP_EXACT

    if rel_name.endswith(".res"):
        stem = rel_name[:-4]
        if _LOCALE_STEM_RE.fullmatch(stem):
            return stem in KEEP_EXACT
        return True

    return True


def pack_cmnd(header: bytes, items: list[tuple[str, bytes]]) -> bytes:
    """Pack `(header, [(name, payload), ...])` into an ICU `CmnD` common data blob."""
    if len(header) < 20 or len(header) % 16 != 0:
        raise ValueError(f"Invalid header length: {len(header)}")
    if header[2:4] != b"\xda\x27" or header[12:16] != b"CmnD":
        raise ValueError("Header is not a valid UData CmnD header")

    # ICU locates TOC entries via binary search using byte-wise strcmp.
    sorted_items = sorted(items, key=lambda pair: pair[0].encode("ascii"))
    count = len(sorted_items)

    names_buf = bytearray()
    name_offsets: list[int] = []
    toc_table_size = 4 + count * 8
    for name, _payload in sorted_items:
        encoded = name.encode("ascii")
        name_offsets.append(toc_table_size + len(names_buf))
        names_buf.extend(encoded)
        names_buf.append(0)

    names_pad = _align16_pad(toc_table_size + len(names_buf))
    data_section_start = toc_table_size + len(names_buf) + len(names_pad)

    data_buf = bytearray()
    data_offsets: list[int] = []
    for _name, payload in sorted_items:
        pad = _align16_pad(data_section_start + len(data_buf))
        data_buf.extend(pad)
        data_offsets.append(data_section_start + len(data_buf))
        data_buf.extend(payload)

    toc_buf = bytearray()
    toc_buf.extend(struct.pack("<I", count))
    for name_off, data_off in zip(name_offsets, data_offsets):
        toc_buf.extend(struct.pack("<II", name_off, data_off))

    out = bytearray()
    out.extend(header)
    out.extend(toc_buf)
    out.extend(names_buf)
    out.extend(names_pad)
    out.extend(data_buf)
    return bytes(out)


def trim_icudt_dll(input_dll: Path, output_dat: Path) -> dict[str, int]:
    """Extract, filter, and repack `icudt68.dll` into a trimmed `icudt68l.dat`."""
    pe_bytes = input_dll.read_bytes()
    orig_cmnd = extract_rdata_cmnd(pe_bytes)
    header, items = parse_cmnd(orig_cmnd)

    kept_items = [
        (name, payload)
        for name, payload in items
        if should_keep_item(name[len(ICU_PKG_PREFIX) :])
    ]
    trimmed_cmnd = pack_cmnd(header, kept_items)

    output_dat.parent.mkdir(parents=True, exist_ok=True)
    output_dat.write_bytes(trimmed_cmnd)

    return {
        "original_bytes": len(orig_cmnd),
        "trimmed_bytes": len(trimmed_cmnd),
        "original_items": len(items),
        "trimmed_items": len(kept_items),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Trim ICU 68.2 icudt68.dll data package into a compact icudt68l.dat"
    )
    parser.add_argument("--input-dll", required=True, type=Path, help="Path to original icudt68.dll")
    parser.add_argument("--output-dat", required=True, type=Path, help="Output path for icudt68l.dat")
    args = parser.parse_args(argv)

    stats = trim_icudt_dll(args.input_dll, args.output_dat)
    orig_mib = stats["original_bytes"] / (1024 * 1024)
    trim_mib = stats["trimmed_bytes"] / (1024 * 1024)
    print(
        f"[trim-icudt] {stats['original_items']} -> {stats['trimmed_items']} items, "
        f"{orig_mib:.2f} MiB -> {trim_mib:.2f} MiB"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
