#!/usr/bin/env python3
"""Generates a compact zlib-compressed prefix seed for zero-wineboot cold start."""

from __future__ import annotations

import argparse
import json
import os
import socket
import struct
import subprocess
import tempfile
import zlib
from pathlib import Path

SEED_MAGIC = b"DPFXSEED\x01"
TEMPLATE_FILES = {"system.reg", "user.reg"}


def _build_runner_win_path_escaped(runner_dir: Path) -> str:
    # Wine registries store double-backslash-escaped paths, e.g. Z:\\home\\user\\...
    canon = str(runner_dir.resolve())
    return "Z:" + canon.replace("/", "\\\\")


def _replace_template_tokens(raw: bytes, runner_dir: Path, hostname: str) -> bytes:
    text = raw.decode("utf-8", errors="surrogateescape")
    runner_win_esc = _build_runner_win_path_escaped(runner_dir)
    text = text.replace(runner_win_esc, "@RUNNER_WIN_PATH@")
    if hostname:
        upper = hostname.upper()
        # Replace exact uppercase first so mixed-case hosts stay consistent.
        text = text.replace(upper, "@HOSTNAME_UPPER@")
        if hostname != upper:
            text = text.replace(hostname, "@HOSTNAME@")
    return text.encode("utf-8", errors="surrogateescape")


def generate_seed(runner_dir: Path, out_path: Path) -> dict[str, int]:
    runner_dir = runner_dir.resolve()
    wine_bin = runner_dir / "files/bin/wine"
    wineserver_bin = runner_dir / "files/bin/wineserver"
    if not wine_bin.is_file() or not wineserver_bin.is_file():
        raise FileNotFoundError(f"Missing wine/wineserver in {runner_dir}")

    x64_dir = runner_dir / "files/lib/wine/x86_64-windows"
    i386_dir = runner_dir / "files/lib/wine/i386-windows"
    nls_dir = runner_dir / "files/share/wine/nls"

    x64_map = {p.name.lower(): (p.name, p.stat().st_size) for p in x64_dir.iterdir() if p.is_file()}
    i386_map = {p.name.lower(): (p.name, p.stat().st_size) for p in i386_dir.iterdir() if p.is_file()} if i386_dir.is_dir() else {}
    nls_map = {p.name.lower(): (p.name, p.stat().st_size) for p in nls_dir.iterdir() if p.is_file()} if nls_dir.is_dir() else {}

    hostname = socket.gethostname()

    with tempfile.TemporaryDirectory(prefix="dolphin-prefix-seed-") as tmp:
        pfx = Path(tmp)
        env = os.environ.copy()
        env["WINEPREFIX"] = str(pfx)
        env["WINEDEBUG"] = "-all"
        env["WINEDLLOVERRIDES"] = "mscoree,mshtml="
        env.pop("DISPLAY", None)
        env.pop("WAYLAND_DISPLAY", None)

        subprocess.run([str(wine_bin), "wineboot", "-u"], env=env, check=True)
        subprocess.run([str(wineserver_bin), "-w"], env=env, check=True)

        dirs: list[str] = []
        symlinks: list[list[str]] = []
        copies: list[list[str]] = []
        files_meta: list[dict[str, object]] = []
        file_blobs = bytearray()

        for entry in sorted(pfx.rglob("*"), key=lambda p: str(p.relative_to(pfx))):
            rel = str(entry.relative_to(pfx))
            if rel == ".update-timestamp" or rel.startswith(".dolphin-"):
                continue
            if entry.is_symlink():
                symlinks.append([rel, os.readlink(entry)])
                continue
            if entry.is_dir():
                dirs.append(rel)
                continue
            if not entry.is_file():
                continue

            name_l = entry.name.lower()
            sz = entry.stat().st_size
            matched: tuple[str, str] | None = None

            if rel.startswith("drive_c/windows/syswow64/") and "/" not in rel[len("drive_c/windows/syswow64/"):]:
                if name_l in i386_map and i386_map[name_l][1] == sz:
                    matched = ("i386", i386_map[name_l][0])
                elif name_l in nls_map and nls_map[name_l][1] == sz:
                    matched = ("nls", nls_map[name_l][0])
            elif rel.startswith("drive_c/windows/winsxs/x86_"):
                if name_l in i386_map and i386_map[name_l][1] == sz:
                    matched = ("i386", i386_map[name_l][0])
            else:
                if name_l in x64_map and x64_map[name_l][1] == sz:
                    matched = ("x64", x64_map[name_l][0])
                elif name_l in nls_map and nls_map[name_l][1] == sz:
                    matched = ("nls", nls_map[name_l][0])
                elif (
                    name_l == "comctl32.dll"
                    and "winsxs/amd64_microsoft.windows.common-controls" in rel
                    and "comctl32_v6.dll" in x64_map
                    and x64_map["comctl32_v6.dll"][1] == sz
                ):
                    matched = ("x64", x64_map["comctl32_v6.dll"][0])

            if matched is not None:
                bucket, src_name = matched
                copies.append([rel, bucket, src_name])
                continue

            raw = entry.read_bytes()
            is_tmpl = rel in TEMPLATE_FILES
            if is_tmpl:
                raw = _replace_template_tokens(raw, runner_dir, hostname)
            files_meta.append({"path": rel, "len": len(raw), "template": is_tmpl})
            file_blobs.extend(raw)

    manifest = {
        "schema_version": 1,
        "dirs": dirs,
        "symlinks": symlinks,
        "copies": copies,
        "files": files_meta,
    }
    manifest_bytes = json.dumps(manifest, separators=(",", ":")).encode("utf-8")
    payload = SEED_MAGIC + struct.pack("<I", len(manifest_bytes)) + manifest_bytes + bytes(file_blobs)
    compressed = zlib.compress(payload, level=9)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(compressed)
    return {
        "dirs": len(dirs),
        "symlinks": len(symlinks),
        "copies": len(copies),
        "files": len(files_meta),
        "raw_bytes": len(payload),
        "compressed_bytes": len(compressed),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runner", type=Path, required=True, help="Packaged runner root directory")
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Output seed path (default: <runner>/files/share/dolphin-prefix-seed/seed.bin.zlib)",
    )
    args = parser.parse_args()
    out = args.out or (args.runner / "files/share/dolphin-prefix-seed/seed.bin.zlib")
    stats = generate_seed(args.runner, out)
    print(
        f"[prefix-seed] wrote {out}: dirs={stats['dirs']} symlinks={stats['symlinks']} "
        f"copies={stats['copies']} files={stats['files']} "
        f"raw={stats['raw_bytes']}B zlib={stats['compressed_bytes']}B"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
