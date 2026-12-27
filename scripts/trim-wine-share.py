#!/usr/bin/env python3
"""Prune verified 0-hit Wine share/wine/{fonts,winmd} files and sync wine.inf."""

from __future__ import annotations

import argparse
from pathlib import Path
import re

# Verified dead Wine metadata/references from docs/phase0-full-audit.md (Step 5).
REMOVE_FONTS: frozenset[str] = frozenset()
REMOVE_WINMD: frozenset[str] = frozenset(
    {
        "windows.applicationmodel.winmd",
        "windows.globalization.winmd",
        "windows.graphics.winmd",
        "windows.media.winmd",
        "windows.networking.winmd",
        "windows.perception.winmd",
        "windows.storage.winmd",
        "windows.system.winmd",
        "windows.ui.winmd",
        "windows.ui.xaml.winmd",
    }
)
REMOVE_INF_REFS: frozenset[str] = frozenset(
    {
        "winebth.inf",
        "winebth.sys",
        "scardsvr",
        "scardsvr.dll",
        "winmgmt",
        "winmgmt.exe",
        "wuauserv",
        "wuauserv.exe",
        "fntcache.dll",
        "srvsvc.dll",
        "schedsvc.dll",
        "regedit.exe",
        "ngen.exe",
        "aspnet_regiis.exe",
        "servicemodelreg.exe",
        "igd10iumd64.dll",
        "wmiutils.dll",
        "mscorwks.dll",
        "msttsengine.dll",
        "iyuv_32.dll",
        "dpnhupnp.dll",
        "cryptext.dll",
    }
)
# Rust mscms.dll intentionally omits .rsrc; prune the [ColorFiles] reference so
# setupapi stops logging harmless copy error 1812 on bootstrap.
REMOVE_COLOR_REFS: frozenset[str] = frozenset({"mscms.dll"})

_SECTION_RE = re.compile(r"^\s*\[([^\]]+)\]\s*$")
_TOKEN_SPLIT_RE = re.compile(r"[/\\\s\"'=,;:|()]+")


def _section_matches_cleanup(section_name: str) -> bool:
    low = section_name.strip().lower()
    if low in {
        "fonts",
        "winmdfiles",
        "colorfiles",
        "nlsfiles",
        "registerdllssection",
        "inffiles",
        "services",
        "classes",
        "directx",
        "systemini",
    }:
        return True
    if low.endswith("service") or low.endswith("servicekeys") or low.endswith(".services"):
        return True
    if low.startswith("fakedlls"):
        return True
    return False


def _line_references_any(line: str, targets_lower: set[str]) -> bool:
    if not targets_lower:
        return False
    for tok in _TOKEN_SPLIT_RE.split(line.lower()):
        if tok and tok in targets_lower:
            return True
    return False


def _sync_wine_inf(
    wine_inf: Path,
    fonts_lower: set[str],
    winmd_lower: set[str],
    color_refs_lower: set[str],
    inf_refs_lower: set[str],
    dry_run: bool,
) -> int:
    raw = wine_inf.read_bytes()
    nl = b"\r\n" if b"\r\n" in raw else b"\n"
    ends_with_nl = raw.endswith(b"\n")
    text = raw.decode("utf-8", errors="surrogateescape")
    lines = text.splitlines(keepends=False)

    current_section = ""
    out_lines: list[str] = []
    removed = 0

    for line in lines:
        stripped = line.strip()
        sec_match = _SECTION_RE.match(stripped)
        if sec_match:
            current_section = sec_match.group(1).strip()
            out_lines.append(line)
            continue

        if stripped and not stripped.startswith(";") and _section_matches_cleanup(current_section):
            sec_low = current_section.lower()
            if sec_low == "fonts":
                targets = fonts_lower | inf_refs_lower
            elif sec_low == "winmdfiles":
                targets = winmd_lower | inf_refs_lower
            elif sec_low == "colorfiles":
                targets = color_refs_lower | inf_refs_lower
            else:
                targets = inf_refs_lower

            if _line_references_any(stripped, targets):
                removed += 1
                continue

        out_lines.append(line)

    if not dry_run and removed > 0:
        rebuilt = nl.join(ln.encode("utf-8", errors="surrogateescape") for ln in out_lines)
        if ends_with_nl or rebuilt:
            rebuilt += nl
        wine_inf.write_bytes(rebuilt)

    return removed


def _remove_files_in_dir(directory: Path, names_lower: set[str], dry_run: bool) -> tuple[int, int]:
    if not directory.is_dir() or not names_lower:
        return 0, 0
    count = 0
    freed = 0
    for entry in sorted(directory.iterdir(), key=lambda p: p.name.lower()):
        if not entry.is_file() or entry.is_symlink():
            continue
        if entry.name.lower() in names_lower:
            freed += entry.stat().st_size
            count += 1
            if not dry_run:
                entry.unlink()
    return count, freed


def trim_wine_share(
    share_wine_dir: Path,
    remove_fonts: frozenset[str] = REMOVE_FONTS,
    remove_winmd: frozenset[str] = REMOVE_WINMD,
    remove_color_refs: frozenset[str] = REMOVE_COLOR_REFS,
    remove_inf_refs: frozenset[str] = REMOVE_INF_REFS,
    dry_run: bool = False,
) -> dict[str, int]:
    """Remove listed font/winmd files and strip dead wine.inf references cleanly."""
    wine_inf = share_wine_dir / "wine.inf"
    if not wine_inf.is_file():
        raise FileNotFoundError(f"wine.inf not found: {wine_inf}")

    fonts_lower = {n.lower() for n in remove_fonts}
    winmd_lower = {n.lower() for n in remove_winmd}
    color_refs_lower = {n.lower() for n in remove_color_refs}
    inf_refs_lower = {n.lower() for n in remove_inf_refs}

    fonts_removed, fonts_freed = _remove_files_in_dir(
        share_wine_dir / "fonts", fonts_lower, dry_run=dry_run
    )
    winmd_removed, winmd_freed = _remove_files_in_dir(
        share_wine_dir / "winmd", winmd_lower, dry_run=dry_run
    )
    inf_removed = _sync_wine_inf(
        wine_inf,
        fonts_lower=fonts_lower,
        winmd_lower=winmd_lower,
        color_refs_lower=color_refs_lower,
        inf_refs_lower=inf_refs_lower,
        dry_run=dry_run,
    )

    return {
        "fonts_removed": fonts_removed,
        "winmd_removed": winmd_removed,
        "inf_lines_removed": inf_removed,
        "bytes_freed": fonts_freed + winmd_freed,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Prune verified 0-hit Wine share/wine/{fonts,winmd} and sync wine.inf."
    )
    parser.add_argument("share_wine_dir", type=Path, help="Path to files/share/wine")
    parser.add_argument("--dry-run", action="store_true", help="Report removals without modifying")
    args = parser.parse_args(argv)

    stats = trim_wine_share(args.share_wine_dir, dry_run=args.dry_run)
    action = "would remove" if args.dry_run else "removed"
    print(
        f"[trim-wine-share] {action} {stats['fonts_removed']} font(s), "
        f"{stats['winmd_removed']} winmd(s), {stats['inf_lines_removed']} wine.inf line(s) "
        f"({stats['bytes_freed'] / 1024:.1f} KiB)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
