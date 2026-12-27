#!/usr/bin/env python3
"""Trim Wine share/wine/nls/ to core Unicode/codepage tables and sync wine.inf [NlsFiles]."""

from __future__ import annotations

import argparse
from pathlib import Path
import re

# 8 core Unicode/locale tables + 16 Windows/OEM/ASCII/Latin/CJK/SEA/Cyrillic codepages.
KEEP_NLS_FILES: frozenset[str] = frozenset(
    {
        # Core Unicode / locale tables
        "sortdefault.nls",
        "locale.nls",
        "l_intl.nls",
        "normidna.nls",
        "normnfc.nls",
        "normnfd.nls",
        "normnfkc.nls",
        "normnfkd.nls",
        # Codepages
        "c_437.nls",
        "c_850.nls",
        "c_866.nls",
        "c_874.nls",
        "c_932.nls",
        "c_936.nls",
        "c_949.nls",
        "c_950.nls",
        "c_1250.nls",
        "c_1251.nls",
        "c_1252.nls",
        "c_1254.nls",
        "c_1258.nls",
        "c_20127.nls",
        "c_28591.nls",
        "c_28605.nls",
    }
)

_SECTION_RE = re.compile(r"^\s*\[([^\]]+)\]\s*$")


def _sync_wine_inf(
    wine_inf: Path,
    keep_lower: set[str],
    removed_lower: set[str],
    present_after_lower: set[str],
    dry_run: bool,
) -> int:
    with wine_inf.open("r", encoding="utf-8", newline="") as fh:
        raw_lines = fh.readlines()

    in_nls_section = False
    saw_nls_section = False
    out_lines: list[str] = []
    inf_removed = 0
    dangling: list[str] = []

    for line in raw_lines:
        stripped = line.strip()
        sec_match = _SECTION_RE.match(stripped)
        if sec_match:
            in_nls_section = sec_match.group(1).strip().lower() == "nlsfiles"
            if in_nls_section:
                saw_nls_section = True
            out_lines.append(line)
            continue

        if in_nls_section and stripped and not stripped.startswith(";"):
            entry = stripped.split(",", 1)[0].strip()
            entry_lower = entry.lower()
            if entry_lower in removed_lower and entry_lower not in keep_lower:
                inf_removed += 1
                continue
            if entry_lower not in present_after_lower:
                dangling.append(entry)
        out_lines.append(line)

    if not saw_nls_section:
        raise ValueError(f"Required [NlsFiles] section not found in {wine_inf}")
    if dangling:
        raise FileNotFoundError(
            f"[NlsFiles] in {wine_inf} references missing NLS file(s): "
            + ", ".join(sorted(set(dangling)))
        )

    if not dry_run and inf_removed > 0:
        with wine_inf.open("w", encoding="utf-8", newline="") as fh:
            fh.writelines(out_lines)

    return inf_removed


def trim_wine_nls(
    share_wine_dir: Path,
    keep_files: frozenset[str] = KEEP_NLS_FILES,
    dry_run: bool = False,
) -> dict[str, int]:
    """Remove non-allowlisted .nls files and synchronize [NlsFiles] in wine.inf."""
    nls_dir = share_wine_dir / "nls"
    wine_inf = share_wine_dir / "wine.inf"
    if not nls_dir.is_dir():
        raise FileNotFoundError(f"Wine NLS directory not found: {nls_dir}")
    if not wine_inf.is_file():
        raise FileNotFoundError(f"wine.inf not found: {wine_inf}")

    keep_lower = {name.lower() for name in keep_files}
    entries = sorted(nls_dir.iterdir(), key=lambda p: p.name.lower())
    present_files = {p.name.lower() for p in entries if p.is_file()}

    missing = sorted(keep_lower - present_files)
    if missing:
        raise FileNotFoundError(
            f"Missing {len(missing)} required NLS file(s) in {nls_dir}: "
            + ", ".join(missing)
        )

    to_remove = [p for p in entries if p.is_file() and p.name.lower() not in keep_lower]
    removed_lower = {p.name.lower() for p in to_remove}
    present_after_lower = present_files - removed_lower

    # Validate & sync wine.inf before deleting NLS files from disk.
    inf_removed = _sync_wine_inf(
        wine_inf=wine_inf,
        keep_lower=keep_lower,
        removed_lower=removed_lower,
        present_after_lower=present_after_lower,
        dry_run=dry_run,
    )

    removed_bytes = 0
    for path in to_remove:
        removed_bytes += path.stat().st_size
        if not dry_run:
            path.unlink()

    return {
        "kept": len(present_after_lower),
        "removed": len(to_remove),
        "inf_removed": inf_removed,
        "removed_bytes": removed_bytes,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Trim share/wine/nls/ and keep wine.inf [NlsFiles] synchronized."
    )
    parser.add_argument("share_wine_dir", type=Path, help="Path to files/share/wine")
    parser.add_argument("--dry-run", action="store_true", help="Report actions without modifying")
    args = parser.parse_args(argv)

    stats = trim_wine_nls(args.share_wine_dir, dry_run=args.dry_run)
    action = "would remove" if args.dry_run else "removed"
    print(
        f"[wine-nls] kept {stats['kept']} files, {action} {stats['removed']} files "
        f"({stats['removed_bytes'] / 1048576:.2f} MiB), pruned {stats['inf_removed']} [NlsFiles] entries"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
