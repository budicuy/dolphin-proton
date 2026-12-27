#!/usr/bin/env python3
"""Prune Wine i386-windows/ to the verified 68-file Micro-WoW64 allowlist."""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import shutil
import subprocess
import sys

# Verified by inotify trace during WuWa AkiWorld_WP entry + PE import/forward closure.
WOW64_ALLOWLIST: frozenset[str] = frozenset(
    {
        "advapi32.dll",
        "advpack.dll",
        "apisetschema.dll",
        "atl100.dll",
        "bcrypt.dll",
        "cabinet.dll",
        "cfgmgr32.dll",
        "combase.dll",
        "comctl32.dll",
        "comdlg32.dll",
        "coml2.dll",
        "crypt32.dll",
        "cryptbase.dll",
        "cryptnet.dll",
        "cryptsp.dll",
        "cryptui.dll",
        "dbghelp.dll",
        "dhcpcsvc.dll",
        "difxapi.dll",
        "dinput8.dll",
        "dnsapi.dll",
        "explorer.exe",
        "gdi32.dll",
        "gdiplus.dll",
        "hid.dll",
        "imagehlp.dll",
        "imm32.dll",
        "iphlpapi.dll",
        "kernel32.dll",
        "kernelbase.dll",
        "mlang.dll",
        "mpr.dll",
        "msacm32.dll",
        "msctf.dll",
        "msvcrt.dll",
        "netapi32.dll",
        "netutils.dll",
        "normaliz.dll",
        "nsi.dll",
        "ntdll.dll",
        "ole32.dll",
        "oleaut32.dll",
        "opencl.dll",
        "propsys.dll",
        "psapi.dll",
        "rpcrt4.dll",
        "rundll32.exe",
        "sechost.dll",
        "secur32.dll",
        "setupapi.dll",
        "shcore.dll",
        "shell32.dll",
        "shlwapi.dll",
        "sspicli.dll",
        "ucrtbase.dll",
        "urlmon.dll",
        "user32.dll",
        "userenv.dll",
        "version.dll",
        "win32u.dll",
        "windowscodecs.dll",
        "winewayland.drv",
        "winex11.drv",
        "wininet.dll",
        "winmm.dll",
        "wintrust.dll",
        "wldap32.dll",
        "ws2_32.dll",
    }
)

_IMPORT_RE = re.compile(r"Name:\s+([^\s]+\.dll)", re.IGNORECASE)
_FORWARD_RE = re.compile(r"ForwardedTo:\s+([A-Za-z0-9_.-]+)\.")


def _is_virtual_api_set(name: str) -> bool:
    return name.startswith("api-ms-win-") or name.startswith("ext-ms-")


def parse_readobj_deps(readobj_stdout: str) -> set[str]:
    """Extract lowercase DLL names from llvm-readobj --coff-imports --coff-exports output."""
    deps: set[str] = set()
    for match in _IMPORT_RE.finditer(readobj_stdout):
        deps.add(match.group(1).lower())
    for match in _FORWARD_RE.finditer(readobj_stdout):
        mod = match.group(1).lower()
        if not mod.endswith(".dll"):
            mod += ".dll"
        deps.add(mod)
    return deps


def _find_readobj_bin() -> str | None:
    found = shutil.which("llvm-readobj")
    if found:
        return found
    repo_root = Path(__file__).resolve().parent.parent
    local_candidate = repo_root / "build/toolchains/llvm-mingw/bin/llvm-readobj"
    if local_candidate.is_file():
        return str(local_candidate)
    return None


def verify_wow64_closure(
    i386_dir: Path,
    allowlist: frozenset[str] = WOW64_ALLOWLIST,
    readobj_bin: str | None = None,
) -> list[str]:
    """Return sorted non-apiset DLL dependencies imported/forwarded outside allowlist."""
    if not i386_dir.is_dir():
        raise FileNotFoundError(f"i386-windows directory not found: {i386_dir}")
    tool = readobj_bin or _find_readobj_bin()
    if not tool:
        raise RuntimeError("llvm-readobj not found; cannot run --verify-closure")

    avail = {p.name.lower(): p for p in i386_dir.iterdir() if p.is_file() or p.is_symlink()}
    allow_lower = {name.lower() for name in allowlist}
    missing_from_allowlist: set[str] = set()

    for name in sorted(allow_lower):
        target = avail.get(name)
        if target is None or not target.is_file():
            continue
        res = subprocess.run(
            [tool, "--coff-imports", "--coff-exports", str(target)],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode != 0:
            raise RuntimeError(f"{tool} failed on {target}: {res.stderr.strip()}")
        for dep in parse_readobj_deps(res.stdout):
            if _is_virtual_api_set(dep) or dep in allow_lower:
                continue
            missing_from_allowlist.add(dep)

    return sorted(missing_from_allowlist)


def prune_wow64_dir(
    i386_dir: Path,
    allowlist: frozenset[str] = WOW64_ALLOWLIST,
    dry_run: bool = False,
) -> dict[str, int]:
    """Remove all entries in i386_dir not present in allowlist (case-insensitive)."""
    if not i386_dir.is_dir():
        raise FileNotFoundError(f"i386-windows directory not found: {i386_dir}")

    allow_lower = {name.lower() for name in allowlist}
    entries = sorted(i386_dir.iterdir(), key=lambda p: p.name.lower())
    present_files = {p.name.lower() for p in entries if p.is_file() or p.is_symlink()}

    missing = sorted(allow_lower - present_files)
    if missing:
        raise FileNotFoundError(
            f"Missing {len(missing)} required Micro-WoW64 file(s) in {i386_dir}: "
            + ", ".join(missing)
        )

    kept = 0
    removed = 0
    kept_bytes = 0
    removed_bytes = 0

    for entry in entries:
        is_allowed = entry.name.lower() in allow_lower
        size = 0 if entry.is_symlink() else (entry.stat().st_size if entry.is_file() else 0)
        if is_allowed:
            kept += 1
            kept_bytes += size
        else:
            removed += 1
            removed_bytes += size
            if not dry_run:
                if entry.is_dir() and not entry.is_symlink():
                    shutil.rmtree(entry)
                else:
                    entry.unlink()

    return {
        "kept": kept,
        "removed": removed,
        "missing": 0,
        "kept_bytes": kept_bytes,
        "removed_bytes": removed_bytes,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Prune i386-windows/ to the verified Micro-WoW64 allowlist."
    )
    parser.add_argument("i386_dir", type=Path, help="Path to files/lib/wine/i386-windows")
    parser.add_argument("--dry-run", action="store_true", help="Report actions without deleting")
    parser.add_argument(
        "--verify-closure",
        action="store_true",
        help="Verify PE import/forward closure via llvm-readobj before pruning",
    )
    args = parser.parse_args(argv)

    if args.verify_closure:
        missing_deps = verify_wow64_closure(args.i386_dir)
        if missing_deps:
            print(
                "[wow64] ERROR: dependencies outside allowlist detected: "
                + ", ".join(missing_deps),
                file=sys.stderr,
            )
            return 1
        print("[wow64] closure verification passed (0 external non-apiset deps)")

    stats = prune_wow64_dir(args.i386_dir, dry_run=args.dry_run)
    action = "would remove" if args.dry_run else "removed"
    print(
        f"[wow64] kept {stats['kept']} files ({stats['kept_bytes'] / 1048576:.2f} MiB), "
        f"{action} {stats['removed']} files ({stats['removed_bytes'] / 1048576:.2f} MiB)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
