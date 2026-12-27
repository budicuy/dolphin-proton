#!/usr/bin/env python3
"""Unified `#![no_std]` Rust Linux ELF Unixlib compiler driver (`unix/*`)."""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

TARGET_TRIPLE = "x86_64-unknown-linux-gnu"


@dataclass(frozen=True)
class UnixTarget:
    name: str
    source: str  # relative to repo root
    output_name: str
    expected_funcs: int
    expected_wow64_funcs: int
    default_stage_subdir: str = "rust-unix/x86_64-unix"


TARGETS: dict[str, UnixTarget] = {
    "crypt32": UnixTarget(
        name="crypt32",
        source="unix/crypt32/lib.rs",
        output_name="crypt32.so",
        expected_funcs=7,
        expected_wow64_funcs=7,
    ),
    "dnsapi": UnixTarget(
        name="dnsapi",
        source="unix/dnsapi/lib.rs",
        output_name="dnsapi.so",
        expected_funcs=4,
        expected_wow64_funcs=4,
    ),
    "ws2_32": UnixTarget(
        name="ws2_32",
        source="unix/ws2_32/lib.rs",
        output_name="ws2_32.so",
        expected_funcs=5,
        expected_wow64_funcs=5,
    ),
    "winspool": UnixTarget(
        name="winspool",
        source="unix/winspool/lib.rs",
        output_name="winspool.so",
        expected_funcs=4,
        expected_wow64_funcs=4,
    ),
    "amd_ags_x64": UnixTarget(
        name="amd_ags_x64",
        source="unix/amd_ags_x64/lib.rs",
        output_name="amd_ags_x64.so",
        expected_funcs=2,
        expected_wow64_funcs=0,
    ),
    "msv1_0": UnixTarget(
        name="msv1_0",
        source="unix/msv1_0/lib.rs",
        output_name="msv1_0.so",
        expected_funcs=3,
        expected_wow64_funcs=3,
    ),
    "mmdevapi": UnixTarget(
        name="mmdevapi",
        source="unix/mmdevapi/lib.rs",
        output_name="mmdevapi.so",
        expected_funcs=6,
        expected_wow64_funcs=6,
    ),
    "wineusb": UnixTarget(
        name="wineusb",
        source="unix/wineusb/lib.rs",
        output_name="wineusb.so",
        expected_funcs=6,
        expected_wow64_funcs=0,
    ),
    "dwrite": UnixTarget(
        name="dwrite",
        source="unix/dwrite/lib.rs",
        output_name="dwrite.so",
        expected_funcs=10,
        expected_wow64_funcs=10,
    ),
    "mountmgr": UnixTarget(
        name="mountmgr",
        source="unix/mountmgr/lib.rs",
        output_name="mountmgr.so",
        expected_funcs=20,
        expected_wow64_funcs=0,
    ),
    "secur32": UnixTarget(
        name="secur32",
        source="unix/secur32/lib.rs",
        output_name="secur32.so",
        expected_funcs=22,
        expected_wow64_funcs=22,
    ),
    "bcrypt": UnixTarget(
        name="bcrypt",
        source="unix/bcrypt/lib.rs",
        output_name="bcrypt.so",
        expected_funcs=18,
        expected_wow64_funcs=18,
    ),
    "nsiproxy": UnixTarget(
        name="nsiproxy",
        source="unix/nsiproxy/lib.rs",
        output_name="nsiproxy.so",
        expected_funcs=7,
        expected_wow64_funcs=0,
    ),
    "winebus": UnixTarget(
        name="winebus",
        source="unix/winebus/lib.rs",
        output_name="winebus.so",
        expected_funcs=17,
        expected_wow64_funcs=0,
    ),
    "winepipewire": UnixTarget(
        name="winepipewire",
        source="unix/winepipewire/lib.rs",
        output_name="winepipewire.so",
        expected_funcs=39,
        expected_wow64_funcs=39,
    ),
}


def resolve_rustc() -> str:
    rustc = shutil.which("rustc")
    if not rustc:
        raise RuntimeError("rustc not found in PATH")
    return rustc


def build_target(
    repo_root: Path,
    target: UnixTarget,
    out_path: Path,
    march: str,
) -> Path:
    src = repo_root / target.source
    if not src.is_file():
        raise FileNotFoundError(f"Missing Unixlib source: {src}")

    out_path.parent.mkdir(parents=True, exist_ok=True)
    crate_name = f"wine_unix_{target.name}"

    cmd = [
        resolve_rustc(),
        "--edition",
        "2024",
        "--crate-type",
        "cdylib",
        "--crate-name",
        crate_name,
        "--target",
        TARGET_TRIPLE,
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
        f"target-cpu={march}",
        "-C",
        "link-arg=-Wl,--as-needed",
        "-C",
        "link-arg=-Wl,--gc-sections",
        "-C",
        "link-arg=-nodefaultlibs",
        "-C",
        "link-arg=-lc",
        str(src),
        "-o",
        str(out_path),
    ]
    subprocess.run(cmd, check=True)
    return out_path


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--target",
        default="all",
        choices=["all", *TARGETS.keys()],
        help="Unixlib target to build (default: all)",
    )
    parser.add_argument(
        "--stage-dir",
        type=Path,
        default=None,
        help="Stage root directory (outputs under <stage-dir>/rust-unix/x86_64-unix/)",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Explicit output path when building a single target",
    )
    parser.add_argument(
        "--march",
        default=os.environ.get("DOLPHIN_MARCH", "x86-64-v3"),
        help="Target CPU microarchitecture for rustc -C target-cpu (default: $DOLPHIN_MARCH or x86-64-v3)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    repo_root = Path(__file__).resolve().parent.parent

    if args.out is not None and args.target == "all":
        print("ERROR: --out requires a single --target", file=sys.stderr)
        return 2

    selected = list(TARGETS.values()) if args.target == "all" else [TARGETS[args.target]]
    stage_dir = args.stage_dir if args.stage_dir is not None else repo_root / "build" / "stage"

    for target in selected:
        out_path = (
            args.out
            if args.out is not None
            else stage_dir / target.default_stage_subdir / target.output_name
        )
        built = build_target(repo_root, target, out_path, args.march)
        print(f"[rust-unix] built {target.name}: {built} ({built.stat().st_size} bytes)")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
