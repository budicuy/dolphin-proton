#!/usr/bin/env python3
"""Static + zero-ptrace (inotify + /proc) usage auditor for Dolphin Proton dist/."""

from __future__ import annotations

import argparse
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
import ctypes
from dataclasses import dataclass, field
import errno
import json
import os
from pathlib import Path
import re
import select
import struct
import subprocess
import sys
import threading
import time
import zlib

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG = Path.home() / ".config/dolphin-launcher/config.json"

_IN_OPEN = 0x00000020
_IN_NONBLOCK = 0o4000
_INOTIFY_EVENT_HDR = struct.Struct("<iIII")

_PE_EXTS = frozenset({".dll", ".drv", ".exe", ".com", ".cpl", ".ocx", ".ax", ".sys", ".acm", ".exe16", ".dll16"})
_IMPORT_RE = re.compile(
    r"Name:\s+([^\s]+\.(?:dll|drv|exe|cpl|ocx|ax|sys|acm|exe16|dll16))\b",
    re.IGNORECASE,
)
_FORWARD_RE = re.compile(
    r"ForwardedTo:\s+([A-Za-z0-9_.-]+(?:\.(?:exe16|dll16|dll|drv|exe|cpl|ocx|ax|sys|acm))?)\.",
    re.IGNORECASE,
)
_SECTION_RE = re.compile(r"^\s*\[([^\]]+)\]\s*$")
_E2E_GAME_RE = re.compile(r"^\s*\[\d+/\d+\]\s+Running\s+([A-Za-z0-9_-]+)\b")
_TOKEN_SPLIT_RE = re.compile(r"[/\\\x00\s\"'=,;:|()]+")
_SEED_MAGIC = b"DPFXSEED\x01"

CORE_RUNTIME_EXES: frozenset[str] = frozenset(
    {
        "services.exe",
        "winedevice.exe",
        "plugplay.exe",
        "svchost.exe",
        "rpcss.exe",
        "lsass.exe",
        "explorer.exe",
        "tabtip.exe",
        "conhost.exe",
        "start.exe",
        "cmd.exe",
        "reg.exe",
        "regsvr32.exe",
        "rundll32.exe",
        "wineboot.exe",
        "ntoskrnl.exe",
        "steam.exe",
    }
)

ALREADY_RUST_FILES: frozenset[str] = frozenset(
    {
        # 19 PE64 Rust overrides (+ steam.exe in CORE_RUNTIME_EXES)
        "wined3d.dll",
        "opengl32.dll",
        "version.dll",
        "xinput1_3.dll",
        "xinput1_4.dll",
        "xinput9_1_0.dll",
        "xinputuap.dll",
        "msxml3.dll",
        "msxml6.dll",
        "oledb32.dll",
        "msdaps.dll",
        "msisip.dll",
        "mfh264enc.dll",
        "l3codecx.ax",
        "mfwmaaec.dll",
        "wmvdecod.dll",
        "wmadmod.dll",
        "mfasfsrcsnk.dll",
        "avicap32.dll",
        "difxapi.dll",
        "sensapi.dll",
        "wevtsvc.dll",
        # 3 ELF Unixlib Rust overrides
        "crypt32.so",
        "dnsapi.so",
        "ws2_32.so",
    }
)

CONSERVATIVE_KEEP: frozenset[str] = (
    CORE_RUNTIME_EXES
    | ALREADY_RUST_FILES
    | frozenset(
        {
            # Core loaders
            "wine",
            "wine64",
            "wine-preloader",
            "wine64-preloader",
            # Restored in c7a7165 / asserted by packaging_smoke.sh
            "riched20.dll",
            "msftedit.dll",
            "avifil32.dll",
            "odbc32.dll",
            "bthprops.cpl",
            "rasapi32.dll",
            "atl100.dll",
            # Late-loading conservative DLLs from docs/ring2-runtime-dll-audit.md
            "comctl32_v6.dll",
            "windowscodecs.dll",
            "msvcp90.dll",
            "msvcr90.dll",
            "d2d1.dll",
            "mscms.dll",
            "xaudio2_7.dll",
            "xaudio2_8.dll",
            "xaudio2_9.dll",
            "x3daudio1_7.dll",
            "xapofx1_5.dll",
            "dsound.dll",
            # MP4 / H.264 / AAC cutscene pipeline
            "mf.dll",
            "mfplat.dll",
            "mfreadwrite.dll",
            "mfmp4srcsnk.dll",
            "msmpeg2vdec.dll",
            "colorcnv.dll",
            "resampledmo.dll",
            "msauddecmft.dll",
            "mfmediaengine.dll",
            "mfsrcsnk.dll",
            "mfplay.dll",
            "msvproc.dll",
            "vidreszr.dll",
            "msvdsp.dll",
            # Core OLE Automation typelibs
            "stdole2.tlb",
            "stdole32.tlb",
            # Cross-hardware (AMD GPU) & ICU forwarder compatibility
            "amd_ags_x64.dll",
            "amd_ags_x64.so",
            "atidxx64.dll",
            "amdxc64.dll",
            "icuin.dll",
            # System browser URL protocol handler (wine.inf http/https/mailto)
            "winebrowser.exe",
            # Kernel drivers (.sys -> Fase 6D; conservative per spec)
            "http.sys",
            "netio.sys",
            "ksecdd.sys",
            "cng.sys",
            "tdi.sys",
            "scsiport.sys",
            "usbd.sys",
            "wmilib.sys",
            # VC++ / OpenMP / WinRT C++ runtime siblings (conservative for gameplay/DLC)
            "vcomp140.dll",
            "msvcp_win.dll",
            "msvcp140_atomic_wait.dll",
            "msvcp140_codecvt_ids.dll",
            "vccorlib140.dll",
            # UI glyph font required by wine.inf [FontsNT]
            "marlett.ttf",
            # Crypto / WinTrust / Anti-Cheat providers (conservative late-load keep)
            "dssenh.dll",
            "softpub.dll",
            "mssign32.dll",
            "mssip32.dll",
            "mscat32.dll",
            "cryptdll.dll",
            "initpki.dll",
            "fltlib.dll",
            # Audio / Media / CEF / RichEdit / Crashpad / Net (conservative late-load keep)
            "audioses.dll",
            "hrtfapo.dll",
            "mferror.dll",
            "iertutil.dll",
            "msls31.dll",
            "wer.dll",
            "faultrep.dll",
            "websocket.dll",
            "dhcpcsvc6.dll",
            "rstrtmgr.dll",
            # Tiny Win32 forwarders / core helpers (scheduled for Fase 1A Rust)
            "icmp.dll",
            "security.dll",
            "sfc.dll",
            "sfc_os.dll",
            "wmi.dll",
            "lz32.dll",
            "shfolder.dll",
            "atlthunk.dll",
            "iprop.dll",
            "profapi.dll",
            "winsta.dll",
            "sxs.dll",
            "apphelp.dll",
            "opencl.dll",
        }
    )
)

# Authoritative Fase 0 candidate list from TODO.md
PHASE0_CANDIDATES: frozenset[str] = frozenset(
    {
        # Admin/CLI EXEs & COM
        "winecfg.exe",
        "dllhost.exe",
        "taskmgr.exe",
        "regedit.exe",
        "wineconsole.exe",
        "winebrowser.exe",
        "tasklist.exe",
        "msidb.exe",
        "belauncher.exe",
        "winepath.exe",
        "wuauserv.exe",
        "winmgmt.exe",
        "taskkill.exe",
        "runas.exe",
        "winver.exe",
        "setx.exe",
        "ngen.exe",
        "dpvsetup.exe",
        "dpnsvr.exe",
        "dplaysvr.exe",
        "control.exe",
        "attrib.exe",
        "chcp.com",
        "unlodctr.exe",
        "servicemodelreg.exe",
        "regini.exe",
        "icinfo.exe",
        "getminidump.exe",
        "dotnetfx35.exe",
        "certutil.exe",
        "aspnet_regiis.exe",
        "arp.exe",
        # OCX / TLB / AX
        "msisys.ocx",
        "msscript.ocx",
        "activeds.tlb",
        "ksproxy.ax",
        # Tiny zero-hit DLL candidates
        "cdosys.dll",
        "difxapi.dll",
        "inkobj.dll",
        "wing32.dll",
        "vga.dll",
        "fntcache.dll",
        "sensapi.dll",
        "amsi.dll",
        "acledit.dll",
        "avicap32.dll",
        "msimsg.dll",
        "igd10iumd64.dll",
        "nvcuda.dll",
        "rsabase.dll",
        "srvsvc.dll",
        "wevtsvc.dll",
        "comcat.dll",
        "connect.dll",
        "authz.dll",
        # Field check item (absent from dist, kept for reference)
        "actxprxy.dll",
    }
)


@dataclass(frozen=True)
class DistEntry:
    name: str  # lowercase basename
    rel_path: str
    category: str
    ext: str
    size_bytes: int


@dataclass
class AuditRecord:
    entry: DistEntry
    bucket: str  # "ember1_dead" | "ember2_rust_rewrite" | "ember3_core_or_conservative"
    reason: str
    game_hits: list[str] = field(default_factory=list)
    internal_dependents: list[str] = field(default_factory=list)
    runtime_hits: list[str] = field(default_factory=list)
    wine_inf_sections: list[str] = field(default_factory=list)
    in_seed: bool = False
    code_refs: list[str] = field(default_factory=list)


def inventory_dist_files(runner_dir: Path) -> list[DistEntry]:
    """Inventory all Wine files under x86_64-windows, x86_64-unix, and share/wine/{nls,fonts,winmd}."""
    files_root = runner_dir / "files"
    targets = [
        ("x86_64-windows", files_root / "lib/wine/x86_64-windows"),
        ("x86_64-unix", files_root / "lib/wine/x86_64-unix"),
        ("share/wine/nls", files_root / "share/wine/nls"),
        ("share/wine/fonts", files_root / "share/wine/fonts"),
        ("share/wine/winmd", files_root / "share/wine/winmd"),
    ]
    out: list[DistEntry] = []
    for category, directory in targets:
        if not directory.is_dir():
            continue
        for p in sorted(directory.iterdir(), key=lambda x: x.name.lower()):
            if not p.is_file() or p.is_symlink():
                continue
            rel = str(p.relative_to(runner_dir))
            out.append(
                DistEntry(
                    name=p.name.lower(),
                    rel_path=rel,
                    category=category,
                    ext=p.suffix.lower(),
                    size_bytes=p.stat().st_size,
                )
            )
    return out


def _is_virtual_api_set(name: str) -> bool:
    return name.startswith("api-ms-win-") or name.startswith("ext-ms-")


def parse_pe_deps(readobj_stdout: str) -> tuple[set[str], set[str], set[str]]:
    """Return (hard_imports, delay_imports, forwarders) as lowercase basenames."""
    hard: set[str] = set()
    delay: set[str] = set()
    forwarders: set[str] = set()
    section: str | None = None

    for line in readobj_stdout.splitlines():
        stripped = line.strip()
        if stripped.startswith("DelayImport {"):
            section = "delay"
            continue
        if stripped.startswith("Import {"):
            section = "import"
            continue
        if stripped.startswith("Export {"):
            section = "export"
            continue
        if stripped == "}":
            section = None
            continue

        if section in ("import", "delay"):
            m = _IMPORT_RE.match(stripped)
            if not m:
                continue
            name = m.group(1).lower()
            if _is_virtual_api_set(name):
                continue
            if section == "import":
                hard.add(name)
            else:
                delay.add(name)
        elif section == "export":
            m = _FORWARD_RE.match(stripped)
            if not m:
                continue
            target = m.group(1).lower()
            if "." not in target:
                target = f"{target}.dll"
            if not _is_virtual_api_set(target):
                forwarders.add(target)

    return hard, delay, forwarders


def _is_pe_file(path: Path) -> bool:
    try:
        with path.open("rb") as fh:
            return fh.read(2) == b"MZ"
    except OSError:
        return False


def _read_pe_deps(path: Path) -> tuple[set[str], set[str], set[str]]:
    if not _is_pe_file(path):
        return set(), set(), set()
    try:
        proc = subprocess.run(
            ["llvm-readobj", "--coff-imports", "--coff-exports", str(path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            errors="replace",
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return set(), set(), set()
    if proc.returncode != 0 and not proc.stdout:
        return set(), set(), set()
    return parse_pe_deps(proc.stdout)


def scan_game_static_hits(config_path: Path, max_workers: int = 8) -> dict[str, set[str]]:
    """Scan all installed games' PE binaries for hard, delay, and forwarded dependencies."""
    hits: dict[str, set[str]] = defaultdict(set)
    if not config_path.is_file():
        return hits

    data = json.loads(config_path.read_text(encoding="utf-8"))
    installs = data.get("installs", [])
    work: list[tuple[str, Path]] = []

    for inst in installs:
        game_id = str(inst.get("id") or inst.get("game_id") or "").strip().lower()
        install_path_str = inst.get("install_path")
        if not game_id or not install_path_str:
            continue
        root = Path(install_path_str)
        if not root.is_dir():
            continue
        for dirpath, _dirnames, filenames in os.walk(root):
            base = Path(dirpath)
            for fname in filenames:
                p = base / fname
                if p.suffix.lower() in _PE_EXTS:
                    work.append((game_id, p))

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        future_map = {pool.submit(_read_pe_deps, p): game_id for game_id, p in work}
        for fut in as_completed(future_map):
            game_id = future_map[fut]
            hard, delay, fwd = fut.result()
            for dep in hard | delay | fwd:
                hits[dep].add(game_id)

    return hits


def scan_internal_pe_graph(
    win_dir: Path, max_workers: int = 8
) -> tuple[dict[str, set[str]], dict[str, set[str]]]:
    """Return (deps_by_mod, reverse_deps_by_mod) for Wine x86_64-windows PEs."""
    deps: dict[str, set[str]] = {}
    rev: dict[str, set[str]] = defaultdict(set)
    if not win_dir.is_dir():
        return deps, rev

    pe_files = [p for p in win_dir.iterdir() if p.is_file() and p.suffix.lower() in _PE_EXTS]
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        future_map = {pool.submit(_read_pe_deps, p): p.name.lower() for p in pe_files}
        for fut in as_completed(future_map):
            mod = future_map[fut]
            hard, delay, fwd = fut.result()
            all_deps = hard | delay | fwd
            deps[mod] = all_deps
            for dep in all_deps:
                rev[dep].add(mod)

    return deps, rev


def compute_internal_closure(
    roots: set[str], deps: dict[str, set[str]]
) -> dict[str, set[str]]:
    """Return mapping of reached dependency -> set of root/direct callers keeping it alive."""
    reached_by: dict[str, set[str]] = defaultdict(set)
    visited = set(roots)
    queue = list(roots)

    while queue:
        cur = queue.pop()
        for dep in deps.get(cur, ()):
            reached_by[dep].add(cur)
            if dep not in visited:
                visited.add(dep)
                queue.append(dep)

    return reached_by


def scan_wine_inf_refs(wine_inf: Path, names: set[str]) -> dict[str, list[str]]:
    """Return lowercase filename -> sorted list of non-commented wine.inf sections referencing it."""
    refs: dict[str, set[str]] = defaultdict(set)
    if not wine_inf.is_file():
        return {}

    names_lower = {n.lower() for n in names}
    current_section = "HEADER"
    text = wine_inf.read_text(encoding="utf-8", errors="replace")

    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(";"):
            continue
        sec_match = _SECTION_RE.match(stripped)
        if sec_match:
            current_section = sec_match.group(1).strip()
            continue
        low = stripped.lower()
        for tok in _TOKEN_SPLIT_RE.split(low):
            if tok and tok in names_lower:
                refs[tok].add(current_section)

    return {k: sorted(v) for k, v in refs.items()}


def scan_seed_refs(seed_path: Path) -> set[str]:
    """Return lowercase basenames referenced in seed.bin.zlib copies[]."""
    if not seed_path.is_file():
        return set()
    raw = seed_path.read_bytes()
    payload = zlib.decompress(raw)
    if not payload.startswith(_SEED_MAGIC):
        return set()
    offset = len(_SEED_MAGIC)
    meta_len = struct.unpack_from("<I", payload, offset)[0]
    meta = json.loads(payload[offset + 4 : offset + 4 + meta_len].decode("utf-8"))
    refs: set[str] = set()
    for entry in meta.get("copies", []):
        if isinstance(entry, list) and len(entry) >= 3:
            refs.add(str(entry[2]).lower())
    return refs


def scan_code_refs(repo_root: Path, names: set[str]) -> dict[str, list[str]]:
    """Scan src/ and rules/ for explicit filename references."""
    refs: dict[str, set[str]] = defaultdict(set)
    names_lower = {n.lower() for n in names}
    for sub in ("src", "rules"):
        base = repo_root / sub
        if not base.is_dir():
            continue
        for p in base.rglob("*"):
            if not p.is_file() or p.suffix.lower() not in (".rs", ".json", ".toml", ".sh", ".py"):
                continue
            try:
                text = p.read_text(encoding="utf-8", errors="ignore").lower()
            except OSError:
                continue
            rel = str(p.relative_to(repo_root))
            for tok in _TOKEN_SPLIT_RE.split(text):
                if tok and tok in names_lower:
                    refs[tok].add(rel)
    return {k: sorted(v) for k, v in refs.items()}


class InotifyOpenWatcher:
    """Zero-ptrace Linux inotify(IN_OPEN) directory watcher using libc via ctypes."""

    def __init__(self, dirs: list[Path]) -> None:
        self._dirs = [d for d in dirs if d.is_dir()]
        self._libc = ctypes.CDLL("libc.so.6", use_errno=True)
        self._fd = -1
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._hits: set[str] = set()
        self._wd_to_dir: dict[int, Path] = {}

    def __enter__(self) -> InotifyOpenWatcher:
        fd = self._libc.inotify_init1(_IN_NONBLOCK)
        if fd < 0:
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err), "inotify_init1")
        self._fd = fd
        for d in self._dirs:
            wd = self._libc.inotify_add_watch(fd, os.fsencode(str(d)), _IN_OPEN)
            if wd < 0:
                err = ctypes.get_errno()
                raise OSError(err, os.strerror(err), str(d))
            self._wd_to_dir[wd] = d
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="inotify-open", daemon=True)
        self._thread.start()
        return self

    def __exit__(self, _exc_type, _exc, _tb) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
        if self._fd >= 0:
            try:
                os.close(self._fd)
            except OSError:
                pass
            self._fd = -1

    def _read_available(self) -> None:
        if self._fd < 0:
            return
        while True:
            try:
                buf = os.read(self._fd, 65536)
            except BlockingIOError:
                break
            except OSError as exc:
                if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                    break
                break
            if not buf:
                break
            offset = 0
            total = len(buf)
            new_hits: list[str] = []
            while offset + _INOTIFY_EVENT_HDR.size <= total:
                _wd, _mask, _cookie, name_len = _INOTIFY_EVENT_HDR.unpack_from(buf, offset)
                offset += _INOTIFY_EVENT_HDR.size
                if name_len > 0 and offset + name_len <= total:
                    raw_name = buf[offset : offset + name_len].split(b"\x00", 1)[0]
                    if raw_name:
                        new_hits.append(os.fsdecode(raw_name).lower())
                offset += name_len
            if new_hits:
                with self._lock:
                    self._hits.update(new_hits)

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                ready, _, _ = select.select([self._fd], [], [], 0.05)
            except (OSError, ValueError):
                break
            if ready:
                self._read_available()
        # Final drain so events queued right before stop are never lost.
        self._read_available()

    def drain_hits(self) -> set[str]:
        self._read_available()
        with self._lock:
            out = set(self._hits)
            self._hits.clear()
            return out


def snapshot_proc_hits(known_names: set[str], proc_root: Path = Path("/proc")) -> set[str]:
    """Sample /proc/<pid>/{maps,fd,cmdline} for known basenames, tolerating exiting PIDs."""
    hits: set[str] = set()
    known = {n.lower() for n in known_names}
    if not known or not proc_root.is_dir():
        return hits

    try:
        entries = list(os.scandir(proc_root))
    except OSError:
        return hits

    for entry in entries:
        if not entry.name.isdigit():
            continue
        pid_dir = Path(entry.path)

        # /proc/<pid>/maps
        try:
            maps_text = (pid_dir / "maps").read_text(encoding="utf-8", errors="ignore")
            for line in maps_text.splitlines():
                if "/" not in line:
                    continue
                path_part = line.rsplit(None, 1)[-1]
                base = os.path.basename(path_part).lower()
                if base in known:
                    hits.add(base)
        except OSError:
            pass

        # /proc/<pid>/cmdline
        try:
            raw_cmd = (pid_dir / "cmdline").read_bytes()
            if raw_cmd:
                for tok in _TOKEN_SPLIT_RE.split(raw_cmd.decode("utf-8", errors="ignore").lower()):
                    if tok in known:
                        hits.add(tok)
        except OSError:
            pass

        # /proc/<pid>/fd/*
        fd_dir = pid_dir / "fd"
        try:
            with os.scandir(fd_dir) as fd_it:
                for fd_entry in fd_it:
                    try:
                        target = os.readlink(fd_entry.path)
                    except OSError:
                        continue
                    base = os.path.basename(target).lower()
                    if base in known:
                        hits.add(base)
        except OSError:
            pass

    return hits


def run_e2e_with_monitoring(
    runner_dir: Path,
    known_names: set[str],
    duration: int,
    games_filter: str | None = None,
    poll_interval: float = 0.05,
) -> tuple[dict[str, set[str]], dict[str, set[str]], int]:
    """Run e2e-games-test.py capturing separate /proc hits and IN_OPEN hits per game."""
    watch_dirs = [
        runner_dir / "files/lib/wine/x86_64-windows",
        runner_dir / "files/lib/wine/x86_64-unix",
        runner_dir / "files/share/wine",
        runner_dir / "files/share/wine/nls",
        runner_dir / "files/share/wine/fonts",
        runner_dir / "files/share/wine/winmd",
    ]
    cmd = [
        sys.executable,
        str(REPO_ROOT / "scripts/e2e-games-test.py"),
        "--runner",
        str(runner_dir),
        "--duration",
        str(duration),
    ]
    if games_filter:
        cmd.extend(["--games", games_filter])

    proc_hits_map: dict[str, set[str]] = defaultdict(set)
    ino_hits_map: dict[str, set[str]] = defaultdict(set)
    current_game = "bootstrap"
    game_lock = threading.Lock()
    stop_poll = threading.Event()

    with InotifyOpenWatcher(watch_dirs) as watcher:

        def _poller() -> None:
            while not stop_poll.is_set():
                p_hits = snapshot_proc_hits(known_names)
                i_hits = watcher.drain_hits() & known_names
                if p_hits or i_hits:
                    with game_lock:
                        g = current_game
                        for name in p_hits:
                            proc_hits_map[name].add(g)
                        for name in i_hits:
                            ino_hits_map[name].add(g)
                stop_poll.wait(poll_interval)

        poll_thread = threading.Thread(target=_poller, name="proc-poller", daemon=True)
        poll_thread.start()

        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
            bufsize=1,
        )
        assert proc.stdout is not None
        try:
            for line in proc.stdout:
                sys.stdout.write(line)
                sys.stdout.flush()
                m = _E2E_GAME_RE.match(line)
                if m:
                    leftover = watcher.drain_hits() & known_names
                    with game_lock:
                        for name in leftover:
                            ino_hits_map[name].add(current_game)
                        current_game = m.group(1).lower()
            rc = proc.wait()
        finally:
            stop_poll.set()
            poll_thread.join(timeout=3.0)
            tail = watcher.drain_hits() & known_names
            with game_lock:
                for name in tail:
                    ino_hits_map[name].add(current_game)

    return proc_hits_map, ino_hits_map, rc


def classify_entries(
    entries: list[DistEntry],
    game_hits: dict[str, set[str]],
    internal_closure: dict[str, set[str]],
    runtime_hits: dict[str, set[str]],
    wine_inf_refs: dict[str, list[str]],
    seed_refs: set[str],
    phase0_candidates: set[str],
    conservative_keep: set[str],
    code_refs: dict[str, list[str]] | None = None,
) -> list[AuditRecord]:
    """Classify each dist entry into ember1_dead, ember2_rust_rewrite, or ember3_core_or_conservative."""
    code_refs = code_refs or {}
    records: list[AuditRecord] = []

    for entry in entries:
        n = entry.name
        gh = sorted(game_hits.get(n, set()))
        idep = sorted(internal_closure.get(n, set()))
        rh = sorted(runtime_hits.get(n, set()))
        inf_sec = sorted(wine_inf_refs.get(n, []))
        in_seed = n in seed_refs
        crefs = sorted(code_refs.get(n, []))

        is_used = bool(gh or idep or rh or crefs)

        # Keep ALL 24 NLS codepages and locale bitmap fonts from win32u/font.c conservatively
        if entry.category in ("share/wine/nls", "share/wine/fonts"):
            bucket = "ember3_core_or_conservative"
            reason = "locale_or_font_keep"
        elif n in conservative_keep:
            bucket = "ember3_core_or_conservative"
            if n in ALREADY_RUST_FILES:
                reason = "already_rust"
            elif n in CORE_RUNTIME_EXES:
                reason = "core_runtime"
            else:
                reason = "conservative_keep"
        elif n in phase0_candidates:
            if is_used:
                bucket = "ember2_rust_rewrite"
                reason = "active_phase0_candidate"
            else:
                bucket = "ember1_dead"
                reason = "zero_hit_phase0_candidate"
        elif is_used:
            bucket = "ember3_core_or_conservative"
            reason = "active_used"
        else:
            bucket = "ember1_dead"
            reason = "zero_hit"

        records.append(
            AuditRecord(
                entry=entry,
                bucket=bucket,
                reason=reason,
                game_hits=gh,
                internal_dependents=idep,
                runtime_hits=rh,
                wine_inf_sections=inf_sec,
                in_seed=in_seed,
                code_refs=crefs,
            )
        )

    return records


def _fmt_kib(size_bytes: int) -> str:
    return f"{size_bytes / 1024:.1f}K"


def render_markdown_report(records: list[AuditRecord], meta: dict[str, object]) -> str:
    """Render full human-readable Fase 0 triage report in Markdown."""
    by_bucket: dict[str, list[AuditRecord]] = defaultdict(list)
    for r in records:
        by_bucket[r.bucket].append(r)

    lines: list[str] = [
        "# Dolphin Proton — Fase 0 Full Dead-Weight Audit Report",
        "",
        f"- **Runner:** `{meta.get('runner', '')}`",
        f"- **Timestamp:** `{meta.get('timestamp', '')}`",
        f"- **Runtime E2E Executed:** `{meta.get('ran_e2e', False)}` (rc={meta.get('e2e_rc', 'n/a')})",
        f"- **Total Inventoried Files:** `{len(records)}` ({sum(r.entry.size_bytes for r in records) / 1048576:.2f} MiB)",
        "",
        "## Summary by Bucket",
        "",
        "| Bucket | Files | Size (MiB) |",
        "|---|---:|---:|",
    ]
    for bucket in ("ember1_dead", "ember2_rust_rewrite", "ember3_core_or_conservative"):
        group = by_bucket[bucket]
        lines.append(
            f"| `{bucket}` | {len(group)} | {sum(r.entry.size_bytes for r in group) / 1048576:.2f} |"
        )

    lines.extend(
        [
            "",
            "## Ember 1 — Dead (0 Static / Closure / Runtime / Code Hits)",
            "",
            "> **Safety note:** Verify `wine.inf` sections (`[Services]`, `[RegisterDllsSection]`, `[NlsFiles]`, `[WinmdFiles]`, `[Fonts]`) and `in_seed` before disabling/pruning.",
            "",
            "| Category | File | Size | `wine.inf` Sections | In Seed | Reason |",
            "|---|---|---:|---|---|---|",
        ]
    )
    for r in sorted(by_bucket["ember1_dead"], key=lambda x: (x.entry.category, -x.entry.size_bytes, x.entry.name)):
        inf_str = ", ".join(r.wine_inf_sections) if r.wine_inf_sections else "-"
        lines.append(
            f"| `{r.entry.category}` | `{r.entry.name}` | {_fmt_kib(r.entry.size_bytes)} | {inf_str} | {'Y' if r.in_seed else '-'} | `{r.reason}` |"
        )

    lines.extend(
        [
            "",
            "## Ember 2 — Active Fase 0 Candidates (`#![no_std]` Rust Rewrite)",
            "",
            "| Category | File | Size | Game Hits | Runtime Hits | Internal Dep | `wine.inf` | Code Refs |",
            "|---|---|---:|---|---|---|---|---|",
        ]
    )
    ember2 = sorted(by_bucket["ember2_rust_rewrite"], key=lambda x: (-x.entry.size_bytes, x.entry.name))
    if not ember2:
        lines.append("| - | *(none)* | - | - | - | - | - | - |")
    else:
        for r in ember2:
            lines.append(
                f"| `{r.entry.category}` | `{r.entry.name}` | {_fmt_kib(r.entry.size_bytes)} | "
                f"{','.join(r.game_hits) or '-'} | {','.join(r.runtime_hits) or '-'} | "
                f"{','.join(r.internal_dependents[:4]) or '-'} | {','.join(r.wine_inf_sections) or '-'} | "
                f"{','.join(r.code_refs[:3]) or '-'} |"
            )

    lines.extend(
        [
            "",
            "## Ember 3 — Core / Heavy / Conservative Keep (Fase 1–6)",
            "",
            "| Category | File | Size | Reason | Game Hits | Runtime Hits | `wine.inf` |",
            "|---|---|---:|---|---|---|---|",
        ]
    )
    for r in sorted(by_bucket["ember3_core_or_conservative"], key=lambda x: (x.entry.category, -x.entry.size_bytes, x.entry.name)):
        lines.append(
            f"| `{r.entry.category}` | `{r.entry.name}` | {_fmt_kib(r.entry.size_bytes)} | `{r.reason}` | "
            f"{','.join(r.game_hits[:5]) or '-'} | {','.join(r.runtime_hits[:5]) or '-'} | "
            f"{','.join(r.wine_inf_sections) or '-'} |"
        )

    lines.extend(
        [
            "",
            "## Field Findings Note",
            "",
            "- `actxprxy.dll`: absent from baseline `dist/`; verify manually on fresh-prefix WuWa login webview (`KRWebClient.exe` / built-in vs system browser).",
            "- `c_10000.nls`: absent from baseline `dist/`; verify manually on fresh-prefix HSR startup + `ZFGameBrowser`.",
            "",
        ]
    )
    return "\n".join(lines)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit Dolphin Proton dist/ usage (static + inotify/proc).")
    parser.add_argument("--runner", type=Path, required=True, help="Path to unpacked Dolphin-Proton runner.")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG, help="Dolphin Launcher config.json.")
    parser.add_argument("--run-e2e", action="store_true", help="Run e2e-games-test.py under inotify + /proc monitoring.")
    parser.add_argument("--e2e-duration", type=int, default=30, help="Per-game E2E duration in seconds.")
    parser.add_argument("--games", default=None, help="Optional comma-separated game IDs for --run-e2e.")
    parser.add_argument("--out-json", type=Path, required=True, help="Output JSON report path.")
    parser.add_argument("--out-md", type=Path, required=True, help="Output Markdown report path.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    runner_dir = args.runner.resolve()
    entries = inventory_dist_files(runner_dir)
    known_names = {e.name for e in entries}

    print(f"[audit] inventoried {len(entries)} files in {runner_dir}")
    game_hits = scan_game_static_hits(args.config)
    print(f"[audit] static 14-game scan found {len(game_hits)} unique imported modules")

    deps, _rev = scan_internal_pe_graph(runner_dir / "files/lib/wine/x86_64-windows")
    wine_inf_refs = scan_wine_inf_refs(runner_dir / "files/share/wine/wine.inf", known_names)
    seed_refs = scan_seed_refs(runner_dir / "files/share/dolphin-prefix-seed/seed.bin.zlib")
    code_refs = scan_code_refs(REPO_ROOT, known_names)

    proc_hits_map: dict[str, set[str]] = {}
    ino_hits_map: dict[str, set[str]] = {}
    runtime_hits: dict[str, set[str]] = defaultdict(set)
    e2e_rc: int | str = "skipped"
    if args.run_e2e:
        print(f"[audit] running e2e-games-test.py (duration={args.e2e_duration}s) under inotify + /proc...")
        proc_hits_map, ino_hits_map, e2e_rc = run_e2e_with_monitoring(
            runner_dir=runner_dir,
            known_names=known_names,
            duration=args.e2e_duration,
            games_filter=args.games,
        )
        # Exclude bulk seed-copy IN_OPEN events from runtime_hits so dead files copied into
        # prefix by seed.bin.zlib are NOT falsely treated as executed/loaded.
        for name, games in proc_hits_map.items():
            runtime_hits[name].update(games)
        for name, games in ino_hits_map.items():
            if name not in seed_refs:
                runtime_hits[name].update(games)
        print(
            f"[audit] runtime scan finished (rc={e2e_rc}, "
            f"proc_hits={len(proc_hits_map)}, inotify_hits={len(ino_hits_map)}, "
            f"effective_runtime={len(runtime_hits)})"
        )

    roots = (
        (set(game_hits.keys()) & known_names)
        | set(runtime_hits.keys())
        | (CONSERVATIVE_KEEP & known_names)
        | (set(code_refs.keys()) & known_names)
    )
    internal_closure = compute_internal_closure(roots, deps)

    records = classify_entries(
        entries=entries,
        game_hits=game_hits,
        internal_closure=internal_closure,
        runtime_hits=runtime_hits,
        wine_inf_refs=wine_inf_refs,
        seed_refs=seed_refs,
        phase0_candidates=PHASE0_CANDIDATES,
        conservative_keep=CONSERVATIVE_KEEP,
        code_refs=code_refs,
    )

    meta = {
        "runner": str(runner_dir),
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "ran_e2e": bool(args.run_e2e),
        "e2e_rc": e2e_rc,
        "e2e_duration": args.e2e_duration,
    }

    args.out_json.parent.mkdir(parents=True, exist_ok=True)
    args.out_json.write_text(
        json.dumps(
            {
                "meta": meta,
                "records": [
                    {
                        "name": r.entry.name,
                        "rel_path": r.entry.rel_path,
                        "category": r.entry.category,
                        "ext": r.entry.ext,
                        "size_bytes": r.entry.size_bytes,
                        "bucket": r.bucket,
                        "reason": r.reason,
                        "game_hits": r.game_hits,
                        "internal_dependents": r.internal_dependents,
                        "runtime_hits": r.runtime_hits,
                        "proc_hits": sorted(proc_hits_map.get(r.entry.name, set())),
                        "inotify_hits": sorted(ino_hits_map.get(r.entry.name, set())),
                        "wine_inf_sections": r.wine_inf_sections,
                        "in_seed": r.in_seed,
                        "code_refs": r.code_refs,
                    }
                    for r in records
                ],
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    args.out_md.parent.mkdir(parents=True, exist_ok=True)
    args.out_md.write_text(render_markdown_report(records, meta), encoding="utf-8")
    print(f"[audit] wrote {args.out_json} and {args.out_md}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
