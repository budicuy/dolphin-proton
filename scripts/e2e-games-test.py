#!/usr/bin/env python3
"""Sequential fresh-prefix end-to-end smoke test runner for Dolphin Launcher games.

Runs each installed game from Dolphin Launcher's config.json on a clean temporary
Wine/Proton prefix against a Dolphin-Proton runner directory or release tarball,
collects logs, flags missing DLLs or Wine critical errors, and cleans up every
prefix and /dev/shm directory after each game.
"""

from __future__ import annotations

import argparse
import base64
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG = Path.home() / ".config/dolphin-launcher/config.json"
DEFAULT_RULES_DIR = REPO_ROOT / "rules"
DEFAULT_RUNTIME_ROOT = Path.home() / ".local/share/dolphin-launcher/runtime"
DEFAULT_HUD_DIR = Path.home() / ".local/share/dolphin-launcher/dolphin-hud/current"
DEFAULT_WORK_DIR = Path("/tmp/dolphin-proton-e2e")
HUD_LIB_FILENAME = "libdolphin_hud.so"

# Constants mirrored from dolphin-launcher/crates/win32-bridges/src/silver_palace.rs
SILVER_PALACE_AES_KEY = b"vs0U9Jo1Iz3TpEfnTORHm7Eh"
SILVER_PALACE_AES_IV = b"1aORFg5tC2AT5MBM"
SILVER_PALACE_TICKET_KEY_TOKEN = "dnMwVTlKbzFJejNUcEVmblRPUkhtN0Vo"
SILVER_PALACE_LAUNCH_ENV = "official_global_release"

_DX_FLAGS = frozenset(
    {"-dx11", "-dx12", "-d3d11", "-d3d12", "-force-d3d11", "-force-d3d12"}
)
_VIRTUAL_IFACE_PREFIXES = (
    "docker",
    "br-",
    "veth",
    "virbr",
    "wg",
    "tailscale",
    "tun",
    "tap",
)
_HEX36_RE = re.compile(r"^[0-9a-f]{36}$")
_MAC_RE = re.compile(r"^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$")
_CRITICAL_PATTERNS = (
    ("err:module:import_dll", re.compile(r"err:module:import_dll", re.IGNORECASE)),
    ("loader_section", re.compile(r"loader_section", re.IGNORECASE)),
    ("page fault", re.compile(r"page fault", re.IGNORECASE)),
    ("OutOfMemory", re.compile(r"outofmemory", re.IGNORECASE)),
)
_MARKER_PATTERNS = {
    "dxvk": re.compile(r"(dxvk[:\s-]|d3d11swapchain|feature level\s+11_)", re.IGNORECASE),
    "vkd3d": re.compile(r"(vkd3d|d3d12_device)", re.IGNORECASE),
    "swapchain": re.compile(
        r"(swapchain|presenter|creating swapchain|\b\d{3,4}x\d{3,4}\b)", re.IGNORECASE
    ),
}

_STOP_REQUESTED = threading.Event()
_STOP_SIGNAL: int | None = None


def _handle_stop_signal(signum: int, _frame: Any) -> None:
    global _STOP_SIGNAL
    _STOP_SIGNAL = signum
    _STOP_REQUESTED.set()


def parse_versions_env(versions_path: Path) -> dict[str, str]:
    """Parse KEY=VALUE entries from versions.env."""
    values: dict[str, str] = {}
    if not versions_path.is_file():
        return values
    for raw in versions_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        values[k.strip()] = v.strip().strip('"').strip("'")
    return values


def auto_select_artifact(repo_root: Path = REPO_ROOT) -> tuple[str, Path]:
    """Select the newest matching release tarball or unpacked runner directory in dist/."""
    dist_dir = repo_root / "dist"
    versions = parse_versions_env(repo_root / "versions.env")
    tag = versions.get("DOLPHIN_PROTON_RELEASE_TAG", "")
    version_name = versions.get("DOLPHIN_PROTON_VERSION", "")

    if dist_dir.is_dir():
        tarballs = sorted(
            dist_dir.glob("Dolphin-Proton-*.tar.zst"),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        if tag:
            tagged = [p for p in tarballs if f"-{tag}-" in p.name]
            if tagged:
                return ("tarball", tagged[0])
        if tarballs:
            return ("tarball", tarballs[0])

        if version_name:
            candidate = dist_dir / version_name
            if (candidate / "proton").is_file():
                return ("runner", candidate)

        runners = sorted(
            (p for p in dist_dir.glob("dolphin-proton-*") if (p / "proton").is_file()),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        if runners:
            return ("runner", runners[0])

    raise FileNotFoundError(
        f"No Dolphin-Proton tarball or unpacked runner found in {dist_dir}. "
        "Pass --runner or --tarball explicitly."
    )


def extract_tarball_runner(tarball: Path, dest_dir: Path) -> Path:
    """Extract a .tar.zst Dolphin-Proton release archive and return its runner root."""
    if not tarball.is_file():
        raise FileNotFoundError(f"Tarball not found: {tarball}")
    if dest_dir.exists():
        shutil.rmtree(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    res = subprocess.run(
        ["tar", "--zstd", "-xf", str(tarball), "-C", str(dest_dir)],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(
            f"Failed extracting {tarball} (rc={res.returncode}): {res.stderr.strip()}"
        )
    if (dest_dir / "proton").is_file():
        return dest_dir
    for child in sorted(dest_dir.iterdir()):
        if child.is_dir() and (child / "proton").is_file():
            return child
    raise FileNotFoundError(f"Extracted archive {tarball} does not contain a proton executable")


def load_rule(rules_dir: Path, game_id: str) -> dict[str, Any]:
    """Load rules/<game_id>.json if present, else return an empty dict."""
    rule_path = rules_dir / f"{game_id.strip().lower()}.json"
    if not rule_path.is_file():
        return {}
    return json.loads(rule_path.read_text(encoding="utf-8"))


def unix_path_to_wine_z_drive(path: Path) -> str:
    """Convert an absolute POSIX path to a Wine z:\\... path."""
    raw = str(path.resolve())
    if not raw.startswith("/"):
        raise ValueError(f"Relative path cannot be converted to Wine z: path: {raw}")
    if "\x00" in raw:
        raise ValueError("Path contains NUL byte")
    return "z:" + raw.replace("/", "\\")


def _fallback_mac_from_udid(device_udid: str) -> str:
    digest = hashlib.sha256(device_udid.encode("utf-8")).digest()
    mac = bytearray(digest[:6])
    mac[0] = (mac[0] | 0x02) & ~0x01
    return ":".join(f"{b:02X}" for b in mac)


def _detect_host_mac_address(device_udid: str) -> str:
    net_root = Path("/sys/class/net")
    best_up: str | None = None
    best_any: str | None = None
    if net_root.is_dir():
        for entry in sorted(net_root.iterdir(), key=lambda p: p.name):
            name = entry.name
            if name == "lo" or name.startswith(_VIRTUAL_IFACE_PREFIXES):
                continue
            addr_file = entry / "address"
            if not addr_file.is_file():
                continue
            raw_addr = addr_file.read_text(encoding="utf-8", errors="ignore").strip()
            if not _MAC_RE.match(raw_addr):
                continue
            if all(part == "00" for part in raw_addr.split(":")):
                continue
            mac = raw_addr.upper()
            state_file = entry / "operstate"
            is_up = (
                state_file.is_file()
                and state_file.read_text(encoding="utf-8", errors="ignore").strip().lower()
                == "up"
            )
            if is_up and best_up is None:
                best_up = mac
            if best_any is None:
                best_any = mac
    return best_up or best_any or _fallback_mac_from_udid(device_udid)


def _encrypt_silver_palace_b64(plaintext: bytes) -> str:
    res = subprocess.run(
        [
            "openssl",
            "enc",
            "-aes-192-cbc",
            "-K",
            SILVER_PALACE_AES_KEY.hex(),
            "-iv",
            SILVER_PALACE_AES_IV.hex(),
            "-nosalt",
        ],
        input=plaintext,
        capture_output=True,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(
            f"openssl AES-192-CBC encryption failed (rc={res.returncode}): "
            f"{res.stderr.decode('utf-8', errors='replace').strip()}"
        )
    return base64.b64encode(res.stdout).decode("ascii")


def build_silver_palace_args(
    bridge_dir: Path,
    install_root: Path,
    shipping_exe: Path,
    user_args: list[str],
) -> list[str]:
    """Construct CLI arguments for dolphin-silver-palace-bridge.exe."""
    udid_path = bridge_dir / "device_udid.txt"
    device_udid = ""
    if udid_path.is_file():
        candidate = udid_path.read_text(encoding="utf-8", errors="ignore").strip().lower()
        if _HEX36_RE.match(candidate):
            device_udid = candidate
    if not device_udid:
        device_udid = secrets.token_hex(18)

    mac_address = _detect_host_mac_address(device_udid)
    session_uuid = secrets.token_hex(16)
    mem_name = f"SilverPalace_{session_uuid}"
    pipe_name = f"\\\\.\\pipe\\SPLauncher_{session_uuid}"
    key_b64 = _encrypt_silver_palace_b64(mem_name.encode("utf-8"))

    now = datetime.now()
    timestamp = int(now.timestamp())
    local_ts_ms = now.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    ticket = f"||{mac_address}|{local_ts_ms}|{SILVER_PALACE_TICKET_KEY_TOKEN}"

    wine_game_root = unix_path_to_wine_z_drive(install_root).rstrip("\\/")
    install_dir = f"{wine_game_root}\\SDKGamedata\\Paks"
    wine_shipping_exe = unix_path_to_wine_z_drive(shipping_exe)

    payload = {
        "DeviceUDID": device_udid,
        "InstallDir": install_dir,
        "IpcPipeName": pipe_name,
        "SubPlatform": "",
        "Ticket": ticket,
        "Timestamp": timestamp,
        "TrackId": "",
        "account": "",
        "env": SILVER_PALACE_LAUNCH_ENV,
    }
    payload_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    payload_b64 = _encrypt_silver_palace_b64(payload_bytes)

    args = [
        "--mem",
        mem_name,
        "--pipe",
        pipe_name,
        "--key",
        key_b64,
        "--payload",
        payload_b64,
        "--game",
        wine_shipping_exe,
    ]
    if user_args:
        args.append("--")
        args.extend(user_args)
    return args


def _parse_env_vars(raw: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    if not raw.strip():
        return parsed
    for token in shlex.split(raw):
        if "=" not in token:
            continue
        k, v = token.split("=", 1)
        k = k.strip()
        if k:
            parsed[k] = v
    return parsed


def _is_proton_log_enabled(raw: str | None) -> bool:
    if raw is None:
        return False
    trimmed = raw.strip()
    return bool(trimmed) and trimmed != "0" and trimmed.lower() != "false"


def _graphics_api_flag(game_id: str, api: str) -> str | None:
    gid = game_id.strip().lower()
    api_norm = api.strip().lower()
    if gid in {"wuwa", "aniimo"}:
        if api_norm == "dx11":
            return "-dx11"
        if api_norm == "dx12":
            return "-dx12"
    elif gid == "endfield":
        if api_norm == "dx11":
            return "-force-d3d11"
        if api_norm == "dx12":
            return "-force-d3d12"
    return None


def _resolve_effective_launch_args(
    rule_args: list[str],
    user_args: list[str],
    game_id: str,
    graphics_api: str,
    executable_path: Path,
    wuwa_quality: str,
    selected_optional_packages: list[str],
    use_nte_bridge: bool,
) -> list[str]:
    api_norm = (graphics_api or "auto").strip().lower()
    user_has_dx_flag = any(arg.strip().lower() in _DX_FLAGS for arg in user_args)

    merged: list[str] = []
    for arg in rule_args:
        if api_norm == "auto" and user_has_dx_flag and arg.strip().lower() in _DX_FLAGS:
            continue
        if arg not in merged:
            merged.append(arg)
    for arg in user_args:
        if arg not in merged:
            merged.append(arg)

    flag = _graphics_api_flag(game_id, api_norm)
    if flag is not None:
        merged = [arg for arg in merged if arg.strip().lower() not in _DX_FLAGS]
        merged.append(flag)

    gid = game_id.strip().lower()
    if gid == "nte" and not use_nte_bridge and executable_path.name.lower() == "htgame.exe":
        if not any("/game/" in arg.lower() for arg in merged):
            merged.append("/Game/LoginAndCreate/Map/Updater/Updater_P")
        if not any(arg.lower().startswith("-savewinpos") for arg in merged):
            merged.append("-SAVEWINPOS=1")
    elif gid == "wuwa" and not any(arg.lower().startswith("-krqlv") for arg in merged):
        pkgs_lower = {p.strip().lower() for p in selected_optional_packages}
        q_norm = (wuwa_quality or "").strip().lower()
        if q_norm in {"sd", "hd", "uhd"} and (not pkgs_lower or q_norm in pkgs_lower):
            merged.append(f"-krqlv={q_norm}")
        else:
            for tier in ("uhd", "hd", "sd"):
                if tier in pkgs_lower:
                    merged.append(f"-krqlv={tier}")
                    break
    return merged


def _merge_winedlloverrides(existing: str, additions: list[str]) -> str:
    entries: list[str] = []
    seen_keys: set[str] = set()
    for raw in existing.split(";"):
        item = raw.strip()
        if not item:
            continue
        key = item.split("=", 1)[0].strip().lower()
        entries.append(item)
        seen_keys.add(key)
    for raw in additions:
        item = raw.strip()
        if not item:
            continue
        key = item.split("=", 1)[0].strip().lower()
        if key not in seen_keys:
            entries.append(item)
            seen_keys.add(key)
    return ";".join(entries)


def _apply_shader_cache_env(env: dict[str, str], shader_dir: Path, raw_size_gb: Any) -> None:
    try:
        size_gb = int(raw_size_gb) if raw_size_gb is not None else 2
    except (TypeError, ValueError):
        size_gb = 2
    if size_gb <= 0:
        size_gb = 2
    size_bytes = size_gb * 1024 * 1024 * 1024

    env["STEAM_COMPAT_SHADER_PATH"] = str(shader_dir)
    env["__GL_SHADER_DISK_CACHE"] = "1"
    env["__GL_SHADER_DISK_CACHE_PATH"] = str(shader_dir / "nvidia")
    env["__GL_SHADER_DISK_CACHE_SIZE"] = str(size_bytes)
    env["MESA_SHADER_CACHE_DISABLE"] = "false"
    env["MESA_SHADER_CACHE_DIR"] = str(shader_dir / "mesa")
    env["MESA_SHADER_CACHE_MAX_SIZE"] = f"{size_gb}G"
    dxvk_dir = str(shader_dir / "dxvk")
    env["DXVK_SHADER_CACHE_PATH"] = dxvk_dir
    env["DXVK_STATE_CACHE_PATH"] = dxvk_dir
    env["VKD3D_SHADER_CACHE_PATH"] = str(shader_dir / "vkd3d")


def _apply_dolphin_hud_env(env: dict[str, str], hud_dir: Path) -> bool:
    lib_so = hud_dir / HUD_LIB_FILENAME
    if not lib_so.is_file():
        return False

    env["DOLPHIN_HUD"] = "1"

    hud_dir_str = str(hud_dir)
    vk_parts = [
        p.strip()
        for p in env.get("VK_ADD_IMPLICIT_LAYER_PATH", "").split(":")
        if p.strip() and p.strip() != hud_dir_str
    ]
    vk_parts.append(hud_dir_str)
    env["VK_ADD_IMPLICIT_LAYER_PATH"] = ":".join(vk_parts)

    lib_so_str = str(lib_so)
    preload_parts = [lib_so_str]
    for raw in re.split(r"[: \t]+", env.get("LD_PRELOAD", "")):
        entry = raw.strip()
        if not entry:
            continue
        if Path(entry).name == HUD_LIB_FILENAME or entry in preload_parts:
            continue
        preload_parts.append(entry)
    env["LD_PRELOAD"] = ":".join(preload_parts)
    return True


def resolve_game_plan(
    install: dict[str, Any],
    rule: dict[str, Any],
    runtime_root: Path,
    hud_dir: Path,
    prefix_dir: Path,
    log_dir: Path,
    host_env: dict[str, str],
) -> dict[str, Any]:
    """Resolve executable, arguments, env vars, drive mappings, and rule actions for one game."""
    install_id = str(install.get("id") or install.get("game_id") or "").strip()
    game_id = str(install.get("game_id") or install_id).strip().lower()
    display_name = str(install.get("display_name") or install_id)
    settings = install.get("settings") or {}

    raw_install_path = str(install.get("install_path") or "").strip()
    raw_exec_path = str(install.get("executable_path") or "").strip()
    if not raw_exec_path:
        raise ValueError(f"Game '{install_id}' is missing executable_path")

    executable_path = Path(raw_exec_path)
    install_path = Path(raw_install_path) if raw_install_path else executable_path.parent
    if not executable_path.exists():
        raise FileNotFoundError(f"Game '{install_id}' executable not found: {executable_path}")

    defaults = rule.get("defaults") or {}
    default_wayland = bool(defaults.get("wayland", False))
    default_graphics_api = str(defaults.get("graphics_api") or "auto")
    rule_launch_args = [str(a) for a in (rule.get("launch_args") or [])]
    rule_env = {str(k): str(v) for k, v in (rule.get("env") or {}).items()}
    proton_override_env = {
        str(k): str(v)
        for k, v in (
            ((rule.get("runner_overrides") or {}).get("dolphin_proton") or {}).get("env") or {}
        ).items()
    }
    rule_unset_env = [str(k) for k in (rule.get("unset_env") or [])]
    rule_dll_overrides = [str(v) for v in (rule.get("dll_overrides") or [])]
    ensure_files = list(rule.get("ensure_files") or [])
    prefix_symlinks = list(rule.get("prefix_symlinks") or [])

    user_env = _parse_env_vars(str(settings.get("env_vars") or ""))
    env: dict[str, str] = dict(host_env)
    env.pop("WINEPREFIX", None)

    _apply_shader_cache_env(
        env, prefix_dir / "shadercache", settings.get("shader_cache_size_gb", 2)
    )
    env.update(rule_env)
    env.update(proton_override_env)
    env.update(user_env)

    unset_env: list[str] = []
    for key in rule_unset_env:
        env.pop(key, None)
        if key not in unset_env:
            unset_env.append(key)

    raw_wayland = settings.get("enable_wayland")
    enable_wayland = default_wayland if raw_wayland is None else bool(raw_wayland)
    if enable_wayland and env.get("WAYLAND_DISPLAY", "").strip():
        env.setdefault("PROTON_ENABLE_WAYLAND", "1")
    elif not enable_wayland and "PROTON_ENABLE_WAYLAND" not in user_env:
        env.pop("PROTON_ENABLE_WAYLAND", None)
        if "PROTON_ENABLE_WAYLAND" not in unset_env:
            unset_env.append("PROTON_ENABLE_WAYLAND")

    hud_enabled = bool(settings.get("dolphin_hud", False))
    hud_active = _apply_dolphin_hud_env(env, hud_dir) if hud_enabled else False

    if rule_dll_overrides:
        env["WINEDLLOVERRIDES"] = _merge_winedlloverrides(
            env.get("WINEDLLOVERRIDES", ""), rule_dll_overrides
        )

    if _is_proton_log_enabled(env.get("PROTON_LOG")) and not env.get("PROTON_LOG_DIR", "").strip():
        env["PROTON_LOG_DIR"] = str(log_dir)

    env["STEAM_COMPAT_DATA_PATH"] = str(prefix_dir)
    env.setdefault(
        "STEAM_COMPAT_CLIENT_INSTALL_PATH",
        str(Path.home() / ".local/share/Steam"),
    )

    raw_user_args = shlex.split(str(settings.get("launch_args") or ""))
    configured_api = str(settings.get("graphics_api") or "").strip() or default_graphics_api
    exe_name_lower = executable_path.name.lower()
    use_nte_bridge = game_id == "nte" and exe_name_lower == "htgame.exe"
    effective_args = _resolve_effective_launch_args(
        rule_args=rule_launch_args,
        user_args=raw_user_args,
        game_id=game_id,
        graphics_api=configured_api,
        executable_path=executable_path,
        wuwa_quality=str(settings.get("wuwa_quality") or ""),
        selected_optional_packages=[
            str(p) for p in (install.get("selected_optional_packages") or [])
        ],
        use_nte_bridge=use_nte_bridge,
    )

    drive_mappings: dict[str, Path] = {"g:": install_path}
    bridge_kind: str | None = None
    tracked_child_exe: str | None = None
    launch_exe = executable_path
    working_dir = executable_path.parent
    launch_args = effective_args

    if use_nte_bridge:
        nte_launcher_dir = runtime_root / "nte-launcher"
        nte_runtime_dir = nte_launcher_dir / "NTEGlobal"
        bridge_exe = nte_runtime_dir / "NTEGlobalGame.exe"
        sdk_dll = nte_runtime_dir / "WPGameClientSDK_64.dll"
        if not bridge_exe.is_file() or not sdk_dll.is_file():
            raise FileNotFoundError(
                f"NTE login runtime missing under {nte_runtime_dir} "
                "(expected NTEGlobalGame.exe and WPGameClientSDK_64.dll)"
            )
        launch_exe = bridge_exe
        working_dir = nte_runtime_dir
        launch_args = ["/launcher", *effective_args]
        drive_mappings["h:"] = runtime_root
        bridge_kind = "nte"
        tracked_child_exe = "HTGame.exe"
    elif game_id == "endfield" and exe_name_lower == "endfield.exe":
        endfield_dir = runtime_root / "endfield-launcher"
        bridge_exe = endfield_dir / "dolphin-endfield-bridge.exe"
        games_exe = endfield_dir / "Games.exe"
        if not bridge_exe.is_file() or not games_exe.is_file():
            raise FileNotFoundError(
                f"Endfield bridge runtime missing under {endfield_dir} "
                "(expected dolphin-endfield-bridge.exe and Games.exe)"
            )
        launch_exe = bridge_exe
        working_dir = executable_path.parent
        launch_args = [
            "--parent",
            unix_path_to_wine_z_drive(games_exe),
            "--game",
            unix_path_to_wine_z_drive(executable_path),
        ]
        if effective_args:
            launch_args.append("--")
            launch_args.extend(effective_args)
        drive_mappings["h:"] = endfield_dir
        bridge_kind = "endfield"
    elif game_id == "silver_palace" and exe_name_lower in {
        "silverpalaceclient-win64-shipping.exe",
        "silverpalaceclient.exe",
    }:
        bridge_dir = runtime_root / "silver-palace-bridge"
        bridge_exe = bridge_dir / "dolphin-silver-palace-bridge.exe"
        if not bridge_exe.is_file():
            raise FileNotFoundError(f"Silver Palace bridge missing: {bridge_exe}")
        shipping_candidate = (
            install_path
            / "SilverPalace/Binaries/Win64/SilverPalaceClient-Win64-Shipping.exe"
        )
        if exe_name_lower == "silverpalaceclient.exe" and shipping_candidate.is_file():
            shipping_exe = shipping_candidate
        else:
            shipping_exe = executable_path
        launch_exe = bridge_exe
        working_dir = shipping_exe.parent
        launch_args = build_silver_palace_args(
            bridge_dir=bridge_dir,
            install_root=install_path,
            shipping_exe=shipping_exe,
            user_args=effective_args,
        )
        drive_mappings["h:"] = bridge_dir
        bridge_kind = "silver_palace"

    shm_dir = Path(f"/dev/shm/dolphin-proton-e2e-{install_id}")

    return {
        "id": install_id,
        "game_id": game_id,
        "display_name": display_name,
        "install_path": install_path,
        "raw_executable": executable_path,
        "executable": launch_exe,
        "working_dir": working_dir,
        "args": launch_args,
        "env": env,
        "unset_env": unset_env,
        "drive_mappings": drive_mappings,
        "ensure_files": ensure_files,
        "prefix_symlinks": prefix_symlinks,
        "bridge_kind": bridge_kind,
        "tracked_child_exe": tracked_child_exe,
        "enable_wayland": enable_wayland,
        "dolphin_hud": hud_active,
        "prefix_dir": prefix_dir,
        "log_dir": log_dir,
        "shm_dir": shm_dir,
    }


def analyze_log(log_text: str, exit_code: int | None, timed_out: bool) -> dict[str, Any]:
    """Analyze combined game/Proton logs and classify the run as PASS, WARN, or FAIL."""
    markers = {name: bool(pat.search(log_text)) for name, pat in _MARKER_PATTERNS.items()}
    critical_errors: dict[str, int] = {}
    missing_dlls: list[str] = []

    for label, pat in _CRITICAL_PATTERNS:
        matches = pat.findall(log_text)
        if matches:
            critical_errors[label] = len(matches)

    if critical_errors.get("err:module:import_dll"):
        for line in log_text.splitlines():
            if "err:module:import_dll" in line.lower():
                missing_dlls.append(line.strip())
                if len(missing_dlls) >= 10:
                    break

    missing_dll_count = critical_errors.get("err:module:import_dll", 0)
    total_critical = sum(critical_errors.values())

    if not timed_out or missing_dll_count > 0:
        status = "FAIL"
    elif total_critical > 0:
        status = "WARN"
    else:
        status = "PASS"

    return {
        "status": status,
        "timed_out": timed_out,
        "exit_code": exit_code,
        "log_lines": len(log_text.splitlines()),
        "markers": markers,
        "critical_errors": critical_errors,
        "missing_dlls": missing_dlls,
    }


def _kill_wineserver(runner_dir: Path, pfx_dir: Path) -> None:
    wineserver = runner_dir / "files/bin/wineserver"
    if not wineserver.is_file() or not pfx_dir.is_dir():
        return
    env = dict(os.environ)
    env["WINEPREFIX"] = str(pfx_dir)
    try:
        subprocess.run(
            [str(wineserver), "-k"],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        pass


def _terminate_process_group(proc: subprocess.Popen[Any], grace_secs: float = 10.0) -> None:
    if proc.poll() is not None:
        return
    try:
        pgid = os.getpgid(proc.pid)
    except OSError:
        return
    try:
        os.killpg(pgid, signal.SIGTERM)
    except OSError:
        return
    deadline = time.monotonic() + grace_secs
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return
        time.sleep(0.2)
    try:
        os.killpg(pgid, signal.SIGKILL)
    except OSError:
        pass
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass


def _setup_drive_mappings(pfx_dir: Path, drive_mappings: dict[str, Path]) -> None:
    dosdevices = pfx_dir / "dosdevices"
    dosdevices.mkdir(parents=True, exist_ok=True)
    for drive, target in drive_mappings.items():
        link = dosdevices / drive.lower()
        if link.is_symlink() or link.exists():
            link.unlink()
        link.symlink_to(target.resolve())


def _apply_prefix_symlinks(
    pfx_dir: Path, shm_dir: Path, prefix_symlinks: list[dict[str, Any]]
) -> None:
    if not prefix_symlinks:
        return
    user_root = pfx_dir / "drive_c/users/steamuser"
    if not user_root.is_dir():
        users_dir = pfx_dir / "drive_c/users"
        fallback = users_dir / os.environ.get("USER", "")
        if fallback.is_dir():
            user_root = fallback

    for rule in prefix_symlinks:
        if rule.get("target_root") != "dev_shm":
            continue
        user_dir_rel = str(rule.get("user_dir_rel") or "")
        name_prefix = str(rule.get("name_prefix") or "")
        count = int(rule.get("count") or 0)
        if not user_dir_rel or not name_prefix or count <= 0:
            continue
        shm_dir.mkdir(parents=True, exist_ok=True)
        dest_dir = user_root / user_dir_rel
        dest_dir.mkdir(parents=True, exist_ok=True)
        for idx in range(count):
            name = f"{name_prefix}{idx}"
            target = shm_dir / name
            target.touch(exist_ok=True)
            link = dest_dir / name
            if link.is_symlink() or link.exists():
                link.unlink()
            link.symlink_to(target)


def _apply_ensure_files(install_path: Path, ensure_files: list[dict[str, Any]]) -> None:
    for rule in ensure_files:
        if_exists_rel = str(rule.get("if_exists_rel") or "")
        create_rel = str(rule.get("create_rel") or "")
        if not if_exists_rel or not create_rel:
            continue
        if (install_path / if_exists_rel).exists():
            create_path = install_path / create_rel
            if not create_path.exists():
                create_path.parent.mkdir(parents=True, exist_ok=True)
                create_path.touch()


def _collect_log_text(log_dir: Path) -> str:
    parts: list[str] = []
    if not log_dir.is_dir():
        return ""
    for log_file in sorted(log_dir.glob("*.log")):
        if log_file.name == "bootstrap.log":
            continue
        try:
            parts.append(log_file.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            pass
    return "\n".join(parts)


def run_single_game(runner_dir: Path, plan: dict[str, Any], duration: int) -> dict[str, Any]:
    """Bootstrap a clean prefix, run one game for `duration` seconds, analyze logs, and clean up."""
    prefix_dir: Path = plan["prefix_dir"]
    pfx_dir = prefix_dir / "pfx"
    log_dir: Path = plan["log_dir"]
    shm_dir: Path = plan["shm_dir"]
    proton = runner_dir / "proton"

    if prefix_dir.exists():
        shutil.rmtree(prefix_dir, ignore_errors=True)
    if shm_dir.exists():
        shutil.rmtree(shm_dir, ignore_errors=True)
    prefix_dir.mkdir(parents=True, exist_ok=True)
    log_dir.mkdir(parents=True, exist_ok=True)

    started = time.monotonic()
    proc: subprocess.Popen[Any] | None = None
    timed_out = False
    exit_code: int | None = None
    error_msg: str | None = None

    try:
        # 1. Fresh-prefix bootstrap MUST happen before creating dosdevices/g: or h:.
        bootstrap_log = log_dir / "bootstrap.log"
        with bootstrap_log.open("w", encoding="utf-8") as boot_fh:
            boot_res = subprocess.run(
                [str(proton), "runinprefix", "wineboot", "-u"],
                env=plan["env"],
                stdout=boot_fh,
                stderr=subprocess.STDOUT,
                timeout=120,
                check=False,
            )
        if boot_res.returncode != 0:
            raise RuntimeError(f"wineboot -u failed with rc={boot_res.returncode}")

        # 2. Stop bootstrap wineserver before launching game (prevents HoYoProtect c0000355).
        _kill_wineserver(runner_dir, pfx_dir)
        time.sleep(1.0)

        # 3. Map drives, prefix symlinks, and ensure_files only after bootstrap completes.
        _setup_drive_mappings(pfx_dir, plan["drive_mappings"])
        _apply_prefix_symlinks(pfx_dir, shm_dir, plan["prefix_symlinks"])
        _apply_ensure_files(plan["install_path"], plan["ensure_files"])

        if _STOP_REQUESTED.is_set():
            return {
                "id": plan["id"],
                "display_name": plan["display_name"],
                "status": "FAIL",
                "timed_out": False,
                "exit_code": None,
                "elapsed_s": round(time.monotonic() - started, 1),
                "log_lines": 0,
                "markers": {"dxvk": False, "vkd3d": False, "swapchain": False},
                "critical_errors": {},
                "missing_dlls": [],
                "error": "interrupted",
                "log_dir": str(log_dir),
            }

        # 4. Launch game for `duration` seconds in its own process group.
        game_log = log_dir / "game.log"
        cmd = [str(proton), "waitforexitandrun", str(plan["executable"]), *plan["args"]]
        with game_log.open("w", encoding="utf-8") as log_fh:
            proc = subprocess.Popen(
                cmd,
                cwd=str(plan["working_dir"]),
                env=plan["env"],
                stdout=log_fh,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
            deadline = time.monotonic() + duration
            while True:
                if _STOP_REQUESTED.is_set():
                    _terminate_process_group(proc)
                    error_msg = "interrupted"
                    break
                rc = proc.poll()
                if rc is not None:
                    exit_code = rc
                    timed_out = False
                    break
                if time.monotonic() >= deadline:
                    timed_out = True
                    _terminate_process_group(proc)
                    exit_code = proc.returncode
                    break
                time.sleep(0.25)
    except Exception as exc:
        error_msg = str(exc)
    finally:
        if proc is not None and proc.poll() is None:
            _terminate_process_group(proc)
        _kill_wineserver(runner_dir, pfx_dir)
        shutil.rmtree(prefix_dir, ignore_errors=True)
        shutil.rmtree(shm_dir, ignore_errors=True)

    log_text = _collect_log_text(log_dir)
    if error_msg is not None:
        analysis = {
            "status": "FAIL",
            "timed_out": False,
            "exit_code": exit_code,
            "log_lines": len(log_text.splitlines()),
            "markers": {name: bool(pat.search(log_text)) for name, pat in _MARKER_PATTERNS.items()},
            "critical_errors": {},
            "missing_dlls": [],
        }
    else:
        analysis = analyze_log(log_text, exit_code=exit_code, timed_out=timed_out)

    return {
        "id": plan["id"],
        "display_name": plan["display_name"],
        **analysis,
        "elapsed_s": round(time.monotonic() - started, 1),
        "error": error_msg,
        "log_dir": str(log_dir),
    }


def _select_installs(config: dict[str, Any], games_filter: str | None) -> list[dict[str, Any]]:
    installs = list(config.get("installs") or [])
    if not games_filter:
        return installs
    wanted = {part.strip().lower() for part in games_filter.split(",") if part.strip()}
    selected = [
        inst
        for inst in installs
        if str(inst.get("id") or "").strip().lower() in wanted
        or str(inst.get("game_id") or "").strip().lower() in wanted
    ]
    found_keys = set()
    for inst in selected:
        found_keys.add(str(inst.get("id") or "").strip().lower())
        found_keys.add(str(inst.get("game_id") or "").strip().lower())
    missing = sorted(wanted - found_keys)
    if missing:
        raise ValueError(f"Unknown game id(s) in --games: {', '.join(missing)}")
    return selected


def _print_summary(results: list[dict[str, Any]]) -> None:
    print()
    print(f"{'GAME':<16} {'STATUS':<6} {'TIME':>6} {'RC':>5} {'LINES':>6} {'MARKERS':<16} NOTES")
    print("-" * 92)
    for row in results:
        markers = row.get("markers") or {}
        marker_str = ",".join(k for k, v in markers.items() if v) or "-"
        rc_str = "-" if row.get("exit_code") is None else str(row["exit_code"])
        notes_parts: list[str] = []
        if row.get("error"):
            notes_parts.append(str(row["error"]))
        errs = row.get("critical_errors") or {}
        if errs:
            notes_parts.append(", ".join(f"{k}={v}" for k, v in errs.items()))
        if row.get("status") != "PASS":
            notes_parts.append(f"logs={row['log_dir']}")
        print(
            f"{row['id']:<16} {row['status']:<6} {row['elapsed_s']:>5.1f}s "
            f"{rc_str:>5} {row['log_lines']:>6} {marker_str:<16} {'; '.join(notes_parts)}"
        )

    passed = sum(1 for r in results if r["status"] == "PASS")
    warned = sum(1 for r in results if r["status"] == "WARN")
    failed = sum(1 for r in results if r["status"] == "FAIL")
    print("-" * 92)
    print(f"Summary: {passed} PASS, {warned} WARN, {failed} FAIL (total {len(results)})")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run Dolphin Launcher games sequentially on fresh Dolphin-Proton prefixes."
    )
    src = parser.add_mutually_exclusive_group()
    src.add_argument(
        "--runner",
        type=Path,
        help="Path to unpacked Dolphin-Proton runner directory (containing 'proton').",
    )
    src.add_argument(
        "--tarball",
        type=Path,
        help="Path to Dolphin-Proton .tar.zst release tarball to extract into --work-dir.",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=DEFAULT_CONFIG,
        help=f"Path to Dolphin Launcher config.json (default: {DEFAULT_CONFIG}).",
    )
    parser.add_argument(
        "--rules-dir",
        type=Path,
        default=DEFAULT_RULES_DIR,
        help=f"Path to game rules directory (default: {DEFAULT_RULES_DIR}).",
    )
    parser.add_argument(
        "--duration",
        type=int,
        default=30,
        help="Seconds to let each game run before terminating (default: 30).",
    )
    parser.add_argument(
        "--games",
        help="Optional comma-separated list of game IDs to run (default: all in config).",
    )
    parser.add_argument(
        "--work-dir",
        type=Path,
        default=DEFAULT_WORK_DIR,
        help=f"Temporary directory for extracted runner, prefixes, and logs (default: {DEFAULT_WORK_DIR}).",
    )
    parser.add_argument(
        "--keep-logs",
        action="store_true",
        help="Keep logs in --work-dir even when all games pass.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Resolve and print launch plans for selected games without starting Wine.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.duration <= 0:
        parser.error("--duration must be > 0")
    if not args.config.is_file():
        print(f"ERROR: config file not found: {args.config}", file=sys.stderr)
        return 2
    if not args.rules_dir.is_dir():
        print(f"ERROR: rules directory not found: {args.rules_dir}", file=sys.stderr)
        return 2

    if args.runner is not None:
        source_kind, source_path = "runner", args.runner.resolve()
        if not (source_path / "proton").is_file():
            print(f"ERROR: --runner missing 'proton' executable: {source_path}", file=sys.stderr)
            return 2
    elif args.tarball is not None:
        source_kind, source_path = "tarball", args.tarball.resolve()
        if not source_path.is_file():
            print(f"ERROR: --tarball not found: {source_path}", file=sys.stderr)
            return 2
    else:
        try:
            source_kind, source_path = auto_select_artifact(REPO_ROOT)
        except FileNotFoundError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2

    config = json.loads(args.config.read_text(encoding="utf-8"))
    try:
        installs = _select_installs(config, args.games)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if not installs:
        print("ERROR: no games found in config.", file=sys.stderr)
        return 2

    work_dir = args.work_dir.resolve()
    host_env = dict(os.environ)

    plans: list[dict[str, Any]] = []
    errors: list[str] = []
    for inst in installs:
        install_id = str(inst.get("id") or inst.get("game_id") or "unknown")
        game_id = str(inst.get("game_id") or install_id)
        try:
            rule = load_rule(args.rules_dir, game_id)
            plan = resolve_game_plan(
                install=inst,
                rule=rule,
                runtime_root=DEFAULT_RUNTIME_ROOT,
                hud_dir=DEFAULT_HUD_DIR,
                prefix_dir=work_dir / "prefixes" / install_id,
                log_dir=work_dir / "logs" / install_id,
                host_env=host_env,
            )
            plans.append(plan)
        except Exception as exc:
            errors.append(f"{install_id}: {exc}")

    print(f"Runner ({source_kind}): {source_path}")
    print(f"Games: {len(plans)}/{len(installs)} resolved | duration={args.duration}s")

    if args.dry_run:
        for plan in plans:
            bridge = plan["bridge_kind"] or "direct"
            drives = ",".join(f"{k}{v}" for k, v in sorted(plan["drive_mappings"].items()))
            wayland_env = plan["env"].get("PROTON_ENABLE_WAYLAND", "").strip()
            wayland = "on" if wayland_env and wayland_env != "0" else "off"
            hud = "on" if plan["dolphin_hud"] else "off"
            print(
                f"[DRY-RUN] {plan['id']:<14} mode={bridge:<13} wayland={wayland:<3} "
                f"hud={hud:<3} exe={plan['executable']} args={plan['args']} drives={drives}"
            )
        if errors:
            for msg in errors:
                print(f"[ERROR] {msg}", file=sys.stderr)
            return 1
        return 0

    if errors:
        for msg in errors:
            print(f"[ERROR] {msg}", file=sys.stderr)
        return 1

    signal.signal(signal.SIGINT, _handle_stop_signal)
    signal.signal(signal.SIGTERM, _handle_stop_signal)

    work_dir.mkdir(parents=True, exist_ok=True)
    if source_kind == "tarball":
        print(f"Extracting {source_path} into {work_dir / 'runner'} ...")
        runner_dir = extract_tarball_runner(source_path, work_dir / "runner")
    else:
        runner_dir = source_path

    results: list[dict[str, Any]] = []
    for idx, plan in enumerate(plans, start=1):
        if _STOP_REQUESTED.is_set():
            break
        print(
            f"[{idx}/{len(plans)}] Running {plan['id']} ({plan['display_name']}) "
            f"for {args.duration}s ...",
            flush=True,
        )
        res = run_single_game(runner_dir, plan, args.duration)
        results.append(res)
        print(
            f"    -> {res['status']} ({res['elapsed_s']:.1f}s, "
            f"rc={res['exit_code']}, lines={res['log_lines']})",
            flush=True,
        )

    _print_summary(results)

    all_passed = len(results) == len(plans) and all(r["status"] == "PASS" for r in results)
    if _STOP_REQUESTED.is_set():
        print(f"Logs kept at: {work_dir / 'logs'}")
        return 128 + (_STOP_SIGNAL or signal.SIGINT)
    if all_passed and not args.keep_logs:
        shutil.rmtree(work_dir, ignore_errors=True)
        print(f"Cleaned up {work_dir}")
    else:
        if (work_dir / "runner").exists():
            shutil.rmtree(work_dir / "runner", ignore_errors=True)
        if (work_dir / "prefixes").exists():
            shutil.rmtree(work_dir / "prefixes", ignore_errors=True)
        print(f"Logs kept at: {work_dir / 'logs'}")

    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
