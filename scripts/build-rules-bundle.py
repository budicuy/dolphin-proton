#!/usr/bin/env python3
"""Validate per-game JSON rules in rules/ and compile deterministic bundle.json."""

from __future__ import annotations

import argparse
import datetime as _dt
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
MAX_PREFIX_SYMLINK_EXPANSION = 256
GAME_ID_RE = re.compile(r"^[a-z0-9_-]+$")

ALLOWED_TOP_KEYS = frozenset(
    {
        "game_id",
        "defaults",
        "launch_args",
        "env",
        "unset_env",
        "dll_overrides",
        "ensure_files",
        "prefix_symlinks",
        "runner_overrides",
    }
)
ALLOWED_RULE_DELTA_KEYS = frozenset(
    {
        "defaults",
        "launch_args",
        "env",
        "unset_env",
        "dll_overrides",
        "ensure_files",
        "prefix_symlinks",
    }
)
ALLOWED_DEFAULTS_KEYS = frozenset({"graphics_api", "wayland"})
ALLOWED_GRAPHICS_API = frozenset({"auto", "dx11", "dx12"})
ALLOWED_RUNNER_KEYS = frozenset(
    {"dolphin_proton", "ge_proton", "proton_cachyos", "dw_proton", "wine"}
)
ALLOWED_ENSURE_KEYS = frozenset({"if_exists_rel", "create_rel"})
ALLOWED_SYMLINK_KEYS = frozenset({"user_dir_rel", "name_prefix", "count", "target_root"})
ALLOWED_TARGET_ROOTS = frozenset({"dev_shm"})

PROTECTED_UNSET_ENV = frozenset(
    {
        "PATH",
        "WINEPREFIX",
        "WINEARCH",
        "WINEDLLPATH",
        "WINEDLLOVERRIDES",
        "STEAM_COMPAT_DATA_PATH",
        "STEAM_COMPAT_SHADER_PATH",
        "DOLPHIN_SESSION_ID",
    }
)


def _check_unknown_keys(obj: dict[str, Any], allowed: frozenset[str], ctx: str) -> None:
    extra = sorted(set(obj.keys()) - allowed)
    if extra:
        raise ValueError(f"{ctx}: unknown keys {extra}")


def _is_safe_relative_path(raw: Any) -> bool:
    if not isinstance(raw, str) or not raw or raw.strip() != raw:
        return False
    if "\x00" in raw or "\\" in raw or raw.startswith("/"):
        return False
    parts = raw.split("/")
    for part in parts:
        if part in ("", ".", ".."):
            return False
    return True


def _validate_defaults(val: Any, ctx: str) -> None:
    if not isinstance(val, dict):
        raise ValueError(f"{ctx}: defaults must be an object")
    _check_unknown_keys(val, ALLOWED_DEFAULTS_KEYS, f"{ctx}.defaults")
    if "graphics_api" in val:
        api = val["graphics_api"]
        if not isinstance(api, str) or api not in ALLOWED_GRAPHICS_API:
            raise ValueError(f"{ctx}.defaults.graphics_api must be one of {sorted(ALLOWED_GRAPHICS_API)}")
    if "wayland" in val and not isinstance(val["wayland"], bool):
        raise ValueError(f"{ctx}.defaults.wayland must be a boolean")


def _validate_rule_fields(obj: dict[str, Any], ctx: str) -> None:
    if "defaults" in obj:
        _validate_defaults(obj["defaults"], ctx)

    if "launch_args" in obj:
        args = obj["launch_args"]
        if not isinstance(args, list):
            raise ValueError(f"{ctx}.launch_args must be an array")
        for i, item in enumerate(args):
            if not isinstance(item, str) or not item.strip():
                raise ValueError(f"{ctx}.launch_args[{i}] must be a non-empty, non-whitespace string")

    if "env" in obj:
        env = obj["env"]
        if not isinstance(env, dict):
            raise ValueError(f"{ctx}.env must be an object")
        for k, v in env.items():
            if not isinstance(k, str) or not k or "=" in k or "\x00" in k:
                raise ValueError(f"{ctx}.env key {k!r} is invalid")
            if not isinstance(v, str) or "\x00" in v:
                raise ValueError(f"{ctx}.env[{k!r}] must be a string without NUL")

    if "unset_env" in obj:
        unset = obj["unset_env"]
        if not isinstance(unset, list):
            raise ValueError(f"{ctx}.unset_env must be an array")
        for i, key in enumerate(unset):
            if not isinstance(key, str) or not key.strip() or "=" in key or "\x00" in key:
                raise ValueError(f"{ctx}.unset_env[{i}] must be a valid env var name")
            if key.strip() in PROTECTED_UNSET_ENV:
                raise ValueError(f"{ctx}.unset_env[{i}] forbids protected env var {key.strip()!r}")

    if "dll_overrides" in obj:
        ov = obj["dll_overrides"]
        if not isinstance(ov, list):
            raise ValueError(f"{ctx}.dll_overrides must be an array")
        for i, item in enumerate(ov):
            if not isinstance(item, str) or not item.strip() or "=" not in item:
                raise ValueError(f"{ctx}.dll_overrides[{i}] must be a non-empty 'name=mode' string")

    if "ensure_files" in obj:
        items = obj["ensure_files"]
        if not isinstance(items, list):
            raise ValueError(f"{ctx}.ensure_files must be an array")
        for i, entry in enumerate(items):
            ectx = f"{ctx}.ensure_files[{i}]"
            if not isinstance(entry, dict):
                raise ValueError(f"{ectx} must be an object")
            _check_unknown_keys(entry, ALLOWED_ENSURE_KEYS, ectx)
            for field in ("if_exists_rel", "create_rel"):
                if field not in entry or not _is_safe_relative_path(entry[field]):
                    raise ValueError(f"{ectx}.{field} must be a safe relative path")

    if "prefix_symlinks" in obj:
        items = obj["prefix_symlinks"]
        if not isinstance(items, list):
            raise ValueError(f"{ctx}.prefix_symlinks must be an array")
        for i, entry in enumerate(items):
            ectx = f"{ctx}.prefix_symlinks[{i}]"
            if not isinstance(entry, dict):
                raise ValueError(f"{ectx} must be an object")
            _check_unknown_keys(entry, ALLOWED_SYMLINK_KEYS, ectx)
            if "user_dir_rel" not in entry or not _is_safe_relative_path(entry["user_dir_rel"]):
                raise ValueError(f"{ectx}.user_dir_rel must be a safe relative path")
            name_prefix = entry.get("name_prefix")
            if (
                not isinstance(name_prefix, str)
                or not name_prefix
                or "/" in name_prefix
                or "\\" in name_prefix
                or ".." in name_prefix
                or "\x00" in name_prefix
                or name_prefix in (".", "..")
                or not all(33 <= ord(c) <= 126 for c in name_prefix)
            ):
                raise ValueError(f"{ectx}.name_prefix must be a safe single path segment")
            target_root = entry.get("target_root")
            if target_root not in ALLOWED_TARGET_ROOTS:
                raise ValueError(f"{ectx}.target_root must be one of {sorted(ALLOWED_TARGET_ROOTS)}")
            if "count" in entry:
                count = entry["count"]
                if isinstance(count, bool) or not isinstance(count, int) or not (1 <= count <= MAX_PREFIX_SYMLINK_EXPANSION):
                    raise ValueError(f"{ectx}.count must be an integer in 1..={MAX_PREFIX_SYMLINK_EXPANSION}")


def validate_game_rule(data: Any, expected_game_id: str, ctx: str) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise ValueError(f"{ctx}: root must be a JSON object")
    _check_unknown_keys(data, ALLOWED_TOP_KEYS, ctx)
    game_id = data.get("game_id")
    if not isinstance(game_id, str) or not GAME_ID_RE.match(game_id):
        raise ValueError(f"{ctx}: invalid game_id {game_id!r}")
    if game_id != expected_game_id:
        raise ValueError(f"{ctx}: game_id {game_id!r} does not match filename stem {expected_game_id!r}")

    _validate_rule_fields(data, ctx)

    if "runner_overrides" in data:
        ro = data["runner_overrides"]
        if not isinstance(ro, dict):
            raise ValueError(f"{ctx}.runner_overrides must be an object")
        for runner_key, delta in ro.items():
            if runner_key not in ALLOWED_RUNNER_KEYS:
                raise ValueError(f"{ctx}.runner_overrides: unknown runner key {runner_key!r}")
            rctx = f"{ctx}.runner_overrides.{runner_key}"
            if not isinstance(delta, dict):
                raise ValueError(f"{rctx} must be an object")
            _check_unknown_keys(delta, ALLOWED_RULE_DELTA_KEYS, rctx)
            _validate_rule_fields(delta, rctx)

    return data


def _detect_source_commit(repo_root: Path) -> str | None:
    try:
        out = subprocess.check_output(
            ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
        return out or None
    except Exception:
        return None


def build_bundle(rules_dir: Path, source_commit: str | None = None) -> dict[str, Any]:
    if not rules_dir.is_dir():
        raise ValueError(f"rules directory not found: {rules_dir}")

    games: dict[str, Any] = {}
    json_files = sorted(rules_dir.glob("*.json"))
    if not json_files:
        raise ValueError(f"no *.json rule files found in {rules_dir}")

    for path in json_files:
        stem = path.stem
        if not GAME_ID_RE.match(stem):
            raise ValueError(f"{path.name}: filename stem {stem!r} must match {GAME_ID_RE.pattern}")
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path.name}: invalid JSON: {exc}") from exc
        validated = validate_game_rule(raw, expected_game_id=stem, ctx=path.name)
        games[stem] = validated

    generated_at = _dt.datetime.now(tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": generated_at,
        "source_commit": source_commit,
        "games": games,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate rules/*.json and build bundle.json")
    parser.add_argument("--rules-dir", type=Path, default=Path("rules"))
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--source-commit", type=str, default=None)
    args = parser.parse_args(argv)

    commit = args.source_commit or _detect_source_commit(args.rules_dir.resolve().parent)
    bundle = build_bundle(args.rules_dir, source_commit=commit)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    rendered = json.dumps(bundle, sort_keys=True, indent=2) + "\n"
    args.out.write_text(rendered, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
