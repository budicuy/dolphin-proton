# Remote Game Rules API (`dolphin-proton` → `dolphin-launcher`) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Move per-game compatibility rules and Launch tab defaults (`graphics_api`, `wayland`, `launch_args`, `env`, `unset_env`, `dll_overrides`, `ensure_files`, `prefix_symlinks`, `runner_overrides`) into `dolphin-proton/rules/*.json`, auto-publish a compiled `bundle.json` to the `rules-dist` branch via GitHub Actions, and sync it in the background on `dolphin-launcher` startup with a 15-minute ETag disk cache, embedded offline fallback, and strict `User > Remote > Embedded` precedence.

**Architecture:** `dolphin-proton` owns per-game JSON files in `rules/` plus a stdlib Python validator/bundler (`scripts/build-rules-bundle.py`) and publish workflow (`.github/workflows/publish-rules.yml`) targeting orphan branch `rules-dist`. `dolphin-launcher` embeds a snapshot (`embedded_rules.json`), loads `<cache_dir>/game-rules.json` synchronously at init, refreshes in the background after `POST_RENDER_SYNC_DELAY` via `raw.githubusercontent.com/budicuy/dolphin-proton/rules-dist/bundle.json` with 15-minute TTL + `ETag`, and feeds live resolved defaults into both catalog launch (`launch_ops.rs`) and Launch tab UI (`InstallSettingsUpdated`).

**Tech Stack:** Python 3 (stdlib only for validator/bundler), GitHub Actions, Rust (`serde`, `serde_json`, `reqwest`, `tokio`), existing `dolphin-launcher` workspace (`crates/domain`, `crates/storage`, `crates/game-launcher`, `crates/backend-linux`).

**Spec:** `docs/superpowers/specs/2026-12-24-remote-game-rules-api-design.md`

## Global Constraints

- `bundle.json` schema version is pinned to `"schema_version": 1`; any other value must be rejected whole-bundle.
- Download URL default is `https://raw.githubusercontent.com/budicuy/dolphin-proton/rules-dist/bundle.json` (never `api.github.com`), overridable via `DOLPHIN_GAME_RULES_URL`.
- HTTP fetch timeout is `10s`, max payload size is `1 MiB` (`1_048_576` bytes), and disk cache path is `<cache_dir>/game-rules.json` written atomically via `dolphin_storage::atomic_write_bytes`.
- Cache TTL is `UPDATE_CHECK_CACHE_TTL_SECS` (`15 * 60` seconds) stored in `StartupSyncState` with `If-None-Match` ETag support.
- Precedence is strictly `User Override > Remote Cached Bundle > Embedded Fallback Snapshot`.
- Security invariants enforced in both CI (`build-rules-bundle.py`) and runtime (`from_bundle_json` fail-closed + applier defense-in-depth): no `PROTECTED_UNSET_ENV` in `unset_env`, safe relative paths only for `ensure_files` and `prefix_symlinks.user_dir_rel`, `prefix_symlinks.target_root == "dev_shm"` only, `count <= 256`, no whitespace-only `launch_args`.
- Runtime deserialization MUST tolerate unknown extra JSON fields, unknown `runner_overrides` keys, and unknown optional `defaults.graphics_api` strings (as `None`) for forward compatibility under `schema_version: 1`.
- Scope is catalog games (`launch_ops.rs` + catalog `InstallSettings`); Local Games (`local_runtime_ops.rs`) remain untouched.
- When compiling/testing `dolphin-launcher` on hosts without `mold`, invoke Cargo with `RUSTFLAGS="-C link-arg=-fuse-ld=lld"`.

## Review Focus

1. **User `Auto` + manual `-dx12` vs rule `dx11` + rule `-dx11`:** When a user explicitly selects `Auto` (`graphics_api == "auto"`) and types `-dx12` in `launch_args`, while the remote rule sets `defaults.graphics_api: "dx11"` and `launch_args: ["-dx11", "-popupwindow"]`, the resolved args must keep `-popupwindow` and `-dx12` and strip the rule's `-dx11` (pinned in Task 6).
2. **Partial security tampering in remote bundle:** When a `200 OK` bundle has 8 valid games and 1 game containing `ensure_files.create_rel: "../evil"` or `unset_env: ["WINEPREFIX"]`, the entire bundle must be rejected so `<cache_dir>/game-rules.json` is not overwritten (pinned in Task 2 and Task 4).
3. **Forward-compatible additive fields:** When a `schema_version: 1` bundle includes an unknown top-level/game field (`"notes"`), unknown `runner_overrides` key (`"proton_future"`), or unknown `defaults.graphics_api: "vulkan"`, `from_bundle_json` must succeed and ignore the unknown items (pinned in Task 2).
4. **Backward-compatible `config.json` migration (`""` vs explicit `"dx12"` / `"auto"`):** On an existing install with `graphics_api: ""` (untouched), a remote default change to `"dx11"` updates UI to `Dx11` and emits `InstallSettingsUpdated`; on an install with explicit `"dx12"` or `"auto"`, the user's choice stays intact and is not overwritten (pinned in Task 3, Task 4, and Task 5).
5. **ETag `304 Not Modified` and offline/network failure handling:** `304` stamps `last_game_rules_check_unix` without touching `<cache_dir>/game-rules.json`; network failure leaves existing cache/embedded catalog intact and does NOT mark sync as fresh (pinned in Task 3 and Task 4).

---

### Task 1: Per-Game JSON Rules, Validator/Bundler Script & Publish Workflow (`dolphin-proton`)

**Files:**
- Create: `dolphin-proton/rules/wuwa.json`
- Create: `dolphin-proton/rules/hsr.json`
- Create: `dolphin-proton/rules/hi3.json`
- Create: `dolphin-proton/rules/petit_planet.json`
- Create: `dolphin-proton/rules/genshin.json`
- Create: `dolphin-proton/rules/zzz.json`
- Create: `dolphin-proton/rules/endfield.json`
- Create: `dolphin-proton/rules/nte.json`
- Create: `dolphin-proton/rules/gfl2.json`
- Create: `dolphin-proton/scripts/build-rules-bundle.py`
- Create: `dolphin-proton/tests/test_rules_bundle.py`
- Create: `dolphin-proton/.github/workflows/publish-rules.yml`
- Modify: `dolphin-proton/.github/workflows/ci.yml:40-57`

**Interfaces:**
- Consumes: Spec Section 4.1–4.4 (exact schema & migrated rules for all 9 games).
- Produces:
  - CLI `python3 scripts/build-rules-bundle.py --rules-dir rules --out <path>` producing valid `schema_version: 1` `bundle.json` (used to generate Task 2's `embedded_rules.json` and published to orphan branch `rules-dist` by `publish-rules.yml`).
  - Python module function `build_bundle(rules_dir: Path, source_commit: str | None = None) -> dict` raising `ValueError` on any schema or security violation.

- [ ] **Step 1: Write the failing unit tests in `dolphin-proton/tests/test_rules_bundle.py`**

```python
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().parents[1] / "scripts" / "build-rules-bundle.py"
SPEC = importlib.util.spec_from_file_location("build_rules_bundle", SCRIPT_PATH)
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)


class TestRulesBundle(unittest.TestCase):
    def test_repo_rules_build_valid_bundle(self):
        rules_dir = Path(__file__).resolve().parents[1] / "rules"
        bundle = mod.build_bundle(rules_dir, source_commit="deadbeef")
        self.assertEqual(bundle["schema_version"], 1)
        self.assertEqual(bundle["source_commit"], "deadbeef")
        self.assertEqual(
            sorted(bundle["games"].keys()),
            ["endfield", "genshin", "gfl2", "hi3", "hsr", "nte", "petit_planet", "wuwa", "zzz"],
        )
        self.assertEqual(bundle["games"]["wuwa"]["env"]["SteamGameId"], "3513350")
        self.assertEqual(
            bundle["games"]["hsr"]["runner_overrides"]["dolphin_proton"]["env"],
            {
                "BLOCK_FIRST_REQ": "1",
                "DOLPHIN_PROTON_FORCE_STEAM_SHIM": "1",
                "STUB_WINTRUST": "1",
            },
        )
        self.assertTrue(bundle["games"]["petit_planet"]["defaults"]["wayland"])
        self.assertTrue(bundle["games"]["gfl2"]["defaults"]["wayland"])

    def test_rejects_security_and_schema_violations(self):
        bad_cases = [
            {"game_id": "wrong_name"},
            {"game_id": "bad", "unset_env": ["WINEPREFIX"]},
            {"game_id": "bad", "ensure_files": [{"if_exists_rel": "../a", "create_rel": "b"}]},
            {"game_id": "bad", "ensure_files": [{"if_exists_rel": "a", "create_rel": "/etc/x"}]},
            {"game_id": "bad", "prefix_symlinks": [{"user_dir_rel": "AppData", "name_prefix": "X", "count": 257, "target_root": "dev_shm"}]},
            {"game_id": "bad", "prefix_symlinks": [{"user_dir_rel": "AppData", "name_prefix": "X", "target_root": "tmp"}]},
            {"game_id": "bad", "defaults": {"graphics_api": "vulkan"}},
            {"game_id": "bad", "launch_args": ["   "]},
            {"game_id": "bad", "unknown_field": 123},
        ]
        for case in bad_cases:
            with tempfile.TemporaryDirectory() as td:
                Path(td, "bad.json").write_text(json.dumps(case), encoding="utf-8")
                with self.assertRaises(ValueError, msg=f"should reject {case}"):
                    mod.build_bundle(Path(td))
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd /home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton && python3 -m unittest tests/test_rules_bundle.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'build_rules_bundle'`

- [ ] **Step 3: Create the 9 per-game JSON files in `dolphin-proton/rules/`**

Create `wuwa.json`, `hsr.json`, `hi3.json`, `petit_planet.json`, `genshin.json`, `zzz.json`, `endfield.json`, `nte.json`, and `gfl2.json` matching Spec Section 4.1–4.2 verbatim (all `dolphin-proton`-specific env vars under `runner_overrides.dolphin_proton.env`, universal rules at top level, `petit_planet` and `gfl2` with `"defaults": {"wayland": true}`).

- [ ] **Step 4: Implement `dolphin-proton/scripts/build-rules-bundle.py`**

Implement stdlib-only Python 3 script exposing `build_bundle(rules_dir: Path, source_commit: str | None = None) -> dict` and CLI (`--rules-dir`, `--out`, `--source-commit`) enforcing:
- Allowed top-level keys per game: `game_id`, `defaults`, `launch_args`, `env`, `unset_env`, `dll_overrides`, `ensure_files`, `prefix_symlinks`, `runner_overrides` (strict mode rejects unknown keys).
- Allowed `defaults` keys: `graphics_api` (`"auto" | "dx11" | "dx12"`), `wayland` (`bool`).
- Allowed `runner_overrides` keys: `"dolphin_proton"`, `"ge_proton"`, `"proton_cachyos"`, `"dw_proton"`, `"wine"`, each validated with the same rule-delta schema (`defaults`, `launch_args`, `env`, `unset_env`, `dll_overrides`, `ensure_files`, `prefix_symlinks`).
- Security checks: `game_id` regex `^[a-z0-9_-]+$` matching filename stem; `unset_env` forbids `PROTECTED_UNSET_ENV`; `ensure_files` paths non-empty relative without `..` or leading `/`; `prefix_symlinks` has safe relative `user_dir_rel`, safe single-segment `name_prefix` (no `/`, `\`, `..`), `target_root == "dev_shm"`, optional `count` integer in `1..=256`; `launch_args` non-empty non-whitespace strings.
- Output deterministic JSON with `sort_keys=True`, `indent=2`, trailing newline, `schema_version: 1`, `generated_at` UTC ISO-8601, `source_commit`, and `games` map.

- [ ] **Step 5: Wire validation into `dolphin-proton/.github/workflows/ci.yml` and add `.github/workflows/publish-rules.yml`**

- In `.github/workflows/ci.yml`, add a step after shell syntax check running `python3 -m unittest tests/test_rules_bundle.py -v && python3 scripts/build-rules-bundle.py --rules-dir rules --out /tmp/rules-bundle.json`.
- Create `.github/workflows/publish-rules.yml`: triggers on `push` to `main` paths `['rules/**', 'scripts/build-rules-bundle.py']` and `workflow_dispatch`; `permissions: { contents: write }`; validates & builds `/tmp/bundle.json`; creates a clean orphan commit containing `bundle.json` and a brief `README.md`; force-pushes to `origin rules-dist`.

- [ ] **Step 6: Run tests and CLI verification**

Run: `cd /home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton && python3 -m unittest tests/test_rules_bundle.py -v && python3 scripts/build-rules-bundle.py --rules-dir rules --out /tmp/bundle-check.json && rm -f /tmp/bundle-check.json`
Expected: PASS (2 tests OK) and exit code 0.

- [ ] **Step 7: Commit (`dolphin-proton`)**

```bash
cd /home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton
git add rules/ scripts/build-rules-bundle.py tests/test_rules_bundle.py .github/workflows/ci.yml .github/workflows/publish-rules.yml
git commit -m "feat(rules): add per-game JSON rules, validator/bundler, and rules-dist publish workflow"
```

---

### Task 2: `GameRulesCatalog`, `RunnerKind`, Embedded Snapshot & Fail-Closed Parser (`dolphin-launcher` / `crates/game-launcher`)

**Files:**
- Create: `dolphin-launcher/crates/game-launcher/assets/embedded_rules.json` (generated by running Task 1's `build-rules-bundle.py`)
- Modify: `dolphin-launcher/crates/game-launcher/Cargo.toml` (ensure `serde` + `serde_json` + `dolphin-domain` dependencies are present)
- Modify: `dolphin-launcher/crates/game-launcher/src/game_rules.rs:1-250`

**Interfaces:**
- Consumes: `bundle.json` format from Task 1; `dolphin_domain::GraphicsApi`.
- Produces (exported from `dolphin_game_launcher::game_rules`):
  - `pub enum RunnerKind { DolphinProton, GeProton, ProtonCachyos, DwProton, Wine, Other }` with `pub fn as_key(self) -> &'static str`
  - `pub struct GameRuleEvaluation` extended with `pub default_graphics_api: Option<dolphin_domain::GraphicsApi>`, `pub default_wayland: Option<bool>`, `pub launch_args: Vec<String>`
  - `pub struct GameRulesCatalog` (`Clone`, `Debug`, `PartialEq`, `Eq`) with:
    - `pub fn embedded() -> Self`
    - `pub fn from_bundle_json(raw: &str) -> Result<Self, String>`
    - `pub fn evaluate(&self, game_id: &str, runner: RunnerKind) -> GameRuleEvaluation`
    - `pub fn source_commit(&self) -> Option<&str>`
  - Existing `pub fn evaluate_game_rules(game_id: &str) -> GameRuleEvaluation` preserved as wrapper calling `GameRulesCatalog::embedded().evaluate(game_id, RunnerKind::DolphinProton)`.

- [ ] **Step 1: Generate `dolphin-launcher/crates/game-launcher/assets/embedded_rules.json`**

Run: `python3 /home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton/scripts/build-rules-bundle.py --rules-dir /home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton/rules --out /home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-launcher/crates/game-launcher/assets/embedded_rules.json`
Expected: file created with `"schema_version": 1` and all 9 games.

- [ ] **Step 2: Write failing unit tests in `dolphin-launcher/crates/game-launcher/src/game_rules.rs`**

Add tests in `mod tests`:
- `embedded_catalog_matches_all_migrated_catalog_rules_and_runner_overrides`: asserts `RunnerKind::DolphinProton` gets `BLOCK_FIRST_REQ=1`, `STUB_WINTRUST=1`, `DOLPHIN_PROTON_FORCE_STEAM_SHIM=1` on `hsr`, while `RunnerKind::GeProton` does NOT get those `dolphin_proton` overrides yet still gets universal rules (`SteamGameId=3513350` on `wuwa`, `default_wayland == Some(true)` on `petit_planet` and `gfl2`, `WINE_DISABLE_VULKAN_OPWR=1` on `genshin`).
- `from_bundle_json_rejects_whole_bundle_on_schema_or_security_violation`: tests `schema_version: 2`, `unset_env: ["WINEPREFIX"]`, `ensure_files` traversal (`../evil`), `prefix_symlinks` `count: 257`, `target_root: "tmp"`, and whitespace-only `launch_args: ["  "]` — each must return `Err(_)`.
- `from_bundle_json_ignores_unknown_fields_runner_keys_and_graphics_api_values`: parses a `schema_version: 1` bundle containing extra `"notes": "ok"`, `"runner_overrides": { "proton_future": { "env": {"X": "1"} } }`, and `"defaults": { "graphics_api": "vulkan", "wayland": true }` — must return `Ok(catalog)` with `default_graphics_api == None` and `default_wayland == Some(true)` (Review Focus #3).

- [ ] **Step 3: Run tests to verify they fail**

Run: `cd /home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-launcher && RUSTFLAGS="-C link-arg=-fuse-ld=lld" cargo test -p dolphin-game-launcher --lib game_rules`
Expected: FAIL (compile error: `GameRulesCatalog` and `RunnerKind` not defined).

- [ ] **Step 4: Implement `GameRulesCatalog` and `RunnerKind` in `crates/game-launcher/src/game_rules.rs`**

- Use intermediate serde DTOs (without `#[serde(deny_unknown_fields)]`) for forward compatibility, then run an explicit fail-closed validator function `validate_and_convert_bundle(...) -> Result<GameRulesCatalog, String>` checking:
  - `schema_version == 1`
  - Every game entry and every `runner_overrides` delta: `ensure_files` via `is_safe_relative_path`, `prefix_symlinks` via `is_safe_relative_path` + safe single-segment `name_prefix` + `target_root == "dev_shm"` + `count <= MAX_PREFIX_SYMLINK_EXPANSION`, `unset_env` rejecting any `PROTECTED_UNSET_ENV` key, `launch_args` rejecting empty/whitespace-only strings.
  - Unknown `defaults.graphics_api` string parses to `None` (only `"auto"`, `"dx11"`, `"dx12"` case-insensitive parse to `Some(...)`).
  - `evaluate(game_id, runner)` merges `runner_overrides.get(runner.as_key())` over the base game rule (`defaults` fields override if `Some`, `env` keys override, list fields append deduplicated).
- Keep `apply_game_rule_env`, `apply_ensure_files`, and `apply_prefix_symlinks` retaining their defense-in-depth runtime guards.

- [ ] **Step 5: Run tests to verify all pass**

Run: `cd /home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-launcher && RUSTFLAGS="-C link-arg=-fuse-ld=lld" cargo test -p dolphin-game-launcher`
Expected: PASS (all existing + new `game_rules` tests pass).

- [ ] **Step 6: Commit (`dolphin-launcher`)**

```bash
cd /home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-launcher
git add crates/game-launcher/assets/embedded_rules.json crates/game-launcher/Cargo.toml crates/game-launcher/src/game_rules.rs
git commit -m "feat(game-launcher): add JSON GameRulesCatalog with RunnerKind and embedded fallback"
```

---

### Task 3: 15-Minute Rules TTL + ETag Cache & Rule-Default Settings Resolution (`dolphin-launcher` / `crates/storage`)

**Files:**
- Modify: `dolphin-launcher/crates/storage/src/fast_startup.rs:44-220`
- Modify: `dolphin-launcher/crates/storage/src/store.rs:595-665`

**Interfaces:**
- Consumes: `dolphin_domain::{GraphicsApi, supports_graphics_api_switch, default_enable_wayland_for_game}`.
- Produces:
  - On `StartupSyncState`: `pub last_game_rules_check_unix: u64`, `pub cached_game_rules_etag: Option<String>`
  - On `StartupSyncCache`:
    - `pub fn should_sync_game_rules(&self, has_cached_file: bool, now_s: u64) -> bool`
    - `pub fn cached_game_rules_etag(&self) -> Option<&str>`
    - `pub fn mark_game_rules_synced(&mut self, etag: Option<String>, now_s: u64)`
  - On `PersistedInstallSettings`:
    - `pub fn resolved_enable_wayland_with_default(&self, game_id: &str, rule_default: Option<bool>) -> bool`
    - `pub fn resolved_graphics_api_with_default(&self, game_id: &str, rule_default: Option<GraphicsApi>) -> GraphicsApi`
    - `pub fn to_domain_for_game_with_defaults(&self, install_id: &str, game_id: &str, executable_path: &str, rule_default_wayland: Option<bool>, rule_default_graphics_api: Option<GraphicsApi>) -> InstallSettings`
    - Existing `resolved_enable_wayland` and `to_domain_for_game` preserved as wrappers passing `None` (keeping existing callers/tests compiling).

- [ ] **Step 1: Write failing unit tests in `fast_startup.rs` and `store.rs`**

- In `fast_startup.rs`: `game_rules_sync_ttl_and_etag_roundtrip`:
  - Empty cache → `should_sync_game_rules(false, 1000) == true` and `should_sync_game_rules(true, 1000) == true`.
  - After `mark_game_rules_synced(Some("\"abc\"".into()), 1000)` → `should_sync_game_rules(true, 1000 + 899) == false`, `should_sync_game_rules(false, 1000 + 10) == true` (missing file forces sync), `should_sync_game_rules(true, 1000 + 900) == true` (15 min expired), and `cached_game_rules_etag() == Some("\"abc\"")` persists across `save()` + `load()`.
- In `store.rs`: `persisted_settings_respects_rule_defaults_and_explicit_user_overrides`:
  - `graphics_api == ""` on `"wuwa"` with `rule_default = Some(GraphicsApi::Dx11)` → resolves `Dx11`.
  - `graphics_api == "auto"` on `"wuwa"` with `rule_default = Some(GraphicsApi::Dx11)` → resolves `Auto` (explicit user override wins, Review Focus #4).
  - `graphics_api == "dx12"` on `"wuwa"` with `rule_default = Some(GraphicsApi::Dx11)` → resolves `Dx12`.
  - `graphics_api == ""` on `"hsr"` (does not support switch) with `rule_default = Some(GraphicsApi::Dx11)` → resolves `Auto`.
  - `enable_wayland == None` with `rule_default = Some(true)` → `true`; `enable_wayland == Some(false)` with `rule_default = Some(true)` → `false`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd /home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-launcher && RUSTFLAGS="-C link-arg=-fuse-ld=lld" cargo test -p dolphin-storage`
Expected: FAIL (missing methods on `StartupSyncCache` and `PersistedInstallSettings`).

- [ ] **Step 3: Implement `StartupSyncCache` rules TTL/ETag methods and `PersistedInstallSettings` default-aware resolution**

- In `fast_startup.rs`, add `last_game_rules_check_unix` and `cached_game_rules_etag` (`#[serde(default)]`) to `StartupSyncState`, and implement `should_sync_game_rules`, `cached_game_rules_etag`, and `mark_game_rules_synced` using `UPDATE_CHECK_CACHE_TTL_SECS`.
- In `store.rs`:
  - `resolved_enable_wayland_with_default`: if `self.enable_wayland` is `Some(b)` return `b`; else if `self.local_runtime.enable_wayland` return `true`; else `rule_default.unwrap_or_else(|| dolphin_domain::default_enable_wayland_for_game(game_id))`.
  - `resolved_graphics_api_with_default`: if `!dolphin_domain::supports_graphics_api_switch(game_id)` return `GraphicsApi::Auto`; else if `self.graphics_api.trim().is_empty()` return `rule_default.unwrap_or(GraphicsApi::Auto)`; else `GraphicsApi::from_str_lossy(&self.graphics_api)`.
  - `to_domain_for_game_with_defaults`: calls both helpers above.

- [ ] **Step 4: Run tests to verify all pass**

Run: `cd /home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-launcher && RUSTFLAGS="-C link-arg=-fuse-ld=lld" cargo test -p dolphin-storage`
Expected: PASS.

- [ ] **Step 5: Commit (`dolphin-launcher`)**

```bash
cd /home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-launcher
git add crates/storage/src/fast_startup.rs crates/storage/src/store.rs
git commit -m "feat(storage): add 15m game rules sync cache state and rule-default settings resolution"
```

---

### Task 4: Background Startup Rules Sync (`game_rules_ops.rs`) & Live UI Refresh (`dolphin-launcher` / `crates/backend-linux`)

**Files:**
- Create: `dolphin-launcher/crates/backend-linux/src/ops/game_rules_ops.rs`
- Modify: `dolphin-launcher/crates/backend-linux/src/ops/mod.rs`
- Modify: `dolphin-launcher/crates/backend-linux/src/state.rs:44-120`
- Modify: `dolphin-launcher/crates/backend-linux/src/lib.rs` (initialize `game_rules` on `LinuxBackendInner`)
- Modify: `dolphin-launcher/crates/backend-linux/src/ops/library_ops.rs:284-305` (spawn `run_startup_game_rules_sync` after `POST_RENDER_SYNC_DELAY`)

**Interfaces:**
- Consumes: `GameRulesCatalog` & `RunnerKind` (Task 2); `StartupSyncCache::should_sync_game_rules` / `mark_game_rules_synced` & `PersistedInstallSettings::to_domain_for_game_with_defaults` (Task 3).
- Produces:
  - On `LinuxBackendInner`:
    - `pub(crate) game_rules: Arc<std::sync::RwLock<dolphin_game_launcher::game_rules::GameRulesCatalog>>`
    - `pub(crate) fn current_game_rules(&self) -> dolphin_game_launcher::game_rules::GameRulesCatalog`
    - `pub(crate) fn resolve_install_settings(&self, inst: &PersistedInstall) -> dolphin_domain::InstallSettings`
  - In `crate::ops::game_rules_ops`:
    - `pub const DEFAULT_GAME_RULES_URL: &str = "https://raw.githubusercontent.com/budicuy/dolphin-proton/rules-dist/bundle.json";`
    - `pub const MAX_GAME_RULES_BUNDLE_BYTES: usize = 1_048_576;`
    - `pub fn game_rules_cache_path(cache_dir: &Path) -> PathBuf` (`<cache_dir>/game-rules.json`)
    - `pub fn load_initial_game_rules_catalog(cache_dir: &Path) -> GameRulesCatalog`
    - `pub async fn sync_game_rules_from_url(inner: Arc<LinuxBackendInner>, url: &str)`
    - `pub async fn run_startup_game_rules_sync(inner: Arc<LinuxBackendInner>)`

- [ ] **Step 1: Write failing unit tests in `crates/backend-linux/src/ops/game_rules_ops.rs`**

Write tests using a lightweight local `tokio::net::TcpListener` HTTP mock server:
- `sync_200_updates_disk_cache_in_memory_catalog_and_emits_ui_only_for_non_overridden_installs`: verifies `200 OK` with `ETag: "v2"` writes `<cache_dir>/game-rules.json`, swaps `inner.game_rules`, emits `BackendEvent::InstallSettingsUpdated` for an untouched `"wuwa"` install (`graphics_api: ""` → `Dx11`), and does NOT emit or overwrite an install with explicit `"dx12"` (Review Focus #4).
- `sync_304_not_modified_refreshes_ttl_without_touching_cache_file`: verifies `If-None-Match` header is sent, `304` stamps `last_game_rules_check_unix` so subsequent sync within 15m is skipped, and disk cache stays untouched (Review Focus #5).
- `sync_rejects_tampered_or_oversized_bundle_and_preserves_prior_cache`: serves a `200 OK` bundle with a path traversal in `ensure_files` and a >1 MiB payload — verifies prior `<cache_dir>/game-rules.json` and in-memory catalog remain intact and `last_game_rules_check_unix` is not marked fresh (Review Focus #2 & #5).
- `sync_network_error_preserves_cache_and_does_not_stamp_ttl`: points at closed port — verifies fallback stays active and `should_sync_game_rules` remains `true` (Review Focus #5).

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd /home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-launcher && RUSTFLAGS="-C link-arg=-fuse-ld=lld" cargo test -p dolphin-backend-linux --lib game_rules_ops`
Expected: FAIL (module not found).

- [ ] **Step 3: Implement `game_rules_ops.rs`, wire `LinuxBackendInner`, and spawn startup sync in `library_ops.rs`**

- `load_initial_game_rules_catalog(cache_dir)`: reads `<cache_dir>/game-rules.json` if present and passes `GameRulesCatalog::from_bundle_json`, otherwise returns `GameRulesCatalog::embedded()`.
- `LinuxBackendInner::resolve_install_settings(&self, inst: &PersistedInstall)`: for catalog installs (`!inst.is_local_game`), evaluates `self.current_game_rules().evaluate(&inst.game_id, RunnerKind::DolphinProton)` and calls `inst.settings.to_domain_for_game_with_defaults(&inst.id, &inst.game_id, &inst.executable_path, eval.default_wayland, eval.default_graphics_api)`; for local installs, uses `to_domain_for_game`.
- `sync_game_rules_from_url`:
  - Checks `sync_cache.should_sync_game_rules(cache_path.is_file(), now_s)` and fetches `cached_etag`.
  - Issues GET with 10s timeout + optional `If-None-Match`.
  - Handles `304` (update TTL only), `200` (read bounded `<= 1 MiB`, validate via `GameRulesCatalog::from_bundle_json`, snapshot pre-swap resolved `InstallSettings` for all installs, atomic-write cache, update `sync_cache`, swap `inner.game_rules`, emit `BackendEvent::InstallSettingsUpdated` for installs whose resolved `InstallSettings` changed), and error paths (log to stderr, keep prior state).
- `run_startup_game_rules_sync`: resolves URL from `std::env::var("DOLPHIN_GAME_RULES_URL")` (trimmed, non-empty) else `DEFAULT_GAME_RULES_URL`, then calls `sync_game_rules_from_url`.
- In `library_ops.rs` right after `run_background_app_update_sync`, spawn `run_startup_game_rules_sync` after `POST_RENDER_SYNC_DELAY`.

- [ ] **Step 4: Run tests to verify all pass**

Run: `cd /home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-launcher && RUSTFLAGS="-C link-arg=-fuse-ld=lld" cargo test -p dolphin-backend-linux --lib game_rules_ops`
Expected: PASS.

- [ ] **Step 5: Commit (`dolphin-launcher`)**

```bash
cd /home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-launcher
git add crates/backend-linux/src/ops/game_rules_ops.rs crates/backend-linux/src/ops/mod.rs crates/backend-linux/src/state.rs crates/backend-linux/src/lib.rs crates/backend-linux/src/ops/library_ops.rs
git commit -m "feat(backend-linux): add 15m ETag background game rules sync with live UI refresh"
```

---

### Task 5: Explicit `"auto"` Persistence & Unified Live `InstallSettings` Resolution (`dolphin-launcher` / `crates/backend-linux`)

**Files:**
- Modify: `dolphin-launcher/crates/backend-linux/src/ops/library_ops.rs:145-155,730-745,934-995,1350-1365,1565-1580,1648-1660`
- Modify: `dolphin-launcher/crates/backend-linux/src/ops/hud_ops.rs:1214-1225`
- Modify: `dolphin-launcher/crates/backend-linux/src/ops/download_ops.rs:317-330,1029-1040`

**Interfaces:**
- Consumes: `LinuxBackendInner::resolve_install_settings` (Task 4).
- Produces: Consistent rule-default-aware `InstallSettings` across library load, install update, HUD toggle, and download completion, plus explicit `"auto"` persistence in `UpdateInstallSettings` so choosing `Auto` in the Launch tab dropdown overrides a remote `dx11`/`dx12` rule default.

- [ ] **Step 1: Write failing unit test in `crates/backend-linux/src/ops/library_ops.rs`**

Add test `update_install_settings_explicit_auto_overrides_remote_dx11_default`:
- Seeds a `"wuwa"` install with `graphics_api: ""` and a live `GameRulesCatalog` setting `wuwa.defaults.graphics_api = Some(Dx11)`.
- Verifies `inner.resolve_install_settings(&inst).graphics_api == GraphicsApi::Dx11`.
- Applies `InstallSettingPatch { graphics_api: Some(GraphicsApi::Auto), ..Default::default() }`.
- Verifies persisted `inst.settings.graphics_api == "auto"` (NOT `""`) and `inner.resolve_install_settings(&inst).graphics_api == GraphicsApi::Auto`.

- [ ] **Step 2: Run test to verify it fails**

Run: `cd /home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-launcher && RUSTFLAGS="-C link-arg=-fuse-ld=lld" cargo test -p dolphin-backend-linux --lib update_install_settings_explicit_auto_overrides_remote_dx11_default`
Expected: FAIL (`inst.settings.graphics_api` is `""` instead of `"auto"` and resolves back to `Dx11`).

- [ ] **Step 3: Persist explicit `"auto"` in `library_ops.rs:934-940` and route all 9 `to_domain_for_game` call sites to `inner.resolve_install_settings(&inst)`**

- Change `library_ops.rs:934-940` to always store `api.as_str().to_string()` (so `GraphicsApi::Auto` persists `"auto"`, distinguishing explicit user choice from unset `""`).
- Replace the 9 `to_domain_for_game` calls in `library_ops.rs` (6 sites), `hud_ops.rs` (1 site), and `download_ops.rs` (2 sites) with `inner.resolve_install_settings(...)` (be careful not to hold `schema` mutex while calling anything that locks `schema` — `resolve_install_settings` only reads `game_rules` `RwLock`).

- [ ] **Step 4: Run tests to verify all pass**

Run: `cd /home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-launcher && RUSTFLAGS="-C link-arg=-fuse-ld=lld" cargo test -p dolphin-backend-linux --lib update_install_settings_explicit_auto_overrides_remote_dx11_default`
Expected: PASS.

- [ ] **Step 5: Commit (`dolphin-launcher`)**

```bash
cd /home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-launcher
git add crates/backend-linux/src/ops/library_ops.rs crates/backend-linux/src/ops/hud_ops.rs crates/backend-linux/src/ops/download_ops.rs
git commit -m "feat(backend-linux): persist explicit Auto graphics_api and resolve InstallSettings via live rules"
```

---

### Task 6: Live Catalog Evaluation, `RunnerKind` Detection & `launch_args` Merge in Launch Path (`dolphin-launcher` / `crates/backend-linux`)

**Files:**
- Modify: `dolphin-launcher/crates/backend-linux/src/ops/launch_ops.rs:415-465,832-855,2099-2140`

**Interfaces:**
- Consumes: `LinuxBackendInner::current_game_rules`, `GameRulesCatalog::evaluate`, `RunnerKind`, `PersistedInstallSettings::resolved_enable_wayland_with_default`, `PersistedInstallSettings::resolved_graphics_api_with_default`.
- Produces:
  - `pub(crate) fn detect_runner_kind(runner_root: &Path) -> dolphin_game_launcher::game_rules::RunnerKind`
  - Updated `pub(crate) fn resolve_effective_launch_args(rule_args: Vec<String>, user_args: Vec<String>, game_id: &str, configured_api: dolphin_domain::GraphicsApi, xxmi_active: bool) -> (Vec<String>, bool)`

- [ ] **Step 1: Write failing unit tests in `crates/backend-linux/src/ops/launch_ops.rs`**

Add tests:
- `detect_runner_kind_identifies_dolphin_proton_and_third_party_runners`: checks temp dir containing `dolphin-native.json` → `RunnerKind::DolphinProton`, path containing `GE-Proton` → `RunnerKind::GeProton`, `proton-cachyos` → `RunnerKind::ProtonCachyos`, `dw-proton` → `RunnerKind::DwProton`, generic path → `RunnerKind::Other`.
- `resolve_effective_launch_args_merges_rule_and_user_args_and_honors_user_dx_override`:
  - Rule `["-popupwindow", "-dx11"]` + user `["-dx12"]` + `GraphicsApi::Auto` → `["-popupwindow", "-dx12"]` (Review Focus #1: rule `-dx11` stripped when user manually supplies `-dx12`).
  - Rule `["-popupwindow"]` + user `[]` + `GraphicsApi::Dx11` on `"wuwa"` → `["-popupwindow", "-dx11"]`.
  - Rule `["-dx11"]` + user `[]` + `GraphicsApi::Dx12` on `"wuwa"` → `["-dx12"]`.
  - Rule `["-popupwindow"]` + user `["-popupwindow", "-windowed"]` + `GraphicsApi::Auto` → `["-popupwindow", "-windowed"]` (no duplicate flags).
  - XXMI active on `"wuwa"` with user `GraphicsApi::Dx12` → still enforces `"-dx11"` and returns `forced_notice == true`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd /home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-launcher && RUSTFLAGS="-C link-arg=-fuse-ld=lld" cargo test -p dolphin-backend-linux --lib resolve_effective_launch_args`
Expected: FAIL (`detect_runner_kind` missing / signature mismatch on `resolve_effective_launch_args`).

- [ ] **Step 3: Implement `detect_runner_kind`, update `resolve_effective_launch_args`, and wire live catalog into `launch_ops.rs:415-465`**

- `detect_runner_kind(runner_root)`: returns `RunnerKind::DolphinProton` if `runner_root.join("dolphin-native.json").is_file()` or lowercase path contains `"dolphin-proton"`; else checks `"ge-proton"`, `"cachyos"`, `"dw-proton"`, `"wine"`, fallback `RunnerKind::Other`.
- In `launch_ops.rs:415-465`:
  - Evaluate `let runner_kind = detect_runner_kind(&proton_root);` (or resolved runner dir) and `let rule_eval = inner.current_game_rules().evaluate(&inst.game_id, runner_kind);`.
  - Compute `let enable_wayland = inst.settings.resolved_enable_wayland_with_default(&inst.game_id, rule_eval.default_wayland);` BEFORE `should_inject_wayland`.
  - Compute `let configured_api = inst.settings.resolved_graphics_api_with_default(&inst.game_id, rule_eval.default_graphics_api);`.
  - Pass `rule_eval.launch_args.clone()` and `raw_user_args` into `resolve_effective_launch_args`.
- In `resolve_effective_launch_args`:
  - Check whether `user_args` contains any explicit DX flag (`-dx11`, `-dx12`, `-d3d11`, `-d3d12`, `-force-d3d11`, `-force-d3d12`, case-insensitive). If so (and `effective_api == GraphicsApi::Auto`), filter conflicting DX flags out of `rule_args` before combining.
  - Merge `rule_args` followed by `user_args` with exact-string deduplication, then call `apply_graphics_api_to_args(merged, game_id, effective_api)`.

- [ ] **Step 4: Run full verification across both repositories**

Run:
```bash
cd /home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton && python3 -m unittest tests/test_rules_bundle.py -v && cargo test
cd /home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-launcher && RUSTFLAGS="-C link-arg=-fuse-ld=lld" cargo test -p dolphin-domain -p dolphin-storage -p dolphin-game-launcher -p dolphin-backend-linux
```
Expected: All unit & integration tests PASS with zero regressions.

- [ ] **Step 5: Commit (`dolphin-launcher`)**

```bash
cd /home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-launcher
git add crates/backend-linux/src/ops/launch_ops.rs
git commit -m "feat(backend-linux): evaluate live remote game rules, RunnerKind, and launch_args merge"
```
