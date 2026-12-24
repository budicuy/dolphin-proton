# Remote Game Rules API (`dolphin-proton` → `dolphin-launcher`) Design

**Date:** 2026-12-24
**Scope:** Two repositories:
- **`dolphin-proton`** (`rules/*.json`, `scripts/build-rules-bundle.py`, `.github/workflows/publish-rules.yml`, `tests/`)
- **`dolphin-launcher`** (`crates/domain`, `crates/storage`, `crates/game-launcher`, `crates/backend-linux`, `crates/ui-controllers`)

---

## 1. Intent & Why

Currently, per-game compatibility rules (`env`, `unset_env`, `dll_overrides`, `ensure_files`, `prefix_symlinks`, Wayland defaults, and Graphics API launch behavior) are compiled directly into `dolphin-launcher`'s Rust source (`crates/game-launcher/src/game_rules.rs` and `crates/domain/src/settings.rs`). Every time a game update breaks a flag or requires a new environment variable, the maintainer has to edit, rebuild, and cut a new release of `dolphin-launcher`.

The goal is to make **`dolphin-proton/rules/*.json`** the single editable source of truth for per-game rules and launch defaults, automatically compiled and published as a static JSON bundle on GitHub, and fetched in the background by `dolphin-launcher` on startup with a **15-minute disk cache** (matching the existing launcher/Proton/HUD startup sync pattern). Updating a game's compatibility rule becomes a single JSON edit + push in `dolphin-proton` — no `dolphin-launcher` rebuild required.

### Goals
- Author one clean JSON file per game in `dolphin-proton/rules/<game_id>.json`.
- Validate all rule files and automatically publish a single compiled `bundle.json` to an orphan branch `rules-dist` via GitHub Actions whenever `rules/*.json` changes on `main`.
- Fetch `https://raw.githubusercontent.com/budicuy/dolphin-proton/rules-dist/bundle.json` in `dolphin-launcher` after startup (`POST_RENDER_SYNC_DELAY`) with a **15-minute TTL** and HTTP `ETag` (`If-None-Match`) conditional requests, stored atomically in `<cache_dir>/game-rules.json`.
- Preserve strict offline/failure resilience with precedence: **`User Override > Remote Cached Bundle > Embedded Fallback Snapshot`**.
- Support structured **custom launch defaults** (`defaults.graphics_api`, `defaults.wayland`, `launch_args`) plus **per-runner overrides** (`runner_overrides.dolphin_proton`, etc.) so rules stay clean when `dolphin-launcher` runs third-party Protons (GE-Proton, Proton-CachyOS, DW-Proton).
- Sync structured rule defaults (`defaults.graphics_api` and `defaults.wayland`) directly into the per-game Launch tab controls (Graphics API dropdown and Wayland toggle) so users transparently see what the rule applies, while **never overwriting explicit user overrides** when rules refresh.

### Non-Goals & Anti-Goals
- **Non-Goal:** Allowing remote JSON to execute arbitrary shell commands, scripts, or override the game executable/wrapper binary.
- **Non-Goal:** Fetching rules synchronously before first UI render (must never block launcher startup).
- **Non-Goal:** Adding a new dedicated Rules Management UI page or manual "Reset to Rule Default" button in this milestone (builder may keep UI changes minimal to existing Launch tab controls).
- **Anti-Goal (Security):** Accepting unsafe paths (absolute paths, `..` traversal, non-whitelisted symlink targets) or allowing `unset_env` to strip protected runner variables (`PROTECTED_UNSET_ENV`) from remote JSON.
- **Anti-Goal (UX):** Overwriting a user's manual DX11/DX12/Auto dropdown choice, manual Wayland toggle, manual `launch_args`, or manual `env_vars` when a remote rule bundle updates.
- **Anti-Goal (GitHub API):** Calling `api.github.com/repos/.../contents/rules` (which burns the unauthenticated 60 req/hr quota).

---

## 2. Approaches Considered

1. **Approach 1 — Auto-commit `rules/bundle.json` to `main`:**
   - GitHub Action validates `rules/*.json` and commits `rules/bundle.json` back to `main`; launcher fetches from `raw.githubusercontent.com/.../main/rules/bundle.json`.
   - *Trade-off:* Simplest URL, but every rule edit creates a bot commit on `main`, forcing `git pull` before local pushes and risking CI loop boilerplate.
2. **Approach 2 — Publish `bundle.json` to orphan branch `rules-dist` *(Chosen by User)*:**
   - Maintainer edits `rules/<game_id>.json` on `main`. GitHub Action validates all files against schema + security rules and force-pushes a single-commit orphan branch `rules-dist` containing `bundle.json`.
   - Launcher fetches `https://raw.githubusercontent.com/budicuy/dolphin-proton/rules-dist/bundle.json` (single HTTP GET, zero redirects, no GitHub REST API rate limit, full `ETag` / `304 Not Modified` support).
   - *Trade-off:* Keeps `main` git history 100% clean and matches raw CDN speed.
3. **Approach 3 — Publish `bundle.json` as a GitHub Release asset (`rules-latest`):**
   - GitHub Action uploads `bundle.json` to a mutable `rules-latest` release tag.
   - *Trade-off:* Clean `main` history, but adds an extra CDN redirect on every fetch and clutters the GitHub Releases page alongside versioned Proton releases.

---

## 3. Constraints & Security Invariants

1. **Schema version gating & fail-closed security validation (**my call**):**
   - `bundle.json` carries `"schema_version": 1`.
   - **Whole-bundle rejection (fail-closed) before overwriting disk cache:** `GameRulesCatalog::from_bundle_json` rejects the entire remote download (preserving the existing valid `<cache_dir>/game-rules.json` or embedded fallback) if:
     - JSON is malformed or exceeds the download cap (1 MiB);
     - `schema_version != 1`;
     - any game entry contains a security violation: unsafe `ensure_files` path (empty, absolute, or `..` traversal), unsafe `prefix_symlinks` (`user_dir_rel` fails `is_safe_relative_path`, unsafe `name_prefix`, `count > 256`, or non-whitelisted `target_root`), or an `unset_env` entry matching `PROTECTED_UNSET_ENV`.
   - **Forward-compatible additive tolerance:** Runtime deserialization does **not** use `deny_unknown_fields`: unknown extra JSON fields, unknown `runner_overrides` keys, or unknown optional `defaults.graphics_api` string values (treated as `None`) are ignored gracefully so deployed launchers keep working across minor additive fields under `schema_version: 1`. (By contrast, `scripts/build-rules-bundle.py` in CI runs in strict mode and rejects typos/unknown fields on PRs.)
   - **Defense in depth at apply time:** `apply_game_rule_env`, `apply_ensure_files`, and `apply_prefix_symlinks` still retain all existing runtime guards (`PROTECTED_UNSET_ENV`, `is_safe_relative_path`, `MAX_PREFIX_SYMLINK_EXPANSION`).
2. **Declarative-only rule actions (No RCE):** Rules may only declare `defaults` (`graphics_api`, `wayland`), `launch_args`, `env`, `unset_env`, `dll_overrides`, `ensure_files`, `prefix_symlinks`, and `runner_overrides`. No shell command, script, or executable-path override fields are permitted.
3. **CI + runtime parity:** `scripts/build-rules-bundle.py` enforces all security checks above plus `launch_args` non-empty string validation before publishing to `rules-dist`. At runtime, `launch_args` entries are passed directly via `Command::args` (never evaluated by a shell) with whitespace-only entries rejected.
4. **Atomic cache writes & short timeouts:** Disk cache (`<cache_dir>/game-rules.json`) must be written via `dolphin_storage::atomic_write_bytes` so partial writes never corrupt cached rules, and HTTP fetches use a short timeout (10s).

---

## 4. `dolphin-proton` Repository Design

### 4.1 Per-Game File Format (`rules/<game_id>.json`)

Each game lives in its own JSON file under `rules/` (filename stem must match `game_id`, lowercase ASCII `a-z0-9_-`):

```json
{
  "game_id": "wuwa",
  "defaults": {
    "graphics_api": "auto",
    "wayland": false
  },
  "launch_args": [],
  "env": {
    "SteamGameId": "3513350",
    "SteamAppId": "3513350",
    "STEAM_COMPAT_APP_ID": "3513350"
  },
  "unset_env": ["SteamOS", "SteamDeck"],
  "dll_overrides": ["KRSDKExternal.exe=d"],
  "ensure_files": [
    {
      "if_exists_rel": "ThirdParty/KrPcSdk_Global/KRSDKRes/KRSDKWebViewOSR/KRWebClient.exe",
      "create_rel": "ThirdParty/KrPcSdk_Global/KRSDKRes/KRSDKWebViewOSR/usebitmap.flag"
    },
    {
      "if_exists_rel": "ThirdParty/KrPcSdk_CN/KRSDKRes/KRSDKWebViewOSR/KRWebClient.exe",
      "create_rel": "ThirdParty/KrPcSdk_CN/KRSDKRes/KRSDKWebViewOSR/usebitmap.flag"
    }
  ],
  "prefix_symlinks": [],
  "runner_overrides": {
    "dolphin_proton": {
      "env": {
        "DOLPHIN_PROTON_NO_STEAM_SHIM": "1"
      }
    }
  }
}
```

**Schema field contract (all fields except `game_id` are optional and default to empty/`null`):**
- `game_id` (`string`, required): canonical lowercase game identifier matching `dolphin-launcher` catalog IDs (e.g. `wuwa`, `hsr`, `hi3`, `petit_planet`, `genshin`, `zzz`, `endfield`, `nte`, `gfl2`).
- `defaults` (`object`, optional):
  - `graphics_api` (`"auto" | "dx11" | "dx12"`, optional): default selection for the Launch tab Graphics API dropdown when the game supports Graphics API switching and the user has not explicitly chosen a value.
  - `wayland` (`boolean`, optional): default state for the Launch tab Wayland toggle (`PROTON_ENABLE_WAYLAND=1`) when the user has not explicitly toggled it.
- `launch_args` (`string[]`, optional): extra CLI arguments appended before user args (excluding DX flags if overridden by dropdown/user).
- `env` (`map<string, string>`, optional): default environment variables (`User > Rule`).
- `unset_env` (`string[]`, optional): environment variables stripped unless explicitly set by user or protected.
- `dll_overrides` (`string[]`, optional): `WINEDLLOVERRIDES` entries merged non-destructively (`User > Rule`).
- `ensure_files` (`array<{ if_exists_rel, create_rel }>`, optional): files created relative to `raw_executable.parent()`.
- `prefix_symlinks` (`array<{ user_dir_rel, name_prefix, count?, target_root }>`, optional): `target_root` is `"dev_shm"`.
- `runner_overrides` (`map<runner_key, RunnerRuleOverride>`, optional): conditional delta merged on top of the base game rule when the active runner matches `runner_key`.
  - Recognized `runner_key` values (initial set — **my call**, extensible without breaking old launchers because unknown keys are ignored): `"dolphin_proton"`, `"ge_proton"`, `"proton_cachyos"`, `"dw_proton"`, `"wine"`.
  - Each `RunnerRuleOverride` may specify any subset of `defaults`, `launch_args`, `env`, `unset_env`, `dll_overrides`, `ensure_files`, `prefix_symlinks`. Merging semantics: `defaults` fields override base if `Some`; `env` keys override base keys; lists (`launch_args`, `unset_env`, `dll_overrides`, `ensure_files`, `prefix_symlinks`) append with deduplication.

### 4.2 Initial Migrated Rules (`dolphin-proton/rules/*.json`)

All current rules from `dolphin-launcher/crates/game-launcher/src/game_rules.rs` and `crates/domain/src/settings.rs` (`default_enable_wayland_for_game`) are migrated 1:1 into:
- `rules/wuwa.json` (`SteamGameId/SteamAppId/STEAM_COMPAT_APP_ID=3513350`, `unset_env: ["SteamOS", "SteamDeck"]`, `dll_overrides: ["KRSDKExternal.exe=d"]`, `ensure_files` Global & CN `usebitmap.flag`, `runner_overrides.dolphin_proton.env: { "DOLPHIN_PROTON_NO_STEAM_SHIM": "1" }`)
- `rules/hsr.json` (`runner_overrides.dolphin_proton.env: { "DOLPHIN_PROTON_FORCE_STEAM_SHIM": "1", "BLOCK_FIRST_REQ": "1", "STUB_WINTRUST": "1" }`)
- `rules/hi3.json` (`runner_overrides.dolphin_proton.env: { "DOLPHIN_PROTON_FORCE_STEAM_SHIM": "1" }`)
- `rules/petit_planet.json` (`defaults.wayland: true`, `runner_overrides.dolphin_proton.env: { "DOLPHIN_PROTON_FORCE_STEAM_SHIM": "1" }`)
- `rules/genshin.json` (`env: { "WINE_DISABLE_VULKAN_OPWR": "1" }`, `runner_overrides.dolphin_proton.env: { "WINE_ENABLE_TIMEOUT_FIX": "1", "DOLPHIN_PROTON_FORCE_STEAM_SHIM": "1" }`)
- `rules/zzz.json` (`env: { "WINE_DISABLE_VULKAN_OPWR": "1" }`, `runner_overrides.dolphin_proton.env: { "DOLPHIN_PROTON_FORCE_STEAM_SHIM": "1" }`)
- `rules/endfield.json` (`prefix_symlinks` `HG_IL2CPP_MMAP0..63 -> dev_shm`, `runner_overrides.dolphin_proton.env: { "DOLPHIN_PROTON_NO_STEAM_SHIM": "1" }`)
- `rules/nte.json` (`env: { "LANG": "en_US.UTF-8", "LC_ALL": "en_US.UTF-8", "LANGUAGE": "en_US:en" }`, `unset_env: ["SteamAppId", "SteamGameId", "STEAM_COMPAT_APP_ID"]`)
- `rules/gfl2.json` (`defaults.wayland: true`)

> Note: `WINE_ENABLE_TIMEOUT_FIX`, `BLOCK_FIRST_REQ`, `STUB_WINTRUST`, `DOLPHIN_PROTON_FORCE_STEAM_SHIM`, and `DOLPHIN_PROTON_NO_STEAM_SHIM` are placed under `runner_overrides.dolphin_proton` (**my call**) because those patches/shim hooks are specific to `dolphin-proton` and no-ops/unwanted on third-party Protons, while universal rules (`SteamGameId`, `KRSDKExternal.exe=d`, `usebitmap.flag`, `WINE_DISABLE_VULKAN_OPWR`, `HG_IL2CPP_MMAP`, NTE locale, Wayland defaults) stay at top level for all runners.

### 4.3 Compiled Bundle Format (`rules-dist` branch → `bundle.json`)

```json
{
  "schema_version": 1,
  "generated_at": "2026-12-24T06:00:00Z",
  "source_commit": "abc1234...",
  "games": {
    "endfield": { ... },
    "genshin": { ... },
    "gfl2": { ... },
    "hi3": { ... },
    "hsr": { ... },
    "nte": { ... },
    "petit_planet": { ... },
    "wuwa": { ... },
    "zzz": { ... }
  }
}
```

### 4.4 Validator Script & GitHub Action (`dolphin-proton`)
- **`scripts/build-rules-bundle.py`** (standard library Python 3 only, zero pip deps):
  - Scans `rules/*.json` in sorted order, validates schema, checks filename stem == `game_id`, rejects unknown fields (or validates strictly), enforces security checks (`PROTECTED_UNSET_ENV`, safe relative paths, `target_root == "dev_shm"`, `count <= 256`, valid `graphics_api` enum).
  - Emits deterministic sorted JSON to `--out <path>` (`bundle.json`).
  - Also run in `.github/workflows/ci.yml` on PRs/pushes so broken JSON can never merge to `main`.
- **`.github/workflows/publish-rules.yml`**:
  - Trigger: `push` to `main` touching `rules/**` or `scripts/build-rules-bundle.py`, plus `workflow_dispatch`.
  - Runs `python3 scripts/build-rules-bundle.py --out /tmp/bundle.json`.
  - Force-pushes a clean single-commit orphan branch `rules-dist` containing `bundle.json` (and a tiny `README.md` noting it's auto-generated).

---

## 5. `dolphin-launcher` Repository Design

### 5.1 Rules Catalog & Precedence (`crates/game-launcher`)
- Add `crates/game-launcher/assets/embedded_rules.json` (snapshot of `bundle.json` embedded via `include_str!`).
- Replace the hardcoded `match` inside `crates/game-launcher/src/game_rules.rs` with a serializable `GameRulesBundle` / `GameRulesCatalog`:
  - `GameRulesCatalog::embedded()` parses `embedded_rules.json` (infallible in tests).
  - `GameRulesCatalog::from_bundle_json(raw: &str)` validates `schema_version == 1` and security constraints.
  - `catalog.evaluate(game_id: &str, runner_kind: RunnerKind) -> GameRuleEvaluation`:
    - Looks up `game_id` (case-insensitive) in the active catalog; if missing in remote bundle, falls back to empty `GameRuleEvaluation` (remote bundle is authoritative when valid and `schema_version == 1`, so removing a rule remotely actually takes effect!).
    - Merges `runner_overrides.get(runner_kind.as_key())` on top of the base game rule.
  - Keep `evaluate_game_rules(game_id)` as a convenience wrapper using `GameRulesCatalog::embedded()` + `RunnerKind::DolphinProton` for existing call sites/tests that don't pass a catalog, while production launch and UI resolution use the live catalog from `LinuxBackendInner`.
- Extend `GameRuleEvaluation` with:
  - `pub default_graphics_api: Option<GraphicsApi>`
  - `pub default_wayland: Option<bool>`
  - `pub launch_args: Vec<String>`

### 5.2 Runner Kind Identification & Scope (**My Call**)
- **Scope:** Remote rules and `RunnerKind` apply to the **catalog game path** (`crates/game-launcher` + `crates/backend-linux/src/ops/launch_ops.rs` + catalog `InstallSettings` resolution). Local Games (`local_runtime_ops.rs`, `is_local_game == true`, `local-<slug>` IDs) remain untouched in this milestone — `RunnerKind` / `runner_overrides` is wired cleanly into the catalog evaluator and `launch_ops.rs` now so the future catalog Proton switcher works immediately with zero schema migration.
- Derive `RunnerKind` from the resolved runner directory/manifest before launch (and default to `RunnerKind::DolphinProton` for UI display when the active catalog runner is Dolphin Proton):
  - Presence of `dolphin-native.json` or runner path/id containing `dolphin-proton` → `RunnerKind::DolphinProton`
  - Otherwise match known names (`ge-proton` → `GeProton`, `cachyos` → `ProtonCachyos`, `dw-proton` → `DwProton`, fallback → `Other`).
  - Universal top-level rules always apply regardless of `RunnerKind`; only `runner_overrides.<key>` is gated by `RunnerKind`.

### 5.3 Background Sync & 15-Minute Cache (`crates/storage` + `crates/backend-linux`)
- **Constants & URL:**
  - `DEFAULT_GAME_RULES_URL = "https://raw.githubusercontent.com/budicuy/dolphin-proton/rules-dist/bundle.json"`
  - Allow override via env var `DOLPHIN_GAME_RULES_URL` (**my call**, makes local testing & self-hosting trivial).
  - Disk cache path: `<cache_dir>/game-rules.json` (stores raw validated `bundle.json` bytes).
- **TTL State in `StartupSyncCache` (`crates/storage/src/fast_startup.rs`):**
  - Add fields to `StartupSyncState`:
    - `pub last_game_rules_check_unix: u64`
    - `pub cached_game_rules_etag: Option<String>`
  - Add methods reusing `UPDATE_CHECK_CACHE_TTL_SECS` (`15 * 60` seconds):
    - `pub fn should_sync_game_rules(&self, has_cached_file: bool, now_s: u64) -> bool`
    - `pub fn mark_game_rules_synced(&mut self, etag: Option<String>, now_s: u64)`
- **Startup Load + Background Refresh (`crates/backend-linux`):**
  1. **Synchronous on backend init (fast, <1 ms, zero network):** Load `<cache_dir>/game-rules.json` if present and valid (`schema_version == 1`), else fall back to `GameRulesCatalog::embedded()`. Store in `LinuxBackendInner.game_rules: Arc<RwLock<GameRulesCatalog>>`.
  2. **Background task after `POST_RENDER_SYNC_DELAY` (`120 ms`):** Spawn `run_startup_game_rules_sync(inner)` alongside `run_startup_proton_sync`, `run_startup_hud_sync`, and `run_background_app_update_sync` in `crates/backend-linux/src/ops/library_ops.rs`:
     - Check `sync_cache.should_sync_game_rules(cache_path.is_file(), now_s)`. If fresh (< 15 min), return immediately.
     - Send HTTP GET with `If-None-Match: <cached_etag>` (if present) and 10s timeout.
     - On `304 Not Modified`: update `last_game_rules_check_unix = now_s` and save `sync_cache`.
     - On `200 OK`: enforce max size (1 MiB), parse & validate via `GameRulesCatalog::from_bundle_json`, atomically write `<cache_dir>/game-rules.json`, update `sync_cache` (`now_s`, new `ETag`), replace in-memory `inner.game_rules`, and trigger UI settings refresh (Section 5.4).
     - On network error / non-200 / invalid schema: log to stderr, do NOT overwrite disk cache or in-memory catalog, and leave `last_game_rules_check_unix` unchanged (or backoff softly — left to builder).

### 5.4 UI Sync & Explicit User Override Semantics (Graphics API Dropdown, Wayland Toggle, Launch Args)

This is the core UX guarantee: **users see rule defaults reflected in the Launch tab controls, and any manual user edit always wins over remote rule updates.**

1. **Distinguishing "Unset (Follow Rule)" vs "Explicit User Override" in `PersistedInstallSettings` (`crates/storage/src/store.rs`):**
   - **Wayland (`enable_wayland: Option<bool>`):** Already distinguishes `None` (follow rule) vs `Some(true)` / `Some(false)` (explicit user override).
     - Resolution: `self.enable_wayland.unwrap_or_else(|| if self.local_runtime.enable_wayland { true } else { rule_default_wayland.unwrap_or(false) })`.
     - `default_enable_wayland_for_game` in `crates/domain/src/settings.rs` becomes a fallback only when no rule catalog is consulted (or delegated to the catalog).
   - **Graphics API (`graphics_api: String`):**
     - Currently `""` means both "unset" and "explicit Auto" because `library_ops.rs` saves `String::new()` when `api == GraphicsApi::Auto`.
     - **Change:**
       - `""` (empty / absent in `config.json`) = **unset (follow rule's `defaults.graphics_api`, falling back to `GraphicsApi::Auto`)**.
       - `"auto"` = **explicit user override to Auto** (saved whenever the user explicitly selects `Auto` in the dropdown!).
       - `"dx11"` / `"dx12"` = **explicit user override to DX11 / DX12**.
     - Backward compatibility: existing `config.json` files with `graphics_api: ""` naturally inherit rule defaults; existing files with `"dx11"` or `"dx12"` are preserved as explicit user overrides!
     - Resolution (`resolved_graphics_api(&self, game_id: &str, rule_default: Option<GraphicsApi>) -> GraphicsApi`):
       - If `!supports_graphics_api_switch(game_id)` → `GraphicsApi::Auto`.
       - Else if `self.graphics_api.trim().is_empty()` → `rule_default.unwrap_or(GraphicsApi::Auto)`.
       - Else → `GraphicsApi::from_str_lossy(&self.graphics_api)`.
   - **Live UI Update After Background Sync:**
     - Whenever `run_startup_game_rules_sync` swaps in a new `GameRulesCatalog`, it iterates over configured installs in `schema` and compares the old vs new resolved `InstallSettings` (`enable_wayland`, `graphics_api`). For any install whose effective domain `InstallSettings` changed (i.e. an install that was following defaults and whose rule default changed), it emits `BackendEvent::InstallSettingsUpdated { install_id, settings }` so the Launch tab dropdown and Wayland toggle update live without restarting the launcher.
     - Installs where the user already made an explicit override are unaffected because their persisted `enable_wayland: Some(...)` or non-empty `graphics_api` still wins.

2. **Launch Args Merge & Conflict Resolution (`crates/backend-linux/src/ops/launch_ops.rs`):**
   - Precedence: **`User > Rule`**, with XXMI DX11 enforcement preserved where applicable.
   - Order of assembly:
     1. Start with `rule_eval.launch_args`.
     2. Append parsed user `inst.settings.launch_args` (avoiding exact duplicate flags).
     3. Resolve `effective_api = inst.settings.resolved_graphics_api(&inst.game_id, rule_eval.default_graphics_api)` (preserving existing XXMI `enforce_dx11` logic).
     4. Apply `apply_graphics_api_to_args(combined_args, &inst.game_id, effective_api)`:
        - If `effective_api` is `Dx11` or `Dx12`, conflicting DX flags (`-dx11`, `-dx12`, `-d3d11`, `-d3d12`, `-force-d3d11`, `-force-d3d12`) from either rule or user are stripped and the resolved flag is appended.
        - If the user explicitly chose `Auto` (`graphics_api == "auto"`) AND typed a manual DX flag in `launch_args` (e.g. `-dx12`), strip any conflicting DX flag that came from `rule_eval.launch_args` so the user's manual flag still wins!

---

## 6. Decisions Left to the Builder

- Exact HTTP client reuse (`reqwest::Client` configuration, User-Agent string, and failure backoff policy if offline).
- Exact helper function signatures and internal module decomposition inside `crates/game-launcher` and `crates/backend-linux/src/ops/game_rules_ops.rs`.
- Exact error logging format when a remote bundle fails validation or HTTP fetch.
- Whether `dolphin-proton/scripts/build-rules-bundle.py` is also wired into `dolphin-proton`'s local smoke test script.
- Exact test structure across unit tests (schema validation, precedence, DX11/DX12 override, Wayland override, ETag/TTL cache, security rejection) and integration tests.
