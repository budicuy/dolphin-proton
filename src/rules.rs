use std::collections::{BTreeMap, HashSet};
use std::ffi::OsStr;
use std::fs::{self, DirBuilder, OpenOptions, Permissions};
use std::io::ErrorKind;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt, symlink};
use std::path::{Component, Path, PathBuf};

use serde::Deserialize;

/// Batas atas aman jumlah ekspansi symlink per entri `PrefixSymlinkRule`.
pub const MAX_PREFIX_SYMLINK_EXPANSION: u16 = 256;

/// Root target symlink yang ter-whitelist.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum SymlinkTargetRoot {
    DevShm,
}

/// Aturan deklaratif untuk memetakan file (atau rentang berindeks `0..count`)
/// di bawah `drive_c/users/<user>/<user_dir_rel>` ke target ter-whitelist.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq, Hash)]
pub struct PrefixSymlinkRule {
    pub user_dir_rel: PathBuf,
    pub name_prefix: String,
    #[serde(default)]
    pub count: Option<u16>,
    pub target_root: SymlinkTargetRoot,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct GameRule {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub match_criteria: RuleMatch,
    #[serde(default)]
    pub steam_game_id: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub unset_env: Vec<String>,
    #[serde(default)]
    pub dll_overrides: Vec<String>,
    #[serde(default)]
    pub use_steam_shim: Option<bool>,
    #[serde(default)]
    pub ensure_files: Vec<EnsureFileRule>,
    #[serde(default)]
    pub prefix_symlinks: Vec<PrefixSymlinkRule>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct RuleMatch {
    #[serde(default)]
    pub exe_all: Vec<String>,
    #[serde(default)]
    pub exe_any: Vec<String>,
    #[serde(default)]
    pub steam_app_ids: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct EnsureFileRule {
    pub if_exists_rel: PathBuf,
    pub create_rel: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedRules {
    pub rules: Vec<GameRule>,
    pub builtin_count: usize,
    pub custom_count: usize,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuleEvaluation {
    pub matched_rule_ids: Vec<String>,
    pub steam_game_id: Option<String>,
    pub env: BTreeMap<String, String>,
    pub unset_env: Vec<String>,
    pub dll_overrides: Vec<String>,
    pub use_steam_shim: Option<bool>,
    pub ensure_files: Vec<EnsureFileRule>,
    pub prefix_symlinks: Vec<PrefixSymlinkRule>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RuleFilePayload {
    Single(Box<GameRule>),
    Multiple(Vec<GameRule>),
}

pub fn builtin_rules() -> Vec<GameRule> {
    vec![
        GameRule {
            id: "wuthering-waves".to_string(),
            name: "Wuthering Waves".to_string(),
            match_criteria: RuleMatch {
                exe_all: vec!["client-win64-shipping.exe".to_string()],
                exe_any: vec!["wuwa".to_string(), "wuthering".to_string()],
                steam_app_ids: vec!["3513350".to_string()],
            },
            steam_game_id: Some("3513350".to_string()),
            env: BTreeMap::new(),
            unset_env: vec!["SteamOS".to_string(), "SteamDeck".to_string()],
            dll_overrides: vec!["KRSDKExternal.exe=d".to_string()],
            use_steam_shim: Some(false),
            ensure_files: vec![
                EnsureFileRule {
                    if_exists_rel: PathBuf::from(
                        "ThirdParty/KrPcSdk_Global/KRSDKRes/KRSDKWebViewOSR/KRWebClient.exe",
                    ),
                    create_rel: PathBuf::from(
                        "ThirdParty/KrPcSdk_Global/KRSDKRes/KRSDKWebViewOSR/usebitmap.flag",
                    ),
                },
                EnsureFileRule {
                    if_exists_rel: PathBuf::from(
                        "ThirdParty/KrPcSdk_CN/KRSDKRes/KRSDKWebViewOSR/KRWebClient.exe",
                    ),
                    create_rel: PathBuf::from(
                        "ThirdParty/KrPcSdk_CN/KRSDKRes/KRSDKWebViewOSR/usebitmap.flag",
                    ),
                },
            ],
            prefix_symlinks: Vec::new(),
        },
        GameRule {
            id: "honkai-star-rail".to_string(),
            name: "Honkai: Star Rail".to_string(),
            match_criteria: RuleMatch {
                exe_all: Vec::new(),
                exe_any: vec!["starrail.exe".to_string()],
                steam_app_ids: Vec::new(),
            },
            steam_game_id: None,
            // Patch `ws2_32.dll` (0003) dan `wintrust.dll` (0004) aktif otomatis
            // untuk StarRail.exe di sisi Wine tanpa `jsproxy.dll` / `STUB_WINTRUST`.
            env: BTreeMap::new(),
            unset_env: Vec::new(),
            dll_overrides: Vec::new(),
            use_steam_shim: Some(true),
            ensure_files: Vec::new(),
            prefix_symlinks: Vec::new(),
        },
        GameRule {
            id: "genshin-impact".to_string(),
            name: "Genshin Impact".to_string(),
            match_criteria: RuleMatch {
                exe_all: Vec::new(),
                exe_any: vec!["genshinimpact.exe".to_string(), "yuanshen.exe".to_string()],
                steam_app_ids: Vec::new(),
            },
            steam_game_id: None,
            env: BTreeMap::from([
                ("WINE_ENABLE_TIMEOUT_FIX".to_string(), "1".to_string()),
                ("WINE_DISABLE_VULKAN_OPWR".to_string(), "1".to_string()),
            ]),
            unset_env: Vec::new(),
            dll_overrides: Vec::new(),
            use_steam_shim: Some(true),
            ensure_files: Vec::new(),
            prefix_symlinks: Vec::new(),
        },
        GameRule {
            id: "zenless-zone-zero".to_string(),
            name: "Zenless Zone Zero".to_string(),
            match_criteria: RuleMatch {
                exe_all: Vec::new(),
                exe_any: vec!["zenlesszonezero.exe".to_string()],
                steam_app_ids: Vec::new(),
            },
            steam_game_id: None,
            env: BTreeMap::from([("WINE_DISABLE_VULKAN_OPWR".to_string(), "1".to_string())]),
            unset_env: Vec::new(),
            dll_overrides: Vec::new(),
            use_steam_shim: Some(true),
            ensure_files: Vec::new(),
            prefix_symlinks: Vec::new(),
        },
        GameRule {
            id: "honkai-impact-3rd".to_string(),
            name: "Honkai Impact 3rd".to_string(),
            match_criteria: RuleMatch {
                exe_all: Vec::new(),
                exe_any: vec!["bh3.exe".to_string()],
                steam_app_ids: Vec::new(),
            },
            steam_game_id: None,
            env: BTreeMap::new(),
            unset_env: Vec::new(),
            dll_overrides: Vec::new(),
            use_steam_shim: Some(true),
            ensure_files: Vec::new(),
            prefix_symlinks: Vec::new(),
        },
        GameRule {
            id: "arknights-endfield".to_string(),
            name: "Arknights: Endfield".to_string(),
            match_criteria: RuleMatch {
                exe_all: Vec::new(),
                exe_any: vec![
                    "endfield.exe".to_string(),
                    "dolphin-endfield-bridge.exe".to_string(),
                ],
                steam_app_ids: Vec::new(),
            },
            steam_game_id: None,
            env: BTreeMap::new(),
            unset_env: Vec::new(),
            dll_overrides: Vec::new(),
            use_steam_shim: Some(false),
            ensure_files: Vec::new(),
            prefix_symlinks: vec![PrefixSymlinkRule {
                user_dir_rel: PathBuf::from("AppData/LocalLow"),
                name_prefix: "HG_IL2CPP_MMAP".to_string(),
                count: Some(64),
                target_root: SymlinkTargetRoot::DevShm,
            }],
        },
    ]
}

pub fn resolve_custom_rules_dir(host_env: &BTreeMap<String, String>) -> Option<PathBuf> {
    if let Some(dir) = host_env
        .get("DOLPHIN_PROTON_RULES_DIR")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        return Some(PathBuf::from(dir));
    }

    if let Some(xdg) = host_env
        .get("XDG_CONFIG_HOME")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        return Some(PathBuf::from(xdg).join("dolphin-proton/rules"));
    }

    host_env
        .get("HOME")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|home| PathBuf::from(home).join(".config/dolphin-proton/rules"))
}

pub fn load_rules(host_env: &BTreeMap<String, String>) -> LoadedRules {
    let mut rules = builtin_rules();
    let builtin_count = rules.len();
    let mut custom_count = 0usize;
    let mut warnings = Vec::new();

    let Some(rules_dir) = resolve_custom_rules_dir(host_env) else {
        return LoadedRules {
            rules,
            builtin_count,
            custom_count,
            warnings,
        };
    };

    if !rules_dir.is_dir() {
        return LoadedRules {
            rules,
            builtin_count,
            custom_count,
            warnings,
        };
    }

    let entries = match fs::read_dir(&rules_dir) {
        Ok(rd) => rd,
        Err(err) => {
            warnings.push(format!(
                "failed to read rules directory {}: {err}",
                rules_dir.display()
            ));
            return LoadedRules {
                rules,
                builtin_count,
                custom_count,
                warnings,
            };
        }
    };

    let mut json_files: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
        })
        .collect();
    json_files.sort();

    for path in json_files {
        let raw = match fs::read_to_string(&path) {
            Ok(s) => s,
            Err(err) => {
                warnings.push(format!("failed to read rule file {}: {err}", path.display()));
                continue;
            }
        };

        let parsed = match serde_json::from_str::<RuleFilePayload>(&raw) {
            Ok(RuleFilePayload::Single(rule)) => vec![*rule],
            Ok(RuleFilePayload::Multiple(list)) => list,
            Err(err) => {
                warnings.push(format!(
                    "ignoring invalid rule JSON {}: {err}",
                    path.display()
                ));
                continue;
            }
        };

        for custom_rule in parsed {
            custom_count += 1;
            if let Some(pos) = rules.iter().position(|r| r.id == custom_rule.id) {
                rules[pos] = custom_rule;
            } else {
                rules.push(custom_rule);
            }
        }
    }

    LoadedRules {
        rules,
        builtin_count,
        custom_count,
        warnings,
    }
}

fn rule_matches(rule: &GameRule, exe_lower: &str, host_env: &BTreeMap<String, String>) -> bool {
    let criteria = &rule.match_criteria;
    if criteria.steam_app_ids.is_empty()
        && criteria.exe_all.is_empty()
        && criteria.exe_any.is_empty()
    {
        return false;
    }

    let steam_match = !criteria.steam_app_ids.is_empty()
        && ["SteamGameId", "SteamAppId"].iter().any(|key| {
            host_env
                .get(*key)
                .map(|v| v.trim())
                .filter(|v| !v.is_empty())
                .is_some_and(|val| criteria.steam_app_ids.iter().any(|id| id == val))
        });

    if steam_match {
        return true;
    }

    if criteria.exe_all.is_empty() && criteria.exe_any.is_empty() {
        return false;
    }

    let all_ok = criteria
        .exe_all
        .iter()
        .all(|sub| exe_lower.contains(&sub.to_ascii_lowercase()));
    let any_ok = criteria.exe_any.is_empty()
        || criteria
            .exe_any
            .iter()
            .any(|sub| exe_lower.contains(&sub.to_ascii_lowercase()));

    all_ok && any_ok
}

pub fn evaluate_rules(
    rules: &[GameRule],
    exe_path: &str,
    host_env: &BTreeMap<String, String>,
) -> RuleEvaluation {
    if host_env
        .get("DOLPHIN_PROTON_NO_RULES")
        .is_some_and(|v| v == "1")
    {
        return RuleEvaluation::default();
    }

    let exe_lower = exe_path.to_ascii_lowercase();
    let matched: Vec<&GameRule> = rules
        .iter()
        .filter(|r| rule_matches(r, &exe_lower, host_env))
        .collect();

    if matched.is_empty() {
        return RuleEvaluation::default();
    }

    let mut eval = RuleEvaluation::default();
    let mut seen_ensure_rels = HashSet::new();
    let mut seen_prefix_symlinks = HashSet::new();

    for rule in &matched {
        eval.matched_rule_ids.push(rule.id.clone());

        if let Some(id) = &rule.steam_game_id {
            eval.steam_game_id = Some(id.clone());
        }
        for raw_key in &rule.unset_env {
            let key = raw_key.trim();
            if key.is_empty() {
                continue;
            }
            eval.env.remove(key);
            if !eval.unset_env.iter().any(|existing| existing == key) {
                eval.unset_env.push(key.to_string());
            }
        }
        for (k, v) in &rule.env {
            eval.unset_env.retain(|existing| existing != k);
            eval.env.insert(k.clone(), v.clone());
        }
        if let Some(use_shim) = rule.use_steam_shim {
            eval.use_steam_shim = Some(use_shim);
        }
        for ef in &rule.ensure_files {
            if seen_ensure_rels.insert(ef.create_rel.clone()) {
                eval.ensure_files.push(ef.clone());
            }
        }
        for ps in &rule.prefix_symlinks {
            if seen_prefix_symlinks.insert(ps.clone()) {
                eval.prefix_symlinks.push(ps.clone());
            }
        }
    }

    // Later rules take precedence over earlier rules in first-seen-wins DLL override merging.
    for rule in matched.iter().rev() {
        eval.dll_overrides.extend(rule.dll_overrides.iter().cloned());
    }

    eval
}

pub fn should_use_steam_shim(
    eval: &RuleEvaluation,
    host_env: &BTreeMap<String, String>,
    has_steam_shim_file: bool,
) -> bool {
    if !has_steam_shim_file {
        return false;
    }
    if host_env
        .get("DOLPHIN_PROTON_NO_STEAM_SHIM")
        .is_some_and(|v| v == "1")
    {
        return false;
    }
    if host_env
        .get("DOLPHIN_PROTON_FORCE_STEAM_SHIM")
        .is_some_and(|v| v == "1")
    {
        return true;
    }
    eval.use_steam_shim.unwrap_or(false)
}

fn is_safe_relative_path(path: &Path) -> Option<&Path> {
    if path.as_os_str().is_empty() || path.is_absolute() {
        return None;
    }
    for comp in path.components() {
        match comp {
            Component::Normal(_) | Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(path)
}

pub fn apply_ensure_files(exe_dir: &Path, rules: &[EnsureFileRule]) -> usize {
    let mut created_count = 0usize;
    for rule in rules {
        let Some(if_exists) = is_safe_relative_path(&rule.if_exists_rel) else {
            continue;
        };
        let Some(create_rel) = is_safe_relative_path(&rule.create_rel) else {
            continue;
        };

        if !exe_dir.join(if_exists).exists() {
            continue;
        }

        let target = exe_dir.join(create_rel);
        if target.exists() {
            continue;
        }

        if let Some(parent) = target.parent()
            && fs::create_dir_all(parent).is_err()
        {
            continue;
        }

        if OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&target)
            .is_ok()
        {
            created_count += 1;
        }
    }
    created_count
}

fn is_safe_user_dir_rel(path: &Path) -> Option<Vec<&OsStr>> {
    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty()
        || path.is_absolute()
        || bytes.contains(&b'\\')
        || bytes.contains(&0)
        || bytes.split(|&b| b == b'/').any(|seg| seg.is_empty())
    {
        return None;
    }

    let mut normals = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Normal(seg) => normals.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if normals.is_empty() {
        return None;
    }
    Some(normals)
}

fn is_safe_single_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
        && name.chars().all(|c| c.is_ascii_graphic())
}

fn is_reserved_windows_user(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "public" | "all users" | "default" | "default user"
    )
}

fn normalize_path_for_hash(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };

    let mut cur = abs.as_path();
    let mut tail: Vec<&OsStr> = Vec::new();
    loop {
        if let Ok(canon) = fs::canonicalize(cur) {
            let mut out = canon;
            for seg in tail.into_iter().rev() {
                out.push(seg);
            }
            return out;
        }
        let Some(parent) = cur.parent() else {
            return abs;
        };
        if let Some(name) = cur.file_name() {
            tail.push(name);
        }
        if parent == cur {
            return abs;
        }
        cur = parent;
    }
}

fn fnv1a_64_hex(bytes: &[u8]) -> String {
    const FNV_OFFSET_BASIS: u64 = 0xcbf29ce484222325;
    const FNV_PRIME: u64 = 0x00000100000001b3;
    let mut hash = FNV_OFFSET_BASIS;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    format!("{hash:016x}")
}

fn ensure_owned_0700_dir(dir: &Path, euid: u32) -> bool {
    match DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
        Err(_) => return false,
    }
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != euid {
        return false;
    }
    fs::set_permissions(dir, Permissions::from_mode(0o700)).is_ok()
}

fn prepare_shm_scope_dir(dev_shm_root: &Path, wineprefix: &Path) -> Option<PathBuf> {
    if !fs::metadata(dev_shm_root)
        .map(|m| m.is_dir())
        .unwrap_or(false)
    {
        return None;
    }
    let euid = unsafe { libc::geteuid() };
    let uid_dir = dev_shm_root.join(format!("dolphin-proton-{euid}"));
    if !ensure_owned_0700_dir(&uid_dir, euid) {
        return None;
    }
    let normalized = normalize_path_for_hash(wineprefix);
    let pfx_hash16 = fnv1a_64_hex(normalized.as_os_str().as_bytes());
    let scope_dir = uid_dir.join(pfx_hash16);
    if !ensure_owned_0700_dir(&scope_dir, euid) {
        return None;
    }
    Some(scope_dir)
}

fn ensure_safe_dir_chain(base: &Path, segments: &[&OsStr]) -> Option<PathBuf> {
    let mut cur = base.to_path_buf();
    for seg in segments {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return None;
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                if fs::create_dir(&cur).is_err() {
                    return None;
                }
            }
            Err(_) => return None,
        }
    }
    Some(cur)
}

fn resolve_prefix_user_dirs(wineprefix: &Path, active_user: Option<&str>) -> Vec<String> {
    let mut users = Vec::new();

    let drive_c = wineprefix.join("drive_c");
    let users_dir = drive_c.join("users");
    let drive_c_safe = fs::symlink_metadata(&drive_c)
        .map(|m| !m.file_type().is_symlink() && m.is_dir())
        .unwrap_or(false);
    let users_dir_safe = drive_c_safe
        && fs::symlink_metadata(&users_dir)
            .map(|m| !m.file_type().is_symlink() && m.is_dir())
            .unwrap_or(false);

    if users_dir_safe && let Ok(entries) = fs::read_dir(&users_dir) {
        for entry in entries.filter_map(Result::ok) {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_dir() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if !is_reserved_windows_user(&name) {
                users.push(name);
            }
        }
    }

    if let Some(raw_user) = active_user {
        let trimmed = raw_user.trim();
        if is_safe_single_name(trimmed) && !is_reserved_windows_user(trimmed) {
            users.push(trimmed.to_string());
        }
    }

    if users.is_empty() {
        users.push("steamuser".to_string());
    }

    users.sort();
    users.dedup();
    users
}

/// Menerapkan seluruh `PrefixSymlinkRule` pada `wineprefix` dengan target root sistem (`/dev/shm`).
/// Mengembalikan jumlah symlink baru/diperbarui. Selalu fail-soft (tidak pernah menggagalkan launch).
pub fn apply_prefix_symlinks(
    wineprefix: &Path,
    rules: &[PrefixSymlinkRule],
    active_user: Option<&str>,
) -> usize {
    apply_prefix_symlinks_with_root(wineprefix, rules, active_user, Path::new("/dev/shm"))
}

/// Versi deterministik dengan `dev_shm_root` eksplisit untuk pengujian unit/integrasi
/// tanpa menyentuh `/dev/shm` sistem.
pub fn apply_prefix_symlinks_with_root(
    wineprefix: &Path,
    rules: &[PrefixSymlinkRule],
    active_user: Option<&str>,
    dev_shm_root: &Path,
) -> usize {
    if rules.is_empty() {
        return 0;
    }

    let mut updated_count = 0usize;
    let mut dev_shm_scope: Option<Option<PathBuf>> = None;
    let mut prefix_ready = false;
    let mut user_dirs: Option<Vec<String>> = None;

    for rule in rules {
        let Some(rel_segments) = is_safe_user_dir_rel(&rule.user_dir_rel) else {
            continue;
        };
        if !is_safe_single_name(&rule.name_prefix) {
            continue;
        }

        let filenames: Vec<String> = match rule.count {
            None => vec![rule.name_prefix.clone()],
            Some(0) => continue,
            Some(n) if n > MAX_PREFIX_SYMLINK_EXPANSION => continue,
            Some(n) => (0..n).map(|i| format!("{}{i}", rule.name_prefix)).collect(),
        };

        let target_dir = match rule.target_root {
            SymlinkTargetRoot::DevShm => {
                let cached = dev_shm_scope
                    .get_or_insert_with(|| prepare_shm_scope_dir(dev_shm_root, wineprefix));
                let Some(dir) = cached.as_deref() else {
                    continue;
                };
                dir
            }
        };

        if !prefix_ready {
            if !wineprefix.exists() && fs::create_dir_all(wineprefix).is_err() {
                return updated_count;
            }
            if !fs::metadata(wineprefix).map(|m| m.is_dir()).unwrap_or(false) {
                return updated_count;
            }
            prefix_ready = true;
        }

        let users =
            user_dirs.get_or_insert_with(|| resolve_prefix_user_dirs(wineprefix, active_user));

        for user in users.iter() {
            let mut segments = Vec::with_capacity(3 + rel_segments.len());
            segments.push(OsStr::new("drive_c"));
            segments.push(OsStr::new("users"));
            segments.push(OsStr::new(user.as_str()));
            segments.extend_from_slice(&rel_segments);

            let Some(parent_dir) = ensure_safe_dir_chain(wineprefix, &segments) else {
                continue;
            };

            for fname in &filenames {
                let link_path = parent_dir.join(fname);
                let target_path = target_dir.join(fname);

                match fs::symlink_metadata(&link_path) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            if fs::read_link(&link_path).ok().as_deref()
                                == Some(target_path.as_path())
                            {
                                continue;
                            }
                            if fs::remove_file(&link_path).is_err() {
                                continue;
                            }
                        } else if meta.is_dir() || fs::remove_file(&link_path).is_err() {
                            continue;
                        }
                    }
                    Err(err) if err.kind() == ErrorKind::NotFound => {}
                    Err(_) => continue,
                }

                if symlink(&target_path, &link_path).is_ok() {
                    updated_count += 1;
                }
            }
        }
    }

    updated_count
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn builtin_rules_have_six_entries_with_updated_opwr_unset_hi3_and_endfield() {
        let rules = builtin_rules();
        assert_eq!(rules.len(), 6);

        let hi3 = rules
            .iter()
            .find(|r| r.id == "honkai-impact-3rd")
            .expect("honkai-impact-3rd rule missing");
        assert_eq!(hi3.use_steam_shim, Some(true));

        let wuwa = rules
            .iter()
            .find(|r| r.id == "wuthering-waves")
            .expect("wuthering-waves rule missing");
        assert_eq!(
            wuwa.unset_env,
            vec!["SteamOS".to_string(), "SteamDeck".to_string()]
        );

        let hsr = rules
            .iter()
            .find(|r| r.id == "honkai-star-rail")
            .expect("honkai-star-rail rule missing");
        assert!(
            !hsr.env.contains_key("STUB_WINTRUST"),
            "HSR must not set STUB_WINTRUST now that wintrust.dll is patched natively in Wine"
        );
        assert!(
            !hsr.dll_overrides.iter().any(|o| o.starts_with("jsproxy=")),
            "HSR must not force jsproxy DLL override now that Wine patches handle it natively"
        );
        assert_eq!(hsr.use_steam_shim, Some(true));

        let genshin = rules
            .iter()
            .find(|r| r.id == "genshin-impact")
            .expect("genshin-impact rule missing");
        assert_eq!(
            genshin.env.get("WINE_DISABLE_VULKAN_OPWR").map(String::as_str),
            Some("1")
        );

        let zzz = rules
            .iter()
            .find(|r| r.id == "zenless-zone-zero")
            .expect("zenless-zone-zero rule missing");
        assert_eq!(
            zzz.env.get("WINE_DISABLE_VULKAN_OPWR").map(String::as_str),
            Some("1")
        );

        let host_env = BTreeMap::new();
        for exe in [
            "/games/Endfield/Endfield.exe",
            "/runtime/dolphin-endfield-bridge.exe",
        ] {
            let eval = evaluate_rules(&rules, exe, &host_env);
            assert_eq!(eval.matched_rule_ids, vec!["arknights-endfield"]);
            assert_eq!(eval.use_steam_shim, Some(false));
            assert_eq!(
                eval.prefix_symlinks,
                vec![PrefixSymlinkRule {
                    user_dir_rel: PathBuf::from("AppData/LocalLow"),
                    name_prefix: "HG_IL2CPP_MMAP".to_string(),
                    count: Some(64),
                    target_root: SymlinkTargetRoot::DevShm,
                }]
            );
        }
    }

    #[test]
    fn evaluate_rules_merges_unset_env_and_env_with_later_rule_precedence() {
        let symlink_rule = PrefixSymlinkRule {
            user_dir_rel: PathBuf::from("AppData/LocalLow"),
            name_prefix: "HG_IL2CPP_MMAP".to_string(),
            count: Some(4),
            target_root: SymlinkTargetRoot::DevShm,
        };

        let rules = vec![
            GameRule {
                id: "base".to_string(),
                name: "Base".to_string(),
                match_criteria: RuleMatch {
                    exe_any: vec!["game.exe".to_string()],
                    ..RuleMatch::default()
                },
                steam_game_id: None,
                env: BTreeMap::from([
                    ("WINE_DISABLE_VULKAN_OPWR".to_string(), "1".to_string()),
                    ("SAME_RULE_KEY".to_string(), "kept".to_string()),
                ]),
                unset_env: vec![
                    "SteamOS".to_string(),
                    "SteamDeck".to_string(),
                    "SAME_RULE_KEY".to_string(),
                ],
                dll_overrides: Vec::new(),
                use_steam_shim: None,
                ensure_files: Vec::new(),
                prefix_symlinks: vec![symlink_rule.clone()],
            },
            GameRule {
                id: "custom-override".to_string(),
                name: "Custom Override".to_string(),
                match_criteria: RuleMatch {
                    exe_any: vec!["game.exe".to_string()],
                    ..RuleMatch::default()
                },
                steam_game_id: None,
                env: BTreeMap::from([("SteamOS".to_string(), "1".to_string())]),
                unset_env: vec!["WINE_DISABLE_VULKAN_OPWR".to_string()],
                dll_overrides: Vec::new(),
                use_steam_shim: None,
                ensure_files: Vec::new(),
                prefix_symlinks: vec![symlink_rule.clone()],
            },
        ];

        let eval = evaluate_rules(&rules, "/games/game.exe", &BTreeMap::new());
        // Within a single rule, env wins over unset_env.
        assert_eq!(
            eval.env.get("SAME_RULE_KEY").map(String::as_str),
            Some("kept")
        );
        assert!(!eval.unset_env.contains(&"SAME_RULE_KEY".to_string()));

        // Later rule env removes key from unset_env.
        assert_eq!(eval.env.get("SteamOS").map(String::as_str), Some("1"));
        assert!(!eval.unset_env.contains(&"SteamOS".to_string()));

        // Later rule unset_env removes key from env.
        assert!(!eval.env.contains_key("WINE_DISABLE_VULKAN_OPWR"));
        assert!(
            eval.unset_env
                .contains(&"WINE_DISABLE_VULKAN_OPWR".to_string())
        );
        assert!(eval.unset_env.contains(&"SteamDeck".to_string()));

        // Duplicate prefix_symlinks are deduplicated.
        assert_eq!(eval.prefix_symlinks, vec![symlink_rule]);
    }

    #[test]
    fn apply_prefix_symlinks_creates_isolated_0700_links_handles_migration_and_blocks_escapes() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let real_root = tmp.path().join("real_root");
        let link_root = tmp.path().join("link_root");
        fs::create_dir_all(&real_root).expect("create real_root");
        symlink(&real_root, &link_root).expect("symlink link_root");

        let shm_real = tmp.path().join("run_shm");
        let shm_link = tmp.path().join("dev_shm");
        fs::create_dir_all(&shm_real).expect("create shm_real");
        symlink(&shm_real, &shm_link).expect("symlink shm_link -> shm_real");

        let endfield_rule = PrefixSymlinkRule {
            user_dir_rel: PathBuf::from("AppData/LocalLow"),
            name_prefix: "HG_IL2CPP_MMAP".to_string(),
            count: Some(64),
            target_root: SymlinkTargetRoot::DevShm,
        };

        // 1. First run before wineprefix exists under symlinked parent:
        //    also verify idempotency and hash stability on second run after creation.
        let fresh_pfx = link_root.join("fresh_pfx");
        let created1 = apply_prefix_symlinks_with_root(
            &fresh_pfx,
            std::slice::from_ref(&endfield_rule),
            Some("budicuy"),
            &shm_link,
        );
        assert_eq!(created1, 64);
        let first_target = fs::read_link(
            fresh_pfx.join("drive_c/users/budicuy/AppData/LocalLow/HG_IL2CPP_MMAP0"),
        )
        .expect("read_link 0");
        let scope_dir = first_target.parent().expect("scope_dir");
        let uid_dir = scope_dir.parent().expect("uid_dir");
        assert_eq!(
            fs::symlink_metadata(uid_dir)
                .expect("uid_dir meta")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::symlink_metadata(scope_dir)
                .expect("scope_dir meta")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );

        let created2 = apply_prefix_symlinks_with_root(
            &fresh_pfx,
            std::slice::from_ref(&endfield_rule),
            Some("budicuy"),
            &shm_link,
        );
        assert_eq!(created2, 0, "second run must be idempotent with same pfx_hash16");

        // 2. Migrated prefix: has steamuser + Public, does NOT yet have budicuy.
        let migrated_pfx = real_root.join("migrated_pfx");
        fs::create_dir_all(migrated_pfx.join("drive_c/users/steamuser/AppData/LocalLow"))
            .expect("create steamuser");
        fs::create_dir_all(migrated_pfx.join("drive_c/users/Public")).expect("create Public");
        // Seed old regular file, dangling symlink, and real directory at link positions.
        fs::write(
            migrated_pfx.join("drive_c/users/steamuser/AppData/LocalLow/HG_IL2CPP_MMAP0"),
            b"stale",
        )
        .expect("write stale file");
        symlink(
            "/nonexistent/dangling",
            migrated_pfx.join("drive_c/users/steamuser/AppData/LocalLow/HG_IL2CPP_MMAP1"),
        )
        .expect("dangling symlink");
        fs::create_dir_all(
            migrated_pfx.join("drive_c/users/steamuser/AppData/LocalLow/HG_IL2CPP_MMAP2"),
        )
        .expect("real dir at link path");

        let migrated_count = apply_prefix_symlinks_with_root(
            &migrated_pfx,
            std::slice::from_ref(&endfield_rule),
            Some("budicuy"),
            &shm_link,
        );
        // 63 for steamuser (slot 2 is a real dir and must not be deleted) + 64 for budicuy = 127.
        assert_eq!(migrated_count, 127);
        assert!(
            fs::symlink_metadata(
                migrated_pfx.join("drive_c/users/steamuser/AppData/LocalLow/HG_IL2CPP_MMAP0")
            )
            .expect("slot 0")
            .file_type()
            .is_symlink()
        );
        assert!(
            fs::symlink_metadata(
                migrated_pfx.join("drive_c/users/steamuser/AppData/LocalLow/HG_IL2CPP_MMAP1")
            )
            .expect("slot 1")
            .file_type()
            .is_symlink()
        );
        assert!(
            fs::symlink_metadata(
                migrated_pfx.join("drive_c/users/steamuser/AppData/LocalLow/HG_IL2CPP_MMAP2")
            )
            .expect("slot 2")
            .is_dir()
        );
        assert!(
            !migrated_pfx
                .join("drive_c/users/Public/AppData/LocalLow/HG_IL2CPP_MMAP0")
                .exists()
        );
        assert!(
            fs::symlink_metadata(
                migrated_pfx.join("drive_c/users/budicuy/AppData/LocalLow/HG_IL2CPP_MMAP63")
            )
            .expect("budicuy slot 63")
            .file_type()
            .is_symlink()
        );

        // 3. Intermediate symlink escape (Documents -> outside_dir) must be rejected.
        let outside_dir = tmp.path().join("outside");
        fs::create_dir_all(&outside_dir).expect("outside");
        symlink(
            &outside_dir,
            migrated_pfx.join("drive_c/users/steamuser/Documents"),
        )
        .expect("symlink Documents -> outside");
        let escape_rule = PrefixSymlinkRule {
            user_dir_rel: PathBuf::from("Documents/Sub"),
            name_prefix: "ESCAPE".to_string(),
            count: None,
            target_root: SymlinkTargetRoot::DevShm,
        };
        let _ = apply_prefix_symlinks_with_root(
            &migrated_pfx,
            &[escape_rule],
            None,
            &shm_link,
        );
        assert!(
            !outside_dir.join("Sub").exists(),
            "must never follow intermediate symlink outside prefix"
        );

        // 4. Invalid inputs must be rejected fail-soft (0).
        let invalid_rules = vec![
            PrefixSymlinkRule {
                user_dir_rel: PathBuf::from("../escape"),
                name_prefix: "A".to_string(),
                count: None,
                target_root: SymlinkTargetRoot::DevShm,
            },
            PrefixSymlinkRule {
                user_dir_rel: PathBuf::from(r"AppData\LocalLow"),
                name_prefix: "A".to_string(),
                count: None,
                target_root: SymlinkTargetRoot::DevShm,
            },
            PrefixSymlinkRule {
                user_dir_rel: PathBuf::from("/abs/path"),
                name_prefix: "A".to_string(),
                count: None,
                target_root: SymlinkTargetRoot::DevShm,
            },
            PrefixSymlinkRule {
                user_dir_rel: PathBuf::from("AppData/LocalLow"),
                name_prefix: "bad/name".to_string(),
                count: None,
                target_root: SymlinkTargetRoot::DevShm,
            },
            PrefixSymlinkRule {
                user_dir_rel: PathBuf::from("AppData/LocalLow"),
                name_prefix: "TOO_MANY".to_string(),
                count: Some(MAX_PREFIX_SYMLINK_EXPANSION + 1),
                target_root: SymlinkTargetRoot::DevShm,
            },
            PrefixSymlinkRule {
                user_dir_rel: PathBuf::from("AppData/LocalLow"),
                name_prefix: "ZERO".to_string(),
                count: Some(0),
                target_root: SymlinkTargetRoot::DevShm,
            },
        ];
        assert_eq!(
            apply_prefix_symlinks_with_root(&migrated_pfx, &invalid_rules, Some("budicuy"), &shm_link),
            0
        );

        // 5. Missing or dangling dev_shm_root must fail-soft (0).
        let missing_shm = tmp.path().join("no_such_shm");
        assert_eq!(
            apply_prefix_symlinks_with_root(&migrated_pfx, std::slice::from_ref(&endfield_rule), Some("budicuy"), &missing_shm),
            0
        );
        let dangling_shm = tmp.path().join("dangling_shm");
        symlink("/nonexistent/shm/target", &dangling_shm).expect("dangling shm");
        assert_eq!(
            apply_prefix_symlinks_with_root(&migrated_pfx, std::slice::from_ref(&endfield_rule), Some("budicuy"), &dangling_shm),
            0
        );
    }
}
