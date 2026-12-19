use crate::config::PrefixLayout;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

/// Linux `FICLONE` ioctl request code (`_IOW(0x94, 9, int)`).
const FICLONE: libc::c_ulong = 0x4004_9409;

/// Copies `src` to `dst`, preferring zero-copy CoW reflink (`FICLONE`, e.g. Btrfs/XFS)
/// and transparently falling back to a regular buffered copy on unsupported filesystems.
pub fn reflink_or_copy(src: &Path, dst: &Path) -> Result<(), String> {
    let src_meta =
        fs::metadata(src).map_err(|err| format!("failed to stat {}: {err}", src.display()))?;
    let mut src_file =
        File::open(src).map_err(|err| format!("failed to open {}: {err}", src.display()))?;

    let mut dst_file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(dst)
        .map_err(|err| format!("failed to create {}: {err}", dst.display()))?;

    let rc = unsafe { libc::ioctl(dst_file.as_raw_fd(), FICLONE, src_file.as_raw_fd()) };
    if rc != 0 {
        io::copy(&mut src_file, &mut dst_file).map_err(|err| {
            format!(
                "failed to copy {} to {}: {err}",
                src.display(),
                dst.display()
            )
        })?;
    }

    let perms = fs::Permissions::from_mode(src_meta.permissions().mode() & 0o777);
    let _ = dst_file.set_permissions(perms);

    Ok(())
}

/// Exclusive `flock` guard for a Wine prefix or compat-data directory.
pub struct PrefixLock {
    file: File,
}

impl Drop for PrefixLock {
    fn drop(&mut self) {
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

/// Acquires an exclusive blocking `flock` on `lock_path`, creating parent
/// directories if needed.
pub fn acquire_prefix_lock(lock_path: &Path) -> Result<PrefixLock, String> {
    if let Some(parent) = lock_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|err| {
            format!(
                "failed to create lock parent dir {}: {err}",
                parent.display()
            )
        })?;
    }

    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(lock_path)
        .map_err(|err| format!("failed to open lockfile {}: {err}", lock_path.display()))?;

    loop {
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc == 0 {
            return Ok(PrefixLock { file });
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(format!(
            "failed to acquire flock on {}: {err}",
            lock_path.display()
        ));
    }
}

/// Summary of actions performed by [`sync_prefix_dlls`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrefixSyncReport {
    pub dlls_updated: bool,
    pub needs_wineboot: bool,
}

fn target_prefix_files(
    runner_root: &Path,
    enable_nvapi: bool,
) -> Vec<(PathBuf, &'static str, &'static str)> {
    let dxvk_dir = runner_root.join("files/lib/dxvk/x86_64-windows");
    let mut list = vec![
        (
            dxvk_dir.join("d3d11.dll"),
            "drive_c/windows/system32",
            "d3d11.dll",
        ),
        (
            dxvk_dir.join("dxgi.dll"),
            "drive_c/windows/system32",
            "dxgi.dll",
        ),
        (
            runner_root.join("files/lib/vkd3d-proton/x86_64-windows/d3d12.dll"),
            "drive_c/windows/system32",
            "d3d12.dll",
        ),
        (
            runner_root.join("files/lib/vkd3d-proton/x86_64-windows/d3d12core.dll"),
            "drive_c/windows/system32",
            "d3d12core.dll",
        ),
    ];

    if enable_nvapi {
        list.push((
            runner_root.join("files/lib/nvapi/x86_64-windows/nvapi64.dll"),
            "drive_c/windows/system32",
            "nvapi64.dll",
        ));
    }

    // ICU 68.2 64-bit DLLs required by wine-cachyos icu.dll forwarders (.NET / Sharphereal).
    let icu_src_dir = runner_root.join("files/lib/wine/icu/x86_64-windows");
    if icu_src_dir.is_dir() {
        for dll in ["icudt68.dll", "icuin68.dll", "icuuc68.dll"] {
            list.push((icu_src_dir.join(dll), "drive_c/windows/system32", dll));
        }
    }

    // Native steam.exe child-launcher shim (required by HoYoProtect AC on Linux).
    let steam_shim = runner_root.join("files/lib/wine/x86_64-windows/steam.exe");
    if steam_shim.is_file() {
        list.push((steam_shim, "drive_c/windows/system32", "steam.exe"));
    }

    list
}

fn is_regular_file(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|meta| meta.file_type().is_file())
        .unwrap_or(false)
}

fn write_file_atomic(path: &Path, content: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("stamp");
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}", std::process::id()));

    let write_result = (|| -> io::Result<()> {
        let mut tmp_file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)?;
        tmp_file.write_all(content)?;
        tmp_file.sync_all()?;
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if let Err(err) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed to write {}: {err}", path.display()));
    }

    Ok(())
}

fn remove_existing_if_present(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(_) => fs::remove_file(path)
            .map_err(|err| format!("failed to remove old {}: {err}", path.display())),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!(
            "failed to inspect {}: {err}",
            path.display()
        )),
    }
}

/// Directories inside a Wine prefix where Proton/Wine places builtin PE symlinks.
const WINE_SYSTEM_DIRS: &[&str] = &[
    "drive_c/windows",
    "drive_c/windows/system32",
    "drive_c/windows/system32/drivers",
    "drive_c/windows/syswow64",
    "drive_c/windows/syswow64/drivers",
];

fn is_foreign_wine_symlink(runner_root: &Path, entry_path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(entry_path) else {
        return false;
    };
    if !meta.file_type().is_symlink() {
        return false;
    }
    let Ok(target) = fs::read_link(entry_path) else {
        return false;
    };
    if target.starts_with(runner_root) {
        return false;
    }
    // Remove dangling symlinks or symlinks pointing into another Wine/Proton runner's lib/wine tree.
    let target_str = target.to_string_lossy();
    !entry_path.exists()
        || target_str.contains("/files/lib/wine/")
        || target_str.contains("/lib/wine/")
        || target_str.contains("/lib64/wine/")
}

/// Returns true if any Windows system directory inside `wineprefix` still holds
/// symlinks pointing to another Proton/Wine installation or dangling links.
pub fn has_foreign_runner_symlinks(runner_root: &Path, wineprefix: &Path) -> bool {
    for rel in WINE_SYSTEM_DIRS {
        let dir = wineprefix.join(rel);
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if is_foreign_wine_symlink(runner_root, &entry.path()) {
                return true;
            }
        }
    }
    false
}

/// Removes stale symlinks in `drive_c/windows/{,system32,syswow64}` left behind
/// by other Proton/Wine runners (e.g. GE-Proton, Proton-CachyOS) so `wineboot -u`
/// repopulates them with this runner's matching binaries without touching
/// `user.reg`, `system.reg`, `drive_c/users/`, or any regular user files.
pub fn prune_foreign_runner_symlinks(runner_root: &Path, wineprefix: &Path) -> Result<usize, String> {
    let mut removed = 0usize;
    for rel in WINE_SYSTEM_DIRS {
        let dir = wineprefix.join(rel);
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if is_foreign_wine_symlink(runner_root, &path) {
                fs::remove_file(&path).map_err(|err| {
                    format!(
                        "failed to remove stale foreign runner symlink {}: {err}",
                        path.display()
                    )
                })?;
                removed += 1;
            }
        }
    }
    Ok(removed)
}

/// Core Wine DLL symlinks checked on warm launches to detect a foreign runner
/// without scanning thousands of files across `WINE_SYSTEM_DIRS`.
const SENTINEL_SYMLINKS: &[&str] = &[
    "drive_c/windows/system32/ntdll.dll",
    "drive_c/windows/system32/kernel32.dll",
    "drive_c/windows/syswow64/ntdll.dll",
    "drive_c/windows/syswow64/kernel32.dll",
];

fn has_foreign_sentinel_symlinks(runner_root: &Path, wineprefix: &Path) -> bool {
    SENTINEL_SYMLINKS
        .iter()
        .any(|rel| is_foreign_wine_symlink(runner_root, &wineprefix.join(rel)))
}

/// Returns true when the prefix needs `wineboot -u` before DLL deployment.
pub fn prefix_needs_wineboot(
    runner_root: &Path,
    layout: &PrefixLayout,
    runner_version: &str,
) -> bool {
    let version_stamp_path = layout.wineprefix.join(".dolphin-proton-version");
    let current_stamp = fs::read_to_string(&version_stamp_path)
        .ok()
        .map(|s| s.trim().to_string());
    let version_changed = current_stamp.as_deref() != Some(runner_version);
    let system_reg_missing = !layout.wineprefix.join("system.reg").is_file();
    version_changed
        || system_reg_missing
        || has_foreign_sentinel_symlinks(runner_root, &layout.wineprefix)
}

/// Non-destructively syncs DX11/DX12 (and opt-in NVAPI) DLLs into `system32`
/// and updates stamps without touching `user.reg`, `system.reg`, or
/// `drive_c/users/`.
pub fn sync_prefix_dlls(
    runner_root: &Path,
    layout: &PrefixLayout,
    runner_version: &str,
    enable_nvapi: bool,
) -> Result<PrefixSyncReport, String> {
    let sys32 = layout.wineprefix.join("drive_c/windows/system32");
    fs::create_dir_all(&sys32).map_err(|err| {
        format!(
            "failed to create prefix system32 {}: {err}",
            sys32.display()
        )
    })?;

    if !enable_nvapi {
        remove_existing_if_present(&sys32.join("nvapi64.dll"))?;
    }

    let version_stamp_path = layout.wineprefix.join(".dolphin-proton-version");
    let current_stamp = fs::read_to_string(&version_stamp_path)
        .ok()
        .map(|s| s.trim().to_string());
    let version_changed = current_stamp.as_deref() != Some(runner_version);

    let system_reg_missing = !layout.wineprefix.join("system.reg").is_file();

    let dlls = target_prefix_files(runner_root, enable_nvapi);
    let all_dlls_present = dlls
        .iter()
        .all(|(_, dest_dir, name)| is_regular_file(&layout.wineprefix.join(dest_dir).join(name)));

    let dlls_updated = if version_changed || !all_dlls_present {
        for (src, dest_dir, name) in &dlls {
            if !src.is_file() {
                return Err(format!("missing bundled runtime file: {}", src.display()));
            }
            let target_dir = layout.wineprefix.join(dest_dir);
            fs::create_dir_all(&target_dir).map_err(|err| {
                format!(
                    "failed to create prefix dir {}: {err}",
                    target_dir.display()
                )
            })?;
            let dst = target_dir.join(name);
            remove_existing_if_present(&dst)?;
            reflink_or_copy(src, &dst)?;
        }

        let stamp_bytes = format!("{runner_version}\n");
        write_file_atomic(&version_stamp_path, stamp_bytes.as_bytes())?;

        if let Some(compat) = &layout.compat_data_dir {
            let compat_version = compat.join("version");
            write_file_atomic(&compat_version, stamp_bytes.as_bytes())?;
        }

        true
    } else {
        false
    };

    Ok(PrefixSyncReport {
        dlls_updated,
        needs_wineboot: version_changed || system_reg_missing,
    })
}

const SANS_REGULAR_CANDIDATES: &[&str] = &[
    "/usr/share/fonts/liberation/LiberationSans-Regular.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
    "/usr/share/fonts/truetype/liberation2/LiberationSans-Regular.ttf",
    "/usr/share/fonts/noto/NotoSans-Regular.ttf",
    "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
    "/usr/share/fonts/TTF/DejaVuSans.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    "/usr/share/fonts/dejavu-sans-fonts/DejaVuSans.ttf",
];

const SANS_BOLD_CANDIDATES: &[&str] = &[
    "/usr/share/fonts/liberation/LiberationSans-Bold.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
    "/usr/share/fonts/truetype/liberation2/LiberationSans-Bold.ttf",
    "/usr/share/fonts/noto/NotoSans-Bold.ttf",
    "/usr/share/fonts/truetype/noto/NotoSans-Bold.ttf",
    "/usr/share/fonts/TTF/DejaVuSans-Bold.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
    "/usr/share/fonts/dejavu-sans-fonts/DejaVuSans-Bold.ttf",
];

const SERIF_REGULAR_CANDIDATES: &[&str] = &[
    "/usr/share/fonts/liberation/LiberationSerif-Regular.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationSerif-Regular.ttf",
    "/usr/share/fonts/truetype/liberation2/LiberationSerif-Regular.ttf",
    "/usr/share/fonts/noto/NotoSerif-Regular.ttf",
    "/usr/share/fonts/truetype/noto/NotoSerif-Regular.ttf",
    "/usr/share/fonts/TTF/DejaVuSerif.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSerif.ttf",
];

const MONO_REGULAR_CANDIDATES: &[&str] = &[
    "/usr/share/fonts/liberation/LiberationMono-Regular.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
    "/usr/share/fonts/truetype/liberation2/LiberationMono-Regular.ttf",
    "/usr/share/fonts/noto/NotoSansMono-Regular.ttf",
    "/usr/share/fonts/TTF/DejaVuSansMono.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
];

const MONO_BOLD_CANDIDATES: &[&str] = &[
    "/usr/share/fonts/liberation/LiberationMono-Bold.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationMono-Bold.ttf",
    "/usr/share/fonts/truetype/liberation2/LiberationMono-Bold.ttf",
    "/usr/share/fonts/noto/NotoSansMono-Bold.ttf",
    "/usr/share/fonts/TTF/DejaVuSansMono-Bold.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
];

fn first_existing_font(candidates: &[&str], fallback: Option<&Path>) -> Option<PathBuf> {
    for path in candidates {
        let p = Path::new(path);
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }
    fallback.filter(|p| p.is_file()).map(Path::to_path_buf)
}

fn ensure_font_link(src: &Path, dst: &Path) -> Result<bool, String> {
    // Preserve any valid existing font file or valid symlink (e.g. winetricks corefonts).
    if dst.is_file() {
        return Ok(false);
    }
    // Remove dangling symlink if present.
    if fs::symlink_metadata(dst).is_ok() {
        fs::remove_file(dst).map_err(|err| {
            format!(
                "failed to remove dangling font entry {}: {err}",
                dst.display()
            )
        })?;
    }

    #[cfg(unix)]
    {
        if std::os::unix::fs::symlink(src, dst).is_ok() {
            return Ok(true);
        }
    }

    reflink_or_copy(src, dst)?;
    Ok(true)
}

/// Non-destructively populates `drive_c/windows/Fonts` with bundled Wine TrueType fonts
/// (`files/share/wine/fonts/*.ttf`) and standard Windows UI font aliases (`arial.ttf`,
/// `segoeui.ttf`, `times.ttf`, `cour.ttf`, `verdana.ttf`, etc.) mapped to host TrueType
/// fonts with a safe fallback to bundled `tahoma.ttf`.
///
/// Prevents Chromium/CEF/WebView2 infinite font-fallback recursion (`uisettings2_get_TextScaleFactor`
/// stack overflow) when `drive_c/windows/Fonts` lacks standard Windows UI fonts.
pub fn sync_prefix_fonts(runner_root: &Path, layout: &PrefixLayout) -> Result<usize, String> {
    let fonts_dir = layout.wineprefix.join("drive_c/windows/Fonts");
    fs::create_dir_all(&fonts_dir).map_err(|err| {
        format!(
            "failed to create prefix Fonts dir {}: {err}",
            fonts_dir.display()
        )
    })?;

    let mut linked_count = 0usize;
    let wine_fonts_dir = runner_root.join("files/share/wine/fonts");

    // 1. Link all bundled Wine TrueType fonts (*.ttf, e.g. tahoma, tahomabd, marlett, symbol, webdings, wingding)
    if let Ok(entries) = fs::read_dir(&wine_fonts_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            let is_ttf = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("ttf"));
            if !is_ttf || !path.is_file() {
                continue;
            }
            if let Some(name) = path.file_name()
                && ensure_font_link(&path, &fonts_dir.join(name))?
            {
                linked_count += 1;
            }
        }
    }

    // 2. Map core Windows UI font names expected by Chromium/CEF/WebView2 to host TrueType fonts
    //    (falling back to bundled tahoma.ttf / tahomabd.ttf so it works even on minimal hosts).
    let bundled_tahoma = wine_fonts_dir.join("tahoma.ttf");
    let bundled_tahomabd = wine_fonts_dir.join("tahomabd.ttf");
    let fallback_regular = bundled_tahoma
        .is_file()
        .then_some(bundled_tahoma.as_path());
    let fallback_bold = bundled_tahomabd
        .is_file()
        .then_some(bundled_tahomabd.as_path())
        .or(fallback_regular);

    let sans_regular = first_existing_font(SANS_REGULAR_CANDIDATES, fallback_regular);
    let sans_bold = first_existing_font(SANS_BOLD_CANDIDATES, fallback_bold)
        .or_else(|| sans_regular.clone());
    let serif_regular =
        first_existing_font(SERIF_REGULAR_CANDIDATES, sans_regular.as_deref());
    let mono_regular =
        first_existing_font(MONO_REGULAR_CANDIDATES, sans_regular.as_deref());
    let mono_bold = first_existing_font(MONO_BOLD_CANDIDATES, mono_regular.as_deref());

    let mappings: &[(&str, &Option<PathBuf>)] = &[
        ("arial.ttf", &sans_regular),
        ("arialbd.ttf", &sans_bold),
        ("segoeui.ttf", &sans_regular),
        ("segoeuib.ttf", &sans_bold),
        ("micross.ttf", &sans_regular),
        ("verdana.ttf", &sans_regular),
        ("verdanab.ttf", &sans_bold),
        ("times.ttf", &serif_regular),
        ("georgia.ttf", &serif_regular),
        ("cour.ttf", &mono_regular),
        ("courbd.ttf", &mono_bold),
        ("lucon.ttf", &mono_regular),
    ];

    for (target_name, src_opt) in mappings {
        if let Some(src) = src_opt
            && ensure_font_link(src, &fonts_dir.join(target_name))?
        {
            linked_count += 1;
        }
    }

    Ok(linked_count)
}

fn parse_dos_drive_letter(name: &std::ffi::OsStr) -> Option<char> {
    let s = name.to_str()?;
    let bytes = s.as_bytes();
    if bytes.len() == 2 && bytes[1] == b':' && matches!(bytes[0], b'a'..=b'y') {
        Some(bytes[0] as char)
    } else {
        None
    }
}

fn canonicalize_exe_path(exe: &Path) -> Option<PathBuf> {
    if !exe.is_absolute() {
        return None;
    }
    let parent = exe.parent()?;
    let file_name = exe.file_name()?;
    let canon_parent = fs::canonicalize(parent).ok()?;
    Some(canon_parent.join(file_name))
}

fn format_dos_path(letter: char, rel: &Path) -> String {
    let mut out = String::new();
    out.push(letter.to_ascii_uppercase());
    out.push(':');
    for comp in rel.components() {
        if let std::path::Component::Normal(part) = comp {
            out.push('\\');
            out.push_str(&part.to_string_lossy());
        }
    }
    if out.len() == 2 {
        out.push('\\');
    }
    out
}

/// Resolves an absolute Unix executable path to a Wine DOS path using the
/// longest matching non-`Z:` symlink in `wineprefix/dosdevices/`.
///
/// Relative symlink targets (e.g. `c: -> ../drive_c`) are resolved relative to
/// `dosdevices/`. Special entries (such as `com1`, `d::`, `z:`) and mappings
/// pointing to `/` are ignored.
pub fn resolve_unix_exe_to_dos_path(wineprefix: &Path, exe: &Path) -> Option<String> {
    let canon_exe = canonicalize_exe_path(exe)?;
    let dosdevices_dir = wineprefix.join("dosdevices");
    let entries = fs::read_dir(&dosdevices_dir).ok()?;

    let mut best: Option<(usize, char, PathBuf)> = None;
    for entry in entries.flatten() {
        let Some(letter) = parse_dos_drive_letter(&entry.file_name()) else {
            continue;
        };
        let Ok(target) = fs::read_link(entry.path()) else {
            continue;
        };
        let resolved_target = if target.is_absolute() {
            target
        } else {
            dosdevices_dir.join(target)
        };
        let Ok(canon_target) = fs::canonicalize(&resolved_target) else {
            continue;
        };
        if !canon_target.is_dir() || canon_target == Path::new("/") {
            continue;
        }
        let Ok(rel) = canon_exe.strip_prefix(&canon_target) else {
            continue;
        };
        let match_len = canon_target.as_os_str().len();
        let is_better = match &best {
            None => true,
            Some((best_len, best_letter, _)) => {
                match_len > *best_len || (match_len == *best_len && letter < *best_letter)
            }
        };
        if is_better {
            best = Some((match_len, letter, rel.to_path_buf()));
        }
    }

    best.map(|(_, letter, rel)| format_dos_path(letter, &rel))
}

/// Ensures `exe`'s parent directory is mapped to a non-`Z:` DOS drive letter in
/// `wineprefix/dosdevices/` and returns the resolved DOS path for `exe`.
///
/// Existing valid drive symlinks are never overwritten. When no existing drive
/// matches, the first missing or dangling letter in `g..=y`, then `d..=f` is
/// linked to the canonical parent directory (refusing to map `/`).
pub fn ensure_game_drive_mapping(wineprefix: &Path, exe: &Path) -> Result<Option<String>, String> {
    if let Some(existing) = resolve_unix_exe_to_dos_path(wineprefix, exe) {
        return Ok(Some(existing));
    }
    if !exe.is_absolute() {
        return Ok(None);
    }
    let Some(parent) = exe.parent() else {
        return Ok(None);
    };
    let Ok(canon_parent) = fs::canonicalize(parent) else {
        return Ok(None);
    };
    if !canon_parent.is_dir() || canon_parent == Path::new("/") {
        return Ok(None);
    }

    let dosdevices_dir = wineprefix.join("dosdevices");
    fs::create_dir_all(&dosdevices_dir).map_err(|err| {
        format!(
            "failed to create dosdevices dir {}: {err}",
            dosdevices_dir.display()
        )
    })?;

    for letter in ('g'..='y').chain('d'..='f') {
        let link_path = dosdevices_dir.join(format!("{letter}:"));
        match fs::symlink_metadata(&link_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() && !link_path.exists() {
                    fs::remove_file(&link_path).map_err(|err| {
                        format!(
                            "failed to remove dangling drive symlink {}: {err}",
                            link_path.display()
                        )
                    })?;
                } else {
                    continue;
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(format!(
                    "failed to inspect drive entry {}: {err}",
                    link_path.display()
                ));
            }
        }

        std::os::unix::fs::symlink(&canon_parent, &link_path).map_err(|err| {
            format!(
                "failed to link {} -> {}: {err}",
                link_path.display(),
                canon_parent.display()
            )
        })?;
        return Ok(resolve_unix_exe_to_dos_path(wineprefix, exe));
    }

    Ok(None)
}
