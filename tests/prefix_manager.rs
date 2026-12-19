use std::fs;
use std::sync::{Arc, Barrier};
use std::thread;
use dolphin_proton::config::resolve_prefix_layout;
use dolphin_proton::prefix::{
    acquire_prefix_lock, has_foreign_runner_symlinks, prune_foreign_runner_symlinks,
    sync_prefix_dlls,
};

#[test]
fn prepare_prefix_preserves_existing_registry_and_user_files() {
    let tmp = tempfile::tempdir().unwrap();
    let runner = tmp.path().join("runner");
    let compat = tmp.path().join("SHARED");
    let pfx = compat.join("pfx");
    let sys32 = pfx.join("drive_c/windows/system32");
    let users = pfx.join("drive_c/users/steamuser/AppData");
    fs::create_dir_all(&sys32).unwrap();
    fs::create_dir_all(&users).unwrap();
    fs::write(pfx.join("user.reg"), "KEEP_USER_REG").unwrap();
    fs::write(pfx.join("system.reg"), "KEEP_SYSTEM_REG").unwrap();
    fs::write(users.join("login.token"), "KEEP_TOKEN").unwrap();

    // Mock bundled DX11/DX12/NVAPI DLLs
    fs::create_dir_all(runner.join("files/lib/dxvk/x86_64-windows")).unwrap();
    fs::create_dir_all(runner.join("files/lib/vkd3d-proton/x86_64-windows")).unwrap();
    fs::create_dir_all(runner.join("files/lib/nvapi/x86_64-windows")).unwrap();
    fs::create_dir_all(runner.join("files/lib/wine/icu/x86_64-windows")).unwrap();
    fs::create_dir_all(runner.join("files/lib/wine/x86_64-windows")).unwrap();
    for dll in ["icudt68.dll", "icuin68.dll", "icuuc68.dll"] {
        fs::write(
            runner.join(format!("files/lib/wine/icu/x86_64-windows/{dll}")),
            dll.as_bytes(),
        )
        .unwrap();
    }
    fs::write(
        runner.join("files/lib/wine/x86_64-windows/steam.exe"),
        b"STEAM_SHIM",
    )
    .unwrap();
    fs::write(
        runner.join("files/lib/dxvk/x86_64-windows/d3d11.dll"),
        b"DXVK_D3D11",
    )
    .unwrap();
    fs::write(
        runner.join("files/lib/dxvk/x86_64-windows/dxgi.dll"),
        b"DXVK_DXGI",
    )
    .unwrap();
    fs::write(
        runner.join("files/lib/vkd3d-proton/x86_64-windows/d3d12.dll"),
        b"VKD3D_12",
    )
    .unwrap();
    fs::write(
        runner.join("files/lib/vkd3d-proton/x86_64-windows/d3d12core.dll"),
        b"VKD3D_CORE",
    )
    .unwrap();
    fs::write(
        runner.join("files/lib/nvapi/x86_64-windows/nvapi64.dll"),
        b"NVAPI64",
    )
    .unwrap();

    let layout = resolve_prefix_layout(Some(&compat), None).unwrap();
    let report = sync_prefix_dlls(&runner, &layout, "dolphin-proton-11.0-20261125", false).unwrap();
    assert!(report.dlls_updated);
    assert!(report.needs_wineboot);
    assert_eq!(
        fs::read_to_string(pfx.join("user.reg")).unwrap(),
        "KEEP_USER_REG"
    );
    assert_eq!(
        fs::read_to_string(pfx.join("system.reg")).unwrap(),
        "KEEP_SYSTEM_REG"
    );
    assert_eq!(
        fs::read_to_string(users.join("login.token")).unwrap(),
        "KEEP_TOKEN"
    );
    assert!(
        !fs::symlink_metadata(sys32.join("d3d11.dll"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(fs::read(sys32.join("d3d11.dll")).unwrap(), b"DXVK_D3D11");
    assert_eq!(
        fs::read(sys32.join("d3d12core.dll")).unwrap(),
        b"VKD3D_CORE"
    );
    assert_eq!(fs::read(sys32.join("icuuc68.dll")).unwrap(), b"icuuc68.dll");
    assert!(!pfx.join("drive_c/windows/syswow64/icuuc68.dll").exists());
    assert_eq!(fs::read(sys32.join("steam.exe")).unwrap(), b"STEAM_SHIM");
    assert!(!sys32.join("nvapi64.dll").exists());
    assert_eq!(
        fs::read_to_string(compat.join("version")).unwrap().trim(),
        "dolphin-proton-11.0-20261125"
    );
    assert_eq!(
        fs::read_to_string(pfx.join(".dolphin-proton-version"))
            .unwrap()
            .trim(),
        "dolphin-proton-11.0-20261125"
    );
    // Atomic stamp writes must not leave temporary files behind
    for dir in [&pfx, &compat] {
        for entry in fs::read_dir(dir).unwrap().flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            assert!(!name.contains(".tmp."), "leftover atomic temp file: {name}");
        }
    }

    // Second run with same version is idempotent
    let report2 =
        sync_prefix_dlls(&runner, &layout, "dolphin-proton-11.0-20261125", false).unwrap();
    assert!(!report2.dlls_updated);
    assert!(!report2.needs_wineboot);
}

#[test]
fn prefix_lock_serializes_concurrent_initialization() {
    let tmp = tempfile::tempdir().unwrap();
    let lock_path = tmp.path().join(".dolphin-proton.lock");
    let barrier = Arc::new(Barrier::new(2));
    let lp1 = lock_path.clone();
    let b1 = Arc::clone(&barrier);
    let t1 = thread::spawn(move || {
        let _g = acquire_prefix_lock(&lp1).unwrap();
        b1.wait();
        std::thread::sleep(std::time::Duration::from_millis(80));
        std::time::Instant::now()
    });
    barrier.wait();
    let _g2 = acquire_prefix_lock(&lock_path).unwrap();
    let t2_acquired = std::time::Instant::now();
    let t1_released = t1.join().unwrap();
    assert!(t2_acquired >= t1_released - std::time::Duration::from_millis(5));
}

#[test]
fn prune_foreign_runner_symlinks_cleans_old_proton_links_without_touching_user_files() {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().unwrap();
    let runner = tmp.path().join("dolphin-runner");
    let foreign = tmp.path().join("GE-Proton11-14/files/lib/wine/x86_64-windows");
    let pfx = tmp.path().join("SHARED/pfx");
    let sys32 = pfx.join("drive_c/windows/system32");
    let users = pfx.join("drive_c/users/steamuser");
    fs::create_dir_all(&runner).unwrap();
    fs::create_dir_all(&foreign).unwrap();
    fs::create_dir_all(&sys32).unwrap();
    fs::create_dir_all(&users).unwrap();

    fs::write(foreign.join("wineboot.exe"), b"OLD_GE").unwrap();
    fs::write(foreign.join("winex11.drv"), b"OLD_GE").unwrap();
    symlink(foreign.join("wineboot.exe"), sys32.join("wineboot.exe")).unwrap();
    symlink(foreign.join("winex11.drv"), sys32.join("winex11.drv")).unwrap();
    symlink(tmp.path().join("nonexistent/explorer.exe"), pfx.join("drive_c/windows/explorer.exe")).unwrap();

    // Regular files and user data must be preserved
    fs::write(sys32.join("custom_user.dll"), b"USER_DLL").unwrap();
    fs::write(pfx.join("user.reg"), "KEEP_USER_REG").unwrap();
    fs::write(users.join("save.dat"), "KEEP_SAVE").unwrap();

    assert!(has_foreign_runner_symlinks(&runner, &pfx));
    let removed = prune_foreign_runner_symlinks(&runner, &pfx).unwrap();
    assert_eq!(removed, 3);
    assert!(!has_foreign_runner_symlinks(&runner, &pfx));
    assert!(!sys32.join("wineboot.exe").exists());
    assert!(!sys32.join("winex11.drv").exists());
    assert!(!pfx.join("drive_c/windows/explorer.exe").exists());
    assert_eq!(fs::read(sys32.join("custom_user.dll")).unwrap(), b"USER_DLL");
    assert_eq!(fs::read_to_string(pfx.join("user.reg")).unwrap(), "KEEP_USER_REG");
    assert_eq!(fs::read_to_string(users.join("save.dat")).unwrap(), "KEEP_SAVE");
}

#[test]
fn prefix_needs_wineboot_uses_fast_sentinel_check_on_warm_launch() {
    use dolphin_proton::config::resolve_prefix_layout;
    use dolphin_proton::prefix::prefix_needs_wineboot;
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().unwrap();
    let runner = tmp.path().join("dolphin-runner");
    let runner_ntdll = runner.join("files/lib/wine/x86_64-windows/ntdll.dll");
    let foreign = tmp.path().join("GE-Proton11-14/files/lib/wine/x86_64-windows");
    let compat = tmp.path().join("SHARED");
    let layout = resolve_prefix_layout(Some(&compat), None).unwrap();
    let sys32 = layout.wineprefix.join("drive_c/windows/system32");
    let syswow64 = layout.wineprefix.join("drive_c/windows/syswow64");

    fs::create_dir_all(runner_ntdll.parent().unwrap()).unwrap();
    fs::create_dir_all(&foreign).unwrap();
    fs::create_dir_all(&sys32).unwrap();
    fs::create_dir_all(&syswow64).unwrap();

    fs::write(&runner_ntdll, b"DOLPHIN").unwrap();
    fs::write(foreign.join("ntdll.dll"), b"OLD_GE").unwrap();
    fs::write(foreign.join("other_foreign.dll"), b"OLD_GE").unwrap();

    fs::write(layout.wineprefix.join(".dolphin-proton-version"), "v1\n").unwrap();
    fs::write(layout.wineprefix.join("system.reg"), "WINE REGISTRY").unwrap();

    // Matching sentinel symlink + arbitrary non-sentinel symlink -> warm launch skips full scan
    symlink(&runner_ntdll, sys32.join("ntdll.dll")).unwrap();
    symlink(foreign.join("other_foreign.dll"), sys32.join("other_foreign.dll")).unwrap();
    assert!(!prefix_needs_wineboot(&runner, &layout, "v1"));

    // Foreign sentinel symlink -> triggers wineboot
    fs::remove_file(sys32.join("ntdll.dll")).unwrap();
    symlink(foreign.join("ntdll.dll"), sys32.join("ntdll.dll")).unwrap();
    assert!(prefix_needs_wineboot(&runner, &layout, "v1"));
}

#[test]
fn sync_prefix_fonts_populates_core_fonts_and_preserves_user_fonts() {
    use dolphin_proton::prefix::sync_prefix_fonts;
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().unwrap();
    let runner = tmp.path().join("runner");
    let wine_fonts = runner.join("files/share/wine/fonts");
    fs::create_dir_all(&wine_fonts).unwrap();
    fs::write(wine_fonts.join("tahoma.ttf"), b"TAHOMA_TTF").unwrap();
    fs::write(wine_fonts.join("tahomabd.ttf"), b"TAHOMABD_TTF").unwrap();
    fs::write(wine_fonts.join("marlett.ttf"), b"MARLETT_TTF").unwrap();
    fs::write(wine_fonts.join("vgafix.fon"), b"IGNORE_FON").unwrap();

    let compat = tmp.path().join("SHARED");
    let layout = resolve_prefix_layout(Some(&compat), None).unwrap();
    let fonts_dir = layout.wineprefix.join("drive_c/windows/Fonts");
    fs::create_dir_all(&fonts_dir).unwrap();

    // Existing user-installed font must not be overwritten
    fs::write(fonts_dir.join("arial.ttf"), b"USER_ARIAL").unwrap();
    // Dangling symlink must be replaced
    symlink(tmp.path().join("missing/tahoma.ttf"), fonts_dir.join("tahoma.ttf")).unwrap();

    let count = sync_prefix_fonts(&runner, &layout).unwrap();
    assert!(count > 0);

    // Bundled .ttf linked, .fon ignored
    assert!(fonts_dir.join("tahoma.ttf").is_file());
    assert!(fonts_dir.join("tahomabd.ttf").is_file());
    assert!(fonts_dir.join("marlett.ttf").is_file());
    assert!(!fonts_dir.join("vgafix.fon").exists());

    // Core Windows UI font aliases created for Chromium/CEF WebViews
    for required in ["segoeui.ttf", "times.ttf", "cour.ttf", "verdana.ttf", "micross.ttf"] {
        assert!(
            fonts_dir.join(required).is_file(),
            "expected core font {required} to exist"
        );
    }

    // User font preserved untouched
    assert_eq!(fs::read(fonts_dir.join("arial.ttf")).unwrap(), b"USER_ARIAL");

    // Second run is idempotent (0 new links)
    let count2 = sync_prefix_fonts(&runner, &layout).unwrap();
    assert_eq!(count2, 0);
}

#[test]
fn resolve_unix_exe_to_dos_path_prefers_longest_non_z_match_and_ignores_special_entries() {
    use dolphin_proton::prefix::resolve_unix_exe_to_dos_path;
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().unwrap();
    let pfx = tmp.path().join("pfx");
    let dosdevices = pfx.join("dosdevices");
    let drive_c = pfx.join("drive_c/windows/system32");
    let games_root = tmp.path().join("games");
    let zzz_dir = games_root.join("ZZZ");
    let other_dir = games_root.join("Other/Client/Sub");

    fs::create_dir_all(&dosdevices).unwrap();
    fs::create_dir_all(&drive_c).unwrap();
    fs::create_dir_all(&zzz_dir).unwrap();
    fs::create_dir_all(&other_dir).unwrap();

    let zzz_exe = zzz_dir.join("ZenlessZoneZero.exe");
    let other_exe = other_dir.join("Game.exe");
    let notepad_exe = drive_c.join("notepad.exe");
    fs::write(&zzz_exe, b"").unwrap();
    fs::write(&other_exe, b"").unwrap();
    fs::write(&notepad_exe, b"").unwrap();

    // Relative symlink (must resolve relative to dosdevices/, not CWD)
    symlink("../drive_c", dosdevices.join("c:")).unwrap();
    // Rootfs mapping must be ignored
    symlink("/", dosdevices.join("z:")).unwrap();
    // Raw device / special entries must be ignored
    symlink("/dev/null", dosdevices.join("d::")).unwrap();
    fs::write(dosdevices.join("com1"), b"").unwrap();
    // Overlapping prefixes: g: is more specific than h:
    symlink(&games_root, dosdevices.join("h:")).unwrap();
    symlink(&zzz_dir, dosdevices.join("g:")).unwrap();

    assert_eq!(
        resolve_unix_exe_to_dos_path(&pfx, &zzz_exe).as_deref(),
        Some("G:\\ZenlessZoneZero.exe")
    );
    assert_eq!(
        resolve_unix_exe_to_dos_path(&pfx, &other_exe).as_deref(),
        Some("H:\\Other\\Client\\Sub\\Game.exe")
    );
    assert_eq!(
        resolve_unix_exe_to_dos_path(&pfx, &notepad_exe).as_deref(),
        Some("C:\\windows\\system32\\notepad.exe")
    );
}

#[test]
fn ensure_game_drive_mapping_creates_g_or_next_free_letter_without_overwriting_valid_drive() {
    use dolphin_proton::prefix::ensure_game_drive_mapping;
    use std::os::unix::fs::symlink;
    use std::path::Path;

    let tmp = tempfile::tempdir().unwrap();
    let pfx = tmp.path().join("pfx");
    let dosdevices = pfx.join("dosdevices");
    let game_a_dir = tmp.path().join("GameA");
    let game_b_dir = tmp.path().join("GameB");
    let game_c_dir = tmp.path().join("GameC");
    fs::create_dir_all(&dosdevices).unwrap();
    fs::create_dir_all(&game_a_dir).unwrap();
    fs::create_dir_all(&game_b_dir).unwrap();
    fs::create_dir_all(&game_c_dir).unwrap();

    let game_a_exe = game_a_dir.join("GameA.exe");
    let game_b_exe = game_b_dir.join("GameB.exe");
    let game_c_exe = game_c_dir.join("GameC.exe");
    fs::write(&game_a_exe, b"").unwrap();
    fs::write(&game_b_exe, b"").unwrap();
    fs::write(&game_c_exe, b"").unwrap();

    // Dangling i: should be skipped until g: and h: are occupied, then reused
    symlink(tmp.path().join("deleted_game"), dosdevices.join("i:")).unwrap();

    assert_eq!(
        ensure_game_drive_mapping(&pfx, &game_a_exe).unwrap().as_deref(),
        Some("G:\\GameA.exe")
    );
    assert_eq!(
        fs::canonicalize(dosdevices.join("g:")).unwrap(),
        fs::canonicalize(&game_a_dir).unwrap()
    );

    assert_eq!(
        ensure_game_drive_mapping(&pfx, &game_b_exe).unwrap().as_deref(),
        Some("H:\\GameB.exe")
    );
    // g: must remain intact
    assert_eq!(
        fs::canonicalize(dosdevices.join("g:")).unwrap(),
        fs::canonicalize(&game_a_dir).unwrap()
    );
    assert_eq!(
        fs::canonicalize(dosdevices.join("h:")).unwrap(),
        fs::canonicalize(&game_b_dir).unwrap()
    );

    assert_eq!(
        ensure_game_drive_mapping(&pfx, &game_c_exe).unwrap().as_deref(),
        Some("I:\\GameC.exe")
    );
    assert_eq!(
        fs::canonicalize(dosdevices.join("i:")).unwrap(),
        fs::canonicalize(&game_c_dir).unwrap()
    );

    // Must never map / as a game drive
    assert_eq!(
        ensure_game_drive_mapping(&pfx, Path::new("/root_only.exe")).unwrap(),
        None
    );
}
