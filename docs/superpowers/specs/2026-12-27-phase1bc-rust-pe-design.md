# Dolphin Proton — Fase 1B + 1C Combined Wave: 12 `#![no_std]` Rust PE64 DLLs

- **Tanggal:** 2026-12-27
- **Branch kerja:** `exp/phase1bc-rust-pe` (worktree `.worktrees/phase1bc-rust-pe`, basis `7189866`)
- **Branch target (setelah disetujui user):** `feat/deep-trim-size-optimization` *(jangan sentuh `main` @ `b7fe999`, parent `dist/dolphin-proton-0.3.0`, `dolphin-launcher`, maupun `~/.local/share/dolphin-launcher`)*

## 1. Tujuan, Non-Goals & Batasan

### Tujuan
Mengganti **12 DLL C Wine (`3,560 KiB` / `3.48 MiB`)** menjadi Rust `#![no_std]` PE64 (`~200–260 KiB`) dalam **1 wave gabungan** (`exp/phase1bc-rust-pe`), memangkas **`~3.2 MiB`** unpacked (`x86_64-windows`: `41.49 MiB → ~38.3 MiB`), menaikkan Rust PE64 dari **`47 → 59`**, dan menurunkan C Wine PE dari **`236 → 224`**, dengan **0 regresi** di 14 game aktif, DX11/DX12, Wayland, `/dev/ntsync`, anti-cheat (`ACE`, `HoYoProtect`, `sdkguard32`), dan webview (`KRWebRender`, `ZFGameBrowser`), agar segera masuk ke **Fase 2** (Unixlib Rust).

### Target Performa & Ukuran
- **`winmm.dll`:** `timeGetTime`/`timeBeginPeriod` bebas spin-overhead & lock-free.
- **`bcrypt.dll`:** hashing (MD2/MD4/MD5/SHA-1/SHA-256/SHA-384/SHA-512/HMAC/PBKDF2) + `BCryptGenRandom` langsung di PE64 Rust tanpa menyeberang Unixlib.
- **`shlwapi.dll`:** `~437` export dijadikan direct PE forwarders (`0` instruksi thunk) ke `kernelbase`/`shcore`/`user32`/`kernel32`.

### Non-Goals (Digeser di `TODO.md`)
- `msvcp90.dll` (`896K`) + `msvcr90.dll` (`568K`) → **Fase 5A** (masih kena hit di `genshin`, `hsr`, `silver_palace`, `wuwa`).
- `comctl32.dll` (`880K`) + `comctl32_v6.dll` (`1,028K`) → **Fase 5D** (`85k` LOC widget GUI dipakai 17 DLL Wine).
- `bcrypt.so` (`gnutls.c`, `57.2K`) belum diganti di wave ini — tetap dipakai lewat ABI `WINE_UNIX_CALL` exact sampai **Fase 2B** (RustCrypto).

### Batasan Wajib (Global Constraints)
- Semua 12 DLL ditulis dalam `#![no_std]` target `x86_64-pc-windows-msvc` (`--edition 2024`).
- Semua 12 DLL wajib terkompilasi lewat `scripts/build-rust-pe.py` direct `--emit=obj` + `lld-link /NODEFAULTLIB` (**0 fallback `cdylib`**, **0 impor `ucrtbase.dll` / `msvcrt.dll`**).
- Exact `(ordinal, name)` COFF export parity terhadap baseline `dist/dolphin-proton-0.3.0/files/lib/wine/x86_64-windows/<dll>`.
- 32-byte `Wine builtin DLL\0` DOS stub marker pada offset `0x40..0x60` (`e_lfanew >= 0x60`) yang bertahan setelah `llvm-strip --strip-unneeded`.
- Stack frame `< 4096 B` (alokasi scratch buffer besar via `HeapAlloc` agar LLVM tidak memancarkan `__chkstk`).
- Gunakan `core::ptr::read_volatile` pada loop `wcslen` agar LLVM LoopIdiomRecognize tidak menghasilkan call `wcslen` eksternal.
- Hindari unchecked slice indexing, `copy_from_slice`, dan unchecked signed `/` pada divisor tak dikenal (`.wrapping_div`) agar tidak memancarkan `panic_bounds_check` / `slice_index_fail` / `len_mismatch_fail` / `panic_const_div_overflow`.
- Jangan mendefinisikan ulang `_fltused` di DLL individual (sudah ada di `win32/common/runtime.rs`); untuk file `lib.rs` yang memuat unit test host, gunakan `#![cfg_attr(not(test), no_main)]` dan `#[cfg(not(test))] mod runtime;`.
- **Tidak perlu rebuild Wine:** `scripts/build-wine.sh` tetap di `v14` (seluruh 6 DLL 1B + `wldap32` tetap dipakai untuk `i386` WoW64 / link import-lib Wine); seluruh 12 DLL `x86_64-windows` ditimpa penuh oleh Rust di `scripts/package-runner.sh` sehingga **0 byte** C Wine tersisa di `dist/`.
- Jangan menyentuh `main` (`b7fe999`), parent `dist/dolphin-proton-0.3.0`, `dolphin-launcher`, maupun `~/.local/share/dolphin-launcher`.

## 2. Pendekatan yang Dipertimbangkan
- **Pendekatan A (2 Wave: `1C-Quick + 1B-Ringan`, lalu `1B-Heavy`):** isolasi regresi lebih mudah karena perubahan dipisah, tetapi membutuhkan 2× siklus E2E 14 game.
- **Pendekatan B *(Dipilih)* (1 Wave Penuh — 12 DLL sekaligus):** 1 worktree, 1× E2E, paling cepat menuntaskan Fase 1 dan langsung masuk Fase 2; risiko dimitigasi lewat unit test host Rust (`rustc --test`) per-DLL dan automated export/ABI parity checks sebelum E2E.
- **Pendekatan C (Tunda `winmm`/`shlwapi`, loncat ke Fase 2):** paling cepat menyentuh Fase 2, tetapi meninggalkan Fase 1 setengah selesai.

## 3. Arsitektur 12 DLL Rust `#![no_std]`

### Batch 1C-Quick (6 DLL — `2,200 KiB → ~35 KiB`)
1. **`d2d1.dll` (`464K`, 12 exp — 0 game hit, 0 Wine importers):** math helper murni (`D2D1MakeRotateMatrix`, `D2D1MakeSkewMatrix`, `D2D1IsMatrixInvertible`, `D2D1InvertMatrix`, `D2D1SinCos`, `D2D1Tan`, `D2D1Vec3Length`, `D2D1ComputeMaximumScaleFactor`, `D2D1ConvertColorSpace`) + `D2D1CreateFactory`/`Device`/`DeviceContext` → `E_NOTIMPL`.
2. **`evr.dll` (`360K`, 28 exp — 0 game hit, `mf.dll` impor `MFCreateVideoSampleAllocator`):** COM lifecycle (`DllCanUnloadNow`/`DllRegisterServer`/`DllUnregisterServer` = `S_OK`, `DllGetClassObject` = `CLASS_E_CLASSNOTAVAILABLE`), `MFCopyImage`, `MFGetPlaneSize`, `MFGetStrideForBitmapInfoHeader`, `MFIsFormatYUV`, sisa `MF*` → `E_NOTIMPL`.
3. **`cryptui.dll` (`356K`, 48 exp — `libcef`/`zf_cef`/`wininet`/`wintrust` impor `CryptUIDlgCertMgr` & `CryptUIDlgViewCertificateW`):** stub dialog sertifikat → `FALSE` + `SetLastError(ERROR_CANCELLED)`, `DllRegisterServer`/`DllUnregisterServer` = `S_OK`.
4. **`wldap32.dll` (`352K`, 324 exp incl. 79 `NONAME` — 13 game impor by ordinal via `libcurl`/`HoYoNetworkSDK`/`ACE-Base64`):** parity ordinal 100%, `ldap_open*`/`init*`/`cldap_open*`/`ldap_sslinit*` → `NULL`, `LdapGetLastError` → `0x52`, `LdapMapErrorToWin32` tabel standar, free/unbind aman no-op, sisa `ldap_*` → `LDAP_NOT_SUPPORTED (0x5c)`.
5. **`mscms.dll` (`316K`, 104 exp — 0 game hit, 0 Wine importers, dirujuk `wine.inf` `[ColorFiles]`):** `DllCanUnloadNow` = `S_OK`, `GetColorDirectoryA/W` → `<SystemDir>\spool\drivers\color`, sisa API ICC → `FALSE`/`NULL` + `SetLastError(ERROR_CALL_NOT_IMPLEMENTED)`.
6. **`dsound.dll` (`352K`, 14 exp — hanya diimpor 4 SDK voice/video: `PixVideo`, `gmesdk`, `EOSSDK`, `GCloudVoice`):** `DirectSoundEnumerateA/W` & `DirectSoundCaptureEnumerateA/W` → `DS_OK (0)` (0 device), `DirectSoundCreate*`/`GetDeviceID`/`DirectSoundFullDuplexCreate` → `DSERR_NODRIVER (0x88780078)`, COM `CLASS_E_CLASSNOTAVAILABLE`, `DllCanUnloadNow`/`DllRegisterServer`/`DllUnregisterServer` = `S_OK`.
   - **Rollback guard eksplisit:** jika E2E pada `genshin`/`gfl2`/`hi3`/`aniimo`/`nte`/`silver_palace` menunjukkan kegagalan audio atau init yang terkait `dsound`, keluarkan `dsound.dll` dari daftar override di `scripts/package-runner.sh` (11 DLL lain tetap lanjut) dan pindahkan `dsound.dll` ke **Fase 5C**.

### Batch 1B-Core (6 DLL — `1,360 KiB → ~170–220 KiB`)
7. **`cfgmgr32.dll` (`140K`, 276 exp, `3,583` LOC Wine):** port penuh pohon PnP Registry + DevObject query (`CM_Locate_DevNode*`, `CM_Get_Child`/`Parent`/`Sibling`, `CM_Get_Device_ID*`, `CM_Get_DevNode_Status`, `CM_Get_DevNode_Registry_Property*`, `CM_Get_DevNode_PropertyW`, `CM_Open_DevNode_Key`, `CM_Enumerate_Classes`, `CM_Open_Class_Key_ExW`, `CM_Get_Class_PropertyW`, `CM_Get_Device_Interface_List*`/`PropertyW`, `CM_MapCrToWin32Err`, `CM_Register_Notification`/`CM_Unregister_Notification`, `DevCreateObjectQuery`/`DevCloseObjectQuery`/`DevGetObjects`/`DevFreeObjects`). Impor: `advapi32`, `kernel32`, `ntdll`, `sechost`.
8. **`propsys.dll` (`268K`, 420 exp incl. 233 `NONAME`, `2,774` LOC Wine):** COM `IPropertyStore`/`IPropertyStoreCache` in-memory (`PSCreateMemoryPropertyStore`, layout vtable Win64 exact), konversi & lookup `PROPERTYKEY` (`PSPropertyKeyFromString`, `PSStringFromPropertyKey`, `PSGetPropertyKeyFromName`, `PSGetNameFromPropertyKey`), serta `PropVariant*` & `VariantCompare` (`InitPropVariantFromCLSID`, `PropVariantCompareEx`, `PropVariantChangeType`, `PropVariantToBuffer`/`Int64`/`UInt32`/`BSTR`/`StringAlloc`). Impor: `kernel32`, `ntdll`, `ole32`, `oleaut32`.
9. **`bcrypt.dll` (`96K`, 62 exp, `2,861` LOC PE + `bcrypt.so`):** arsitektur hibrida:
   - **Pure Rust PE64 (0 Unixlib overhead):** `BCryptGenRandom` (`advapi32!SystemFunction036`), provider/property/enum/buffer management, dan engine hash/KDF penuh (`MD2`, `MD4`, `MD5`, `SHA-1`, `SHA-256`, `SHA-384`, `SHA-512`, `HMAC`, `BCryptHash`, `BCryptDeriveKeyPBKDF2`).
   - **ABI `WINE_UNIX_CALL` exact ke `bcrypt.so`:** `ntdll!__wine_unix_call` dengan layout `#[repr(C)]` identik `bcrypt_internal.h` (`struct key`, `CRITICAL_SECTION` x64 `40` byte, `enum alg_id`, `enum chain_mode`, `enum ecc_curve_id`, `enum key_funcs` dengan `unix_funcs_count == 18`, seluruh struct `*_params`) untuk cipher simetris (`AES`, `3DES`, `RC4`) & asimetris (`RSA`, `ECDSA`, `ECDH`, `DSA`, `DH`). Impor: `advapi32`, `kernel32`, `ntdll`.
10. **`iphlpapi.dll` (`272K`, 181 exp, `5,384` LOC Wine):** port penuh di atas **Rust `nsi.dll`** (`NsiAllocateAndGetTable`, `NsiGetAllParameters`, `NsiGetParameter`, `NsiFreeTable`, `NsiSetAllParameters`), `ws2_32`, `dnsapi`, `ntdll`, `advapi32`, `kernel32` — mencakup `GetAdaptersAddresses`, `GetAdaptersInfo`, `GetInterfaceInfo`, `GetIfTable*`/`GetIfEntry*`, `FreeMibTable`, `ConvertInterface*`, `ConvertLengthToIpv4Mask`, `if_indextoname`/`if_nametoindex`, `GetIpAddrTable`, `GetIpForwardTable*`, `GetBestInterface*`/`GetBestRoute*`, `GetIpNetTable*`/`SendARP`, `GetExtendedTcpTable`/`GetExtendedUdpTable`, `GetOwnerModuleFrom*`, `Get*Statistics*`, `GetNetworkParams`, `Icmp*`/`Icmp6*`, `NotifyAddrChange`/`CancelIPChangeNotify`, `IpReleaseAddress`/`IpRenewAddress`.
11. **`winmm.dll` (`216K`, 189 exp incl. 3 `NONAME`, `13,051` LOC Wine):** timer hot-path lock-free monotonic `timeGetTime` + atomic min-period `timeBeginPeriod`/`timeEndPeriod` + 16-slot `THREAD_PRIORITY_TIME_CRITICAL` `timeSetEvent`/`timeKillEvent`; driver messaging (`OpenDriver`/`CloseDriver`/`SendDriverMessage`/`DefDriverProc`/`DriverCallback`); RIFF `mmio*` penuh; waveform & mixer WASAPI `IMMDeviceEnumerator`/`IAudioClient` (`waveOut*`/`waveIn*`/`mixer*` + `PlaySoundA/W`); MIDI/Joystick/MCI/Aux sesuai spec. Impor: `advapi32`, `dinput8`, `kernel32`, `msacm32`, `ntdll`, `ole32`, `user32`.
12. **`shlwapi.dll` (`368K`, 851 exp incl. 217 forwarder lama + 488 `NONAME`, `10,391` LOC Wine):** `~437` zero-code PE forwarders (217 forwarder lama + 201 `kernelbase.*` + 19 `shcore.*` terverifikasi terhadap entri `-import` Wine `shlwapi.spec` tanpa circular import), ditambah core Rust `#![no_std]` untuk `Assoc*`, `PathFileExistsDefExt*` (`@3/@4`), `PathFindOnPathEx*` (`@5/@6`), `PathBuildRoot*`/`PathCompactPath*`/`PathSetDlgItemPath*`, `SH*Shared` (`@7..@10`), `SHStringFromGUID*` (`@23/@24`), `StrFormatByteSize*`/`StrFormatKBSize*`, `StrRetTo*`, `IntlStrEqWorker*`, `ColorRGBToHLS`/`HLSToRGB`/`AdjustLuma`, `ShellMessageBox*`/`SHMessageBoxCheck*`, `SHStripMneumonic*`, `SHFormatDateTime*`, `ConnectToConnectionPoint`/`IUnknown_*`, `MLLoadLibrary*`/`MLFreeLibrary`, `DllGetVersion`/`WhichPlatform`, serta stub aman untuk 125 stub Wine & ordinal IE4 legacy tak terpakai.

## 4. Kriteria Verifikasi
1. Unit test host Rust (`rustc --edition 2024 --test --crate-type lib`) untuk helper murni di `d2d1`, `wldap32`, `cfgmgr32`, `propsys`, `bcrypt` (vektor NIST/RFC + `size_of`/`offset_of!` ABI), `iphlpapi`, `winmm`, dan `shlwapi`.
2. Perluasan `tests/test_rust_pe.py` untuk 12 DLL baru (exact `(ordinal, name)` vs baseline, `Wine builtin DLL`, 0 `ucrtbase`/`msvcrt`, batas ukuran, bertahan pasca `llvm-strip --strip-unneeded`).
3. `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `python3 -m unittest discover -s tests -p "test_*.py" -v`, `bash tests/packaging_smoke.sh`, `proton doctor`.
4. E2E 14 game (`scripts/e2e-games-test.py --duration 30 --keep-logs`): **14/14 PASS, 0 WARN, 0 FAIL**, cek log `dsound` rollback guard, catat ukuran final unpacked & `.tar.zst` di `TODO.md`, lalu **stop sebelum merge** untuk persetujuan user.
