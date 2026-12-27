# Dolphin Proton — Fase 1B + 1C Combined Wave Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace 12 C Wine PE64 DLLs (`3,560 KiB` total: 6 from Fase 1C-Quick + 6 from Fase 1B-Core) with freestanding `#![no_std]` Rust PE64 binaries in one combined wave (`exp/phase1bc-rust-pe`) with zero Wine rebuild and 14/14 E2E PASS.

**Architecture:** All 12 DLLs live under `win32/dll/<name>/`, compile directly via `scripts/build-rust-pe.py` (`--emit=obj` + `lld-link /NODEFAULTLIB`), override `x86_64-windows` unconditionally in `scripts/package-runner.sh`, and preserve exact COFF `(ordinal, name)` export parity against parent baseline `dist/dolphin-proton-0.3.0`. `bcrypt.dll` keeps binary-exact `WINE_UNIX_CALL` compatibility with Wine's `bcrypt.so` until Fase 2B, while `shlwapi.dll` converts ~437 exports into zero-code PE forwarders to `kernelbase`/`shcore` without circular imports.

**Tech Stack:** Rust `#![no_std]` (`--edition 2024`, target `x86_64-pc-windows-msvc`), `lld-link` / `llvm-dlltool` / `llvm-readobj` / `llvm-strip`, Python `unittest` (`tests/test_rust_pe.py`), `scripts/build-rust-pe.py`, `scripts/package-runner.sh`, `scripts/e2e-games-test.py`.

**Spec:** `docs/superpowers/specs/2026-12-27-phase1bc-rust-pe-design.md`

## Global Constraints

- Work only in isolated worktree `.worktrees/phase1bc-rust-pe` on branch `exp/phase1bc-rust-pe` (base `7189866`); never touch `main` (`b7fe999`), parent `dist/dolphin-proton-0.3.0`, `dolphin-launcher`, or `~/.local/share/dolphin-launcher`.
- Every DLL compiles via `scripts/build-rust-pe.py` direct `--emit=obj` + `lld-link /NODEFAULTLIB` with **0 fallback to `cdylib`** and **0 imports from `ucrtbase.dll` or `msvcrt.dll`**.
- Exact `(ordinal, name)` COFF export parity against `dist/dolphin-proton-0.3.0/files/lib/wine/x86_64-windows/<dll>`.
- 32-byte `Wine builtin DLL\0` DOS stub marker at `0x40..0x60` (`e_lfanew >= 0x60`) surviving `llvm-strip --strip-unneeded`.
- Stack frames `< 4096 B` (heap-allocate large scratch buffers via `HeapAlloc` to avoid `__chkstk`); use `core::ptr::read_volatile` in `wcslen` loops; avoid unchecked slice indexing, `copy_from_slice`, and unchecked signed `/` (`.wrapping_div`).
- Do not redefine `_fltused` (already defined in `win32/common/runtime.rs`); use `#![cfg_attr(not(test), no_main)]` and `#[cfg(not(test))] mod runtime;` for DLLs containing host `#[cfg(test)]` modules.
- Do not rebuild Wine (`scripts/build-wine.sh` stays `v14`); all 12 `x86_64-windows` DLLs are overridden unconditionally in `scripts/package-runner.sh`.
- Defer `msvcp90.dll` (`896K`) + `msvcr90.dll` (`568K`) to Fase 5A and `comctl32.dll` (`880K`) + `comctl32_v6.dll` (`1,028K`) to Fase 5D in `TODO.md`.
- Stop before merging `exp/phase1bc-rust-pe` into `feat/deep-trim-size-optimization` until user approves.

## Review Focus

1. **Ordinal-only imports (`NONAME`):** `wldap32.dll` (`79 NONAME`, imported by ordinal from `libcurl`/`HoYoNetworkSDK`/`ACE-Base64` in 13 games), `propsys.dll` (`233 NONAME`), `winmm.dll` (`3 NONAME`), and `shlwapi.dll` (`488 NONAME`) — pinned by exact `[(ordinal, name)]` list equality in `tests/test_rust_pe.py` (Tasks 2, 4, 7, 8).
2. **`bcrypt.dll` ↔ `bcrypt.so` binary ABI:** any mismatch in `struct key`, 40-byte x64 `CRITICAL_SECTION`, `enum key_funcs`, or `*_params` corrupts symmetric/asymmetric calls in `crypt32`/`ncrypt`/`dssenh` — pinned by compile/unit `size_of` + `offset_of!` assertions in `win32/dll/bcrypt/unix_abi.rs` (Task 5).
3. **LLVM `/NODEFAULTLIB` silent symbol hazards:** `__chkstk`, external `wcslen`, `panic_bounds_check`, `panic_const_div_overflow`, or duplicate `_fltused` trigger silent fallback to `cdylib` — pinned by asserting zero `falling back to cdylib` warnings on `build-rust-pe.py` stderr in every task (Tasks 2–8).
4. **`shlwapi.dll` forwarder circular load or missing target:** forwarding to a `kernelbase`/`shcore` symbol that does not exist or loads `shlwapi.dll` back causes loader failure at boot — pinned by a Python forwarder-target & cycle check against baseline `kernelbase.dll`/`shcore.dll` exports and imports (Task 8).
5. **`dsound.dll` stub fallback on audio SDKs:** returning `DSERR_NODRIVER` must not break init/audio in `genshin`, `gfl2`, `hi3`, `aniimo`, `nte`, or `silver_palace` — pinned by targeted log inspection and explicit rollback guard during 14-game E2E (Task 10).

## File Structure

- **Docs:** `docs/superpowers/specs/2026-12-27-phase1bc-rust-pe-design.md`, `docs/superpowers/plans/2026-12-27-phase1bc-rust-pe.md`
- **Batch 1C-Quick (Task 2):**
  - `win32/dll/d2d1/{lib.rs,exports.def}`
  - `win32/dll/evr/{lib.rs,exports.def}`
  - `win32/dll/cryptui/{lib.rs,exports.def,kernel32.def}`
  - `win32/dll/wldap32/{lib.rs,exports.def}`
  - `win32/dll/mscms/{lib.rs,exports.def,kernel32.def}`
  - `win32/dll/dsound/{lib.rs,exports.def}`
- **Batch 1B-Core (Tasks 3–8):**
  - `win32/dll/cfgmgr32/{lib.rs,pnp.rs,devobject.rs,notification.rs,exports.def,advapi32.def,kernel32.def,ntdll.def,sechost.def}`
  - `win32/dll/propsys/{lib.rs,propstore.rs,propvar.rs,propkey.rs,exports.def,kernel32.def,ntdll.def,ole32.def,oleaut32.def}`
  - `win32/dll/bcrypt/{lib.rs,hash.rs,unix_abi.rs,exports.def,advapi32.def,kernel32.def,ntdll.def}`
  - `win32/dll/iphlpapi/{lib.rs,adapters.rs,tables.rs,icmp.rs,exports.def,advapi32.def,dnsapi.def,kernel32.def,nsi.def,ntdll.def,ws2_32.def}`
  - `win32/dll/winmm/{lib.rs,time.rs,driver.rs,mmio.rs,waveform.rs,legacy.rs,exports.def,advapi32.def,dinput8.def,kernel32.def,msacm32.def,ntdll.def,ole32.def,user32.def}`
  - `win32/dll/shlwapi/{lib.rs,assoc.rs,path.rs,shared.rs,misc.rs,exports.def,advapi32.def,comdlg32.def,gdi32.def,kernel32.def,kernelbase.def,ole32.def,oleaut32.def,shcore.def,shell32.def,user32.def,winmm.def}`
- **Shared integration (Tasks 2–9):** `scripts/build-rust-pe.py`, `scripts/package-runner.sh`, `tests/test_rust_pe.py`, `TODO.md`

---

### Task 1: Set Up Isolated Worktree & Baseline

**Files:**
- Create worktree: `.worktrees/phase1bc-rust-pe` (branch `exp/phase1bc-rust-pe` from `7189866`)
- Commit inside worktree: `docs/superpowers/specs/2026-12-27-phase1bc-rust-pe-design.md`, `docs/superpowers/plans/2026-12-27-phase1bc-rust-pe.md`

**Interfaces:**
- Consumes: parent repo `build/stage/{wine,dxvk,vkd3d,nvapi,icu,rust-unix,shim,bridges}`, `build/toolchains`, `dist/dolphin-proton-0.3.0`.
- Produces: clean isolated worktree `.worktrees/phase1bc-rust-pe` with read-only symlinks to staged non-Rust-PE artifacts and a local writable `build/stage/rust-pe` directory.

- [ ] **Step 1: Create isolated git worktree from `7189866`**

Run: `git -C /home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton worktree add -b exp/phase1bc-rust-pe .worktrees/phase1bc-rust-pe 7189866`
Expected: worktree created cleanly on `exp/phase1bc-rust-pe`.

- [ ] **Step 2: Symlink read-only parent stage & toolchains into the worktree**

Run inside `.worktrees/phase1bc-rust-pe`: create `build/stage/rust-pe` as a real directory, and symlink `build/toolchains` plus `build/stage/{wine,dxvk,vkd3d,nvapi,icu,rust-unix,shim,bridges}` to parent repo paths. Do not symlink `dist/`.
Expected: `ls -la build/stage/` shows `rust-pe` as a local directory and the other 8 subdirectories as symlinks.

- [ ] **Step 3: Run baseline Rust PE test suite**

Run: `python3 -m unittest tests/test_rust_pe.py -v`
Expected: PASS (15/15).

- [ ] **Step 4: Commit spec and plan docs inside the worktree**

Copy `docs/superpowers/specs/2026-12-27-phase1bc-rust-pe-design.md` and `docs/superpowers/plans/2026-12-27-phase1bc-rust-pe.md` into `.worktrees/phase1bc-rust-pe/` (leaving parent checkout untouched once moved/verified), then commit:
```bash
git add docs/superpowers/specs/2026-12-27-phase1bc-rust-pe-design.md docs/superpowers/plans/2026-12-27-phase1bc-rust-pe.md
git commit -m "docs(phase1bc): add approved design spec and implementation plan"
```

---

### Task 2: Batch 1C-Quick (`d2d1`, `evr`, `cryptui`, `wldap32`, `mscms`, `dsound`)

**Files:**
- Create: `win32/dll/d2d1/{lib.rs,exports.def}`, `win32/dll/evr/{lib.rs,exports.def}`, `win32/dll/cryptui/{lib.rs,exports.def,kernel32.def}`, `win32/dll/wldap32/{lib.rs,exports.def}`, `win32/dll/mscms/{lib.rs,exports.def,kernel32.def}`, `win32/dll/dsound/{lib.rs,exports.def}`
- Modify: `scripts/build-rust-pe.py` (register 6 `PeTarget` entries)
- Test: `tests/test_rust_pe.py` (`test_phase1c_quick_dlls`) + host `rustc --test` for `d2d1` and `wldap32`

**Interfaces:**
- Consumes: `win32/common/runtime.rs`, baseline COFF exports from `dist/dolphin-proton-0.3.0/files/lib/wine/x86_64-windows/{d2d1,evr,cryptui,wldap32,mscms,dsound}.dll`.
- Produces: 6 PE64 DLLs with `Wine builtin DLL\0` marker, size `< 24 KiB` each, exact export counts: `d2d1.dll` (`12`), `evr.dll` (`28`), `cryptui.dll` (`48`), `wldap32.dll` (`324`, `79 NONAME`), `mscms.dll` (`104`), `dsound.dll` (`14`).

- [ ] **Step 1: Write failing parity test `test_phase1c_quick_dlls` in `tests/test_rust_pe.py`**

```python
def test_phase1c_quick_dlls(self) -> None:
    baseline_win = MAIN_REPO_ROOT / "dist/dolphin-proton-0.3.0/files/lib/wine/x86_64-windows"
    specs = {
        "d2d1.dll": (set(), 12),
        "evr.dll": (set(), 28),
        "cryptui.dll": ({"kernel32.dll"}, 48),
        "wldap32.dll": (set(), 324),
        "mscms.dll": ({"kernel32.dll"}, 104),
        "dsound.dll": (set(), 14),
    }
    for dll_name, (allowed_dlls, expected_count) in specs.items():
        with self.subTest(dll=dll_name):
            path = self.out_dir / dll_name
            self.assertTrue(path.is_file(), f"missing {dll_name}")
            self.assertLess(path.stat().st_size, 24 * 1024)
            machine, opt_magic, pe_off, sig = _parse_pe_header(path)
            self.assertEqual((machine, opt_magic, sig), (0x8664, 0x020B, WINE_BUILTIN_SIG))
            self.assertGreaterEqual(pe_off, 0x60)
            imports = _parse_imports(self.readobj, path)
            self.assertNotIn("ucrtbase.dll", imports)
            self.assertNotIn("msvcrt.dll", imports)
            self.assertTrue(set(imports.keys()).issubset(allowed_dlls), imports.keys())
            exports = _parse_exports(self.readobj, path)
            self.assertEqual(len(exports), expected_count)
            base_exps = _parse_exports(self.readobj, baseline_win / dll_name)
            self.assertEqual([(o, n) for o, n, _ in exports], [(o, n) for o, n, _ in base_exps])
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m unittest tests/test_rust_pe.py::RustPeTests::test_phase1c_quick_dlls -v`
Expected: FAIL (`missing d2d1.dll`, etc.).

- [ ] **Step 3: Implement all 6 DLLs and register them in `scripts/build-rust-pe.py`**

Generate exact `exports.def` files from baseline `dist/dolphin-proton-0.3.0` (preserving `NONAME` ordinals on `wldap32.dll`). Implement:
- `d2d1`: pure `#![no_std]` matrix/trig helpers (`D2D1MakeRotateMatrix`, `D2D1MakeSkewMatrix`, `D2D1IsMatrixInvertible`, `D2D1InvertMatrix`, `D2D1SinCos`, `D2D1Tan`, `D2D1Vec3Length`, `D2D1ComputeMaximumScaleFactor`, `D2D1ConvertColorSpace`) + `D2D1CreateFactory`/`Device`/`DeviceContext` returning `E_NOTIMPL` (`0x8000_4001u32 as i32`). Include `#[cfg(test)]` verifying 90° rotation, singular/invertible matrix, `sin^2+cos^2 ≈ 1`, and `(3, 4, 0)` length `== 5.0`.
- `evr`: `DllCanUnloadNow`/`DllRegisterServer`/`DllUnregisterServer` = `0`, `DllGetClassObject` = `0x8004_0111u32 as i32`, `MFCopyImage`, `MFGetPlaneSize`, `MFGetStrideForBitmapInfoHeader`, `MFIsFormatYUV`, remaining `MF*` = `E_NOTIMPL`.
- `cryptui`: dialog functions call `SetLastError(1223)` (`ERROR_CANCELLED`) and return `0`; `DllRegisterServer`/`DllUnregisterServer` = `0`.
- `wldap32`: `ldap_open*`/`init*`/`cldap_open*`/`ldap_sslinit*` return null; `LdapGetLastError` returns `0x52`; `LdapMapErrorToWin32` maps standard LDAP codes (with `#[cfg(test)]` checking `0 -> 0`, `0x51 -> 1225`, `0x52 -> 0x52`, `0x5c -> 50`); free/unbind are safe no-ops returning `0`; remaining `ldap_*` return `0x5c` (`LDAP_NOT_SUPPORTED`).
- `mscms`: `DllCanUnloadNow` = `0`; `GetColorDirectoryA/W` writes `<SystemDir>\spool\drivers\color` using `kernel32!GetSystemDirectory{A,W}`; remaining ICC APIs call `SetLastError(120)` (`ERROR_CALL_NOT_IMPLEMENTED`) and return `0`.
- `dsound`: `DirectSoundEnumerate{A,W}` & `DirectSoundCaptureEnumerate{A,W}` return `0` (`DS_OK`, zero devices); `DirectSoundCreate*`/`GetDeviceID`/`DirectSoundFullDuplexCreate` return `0x8878_0078u32 as i32` (`DSERR_NODRIVER`); `DllGetClassObject` returns `CLASS_E_CLASSNOTAVAILABLE`; `DllCanUnloadNow`/`Register`/`Unregister` return `0`.

- [ ] **Step 4: Run host tests, build check (zero `cdylib` fallback), and `test_rust_pe.py`**

Run:
```bash
rustc --edition 2024 --test --crate-type lib win32/dll/d2d1/lib.rs -o /tmp/test_d2d1 && /tmp/test_d2d1
rustc --edition 2024 --test --crate-type lib win32/dll/wldap32/lib.rs -o /tmp/test_wldap32 && /tmp/test_wldap32
python3 scripts/build-rust-pe.py --target d2d1 --target evr --target cryptui --target wldap32 --target mscms --target dsound --out-dir /tmp/p1c-out 2>&1 | tee /tmp/p1c-build.log
! grep -q "falling back to cdylib" /tmp/p1c-build.log
python3 -m unittest tests/test_rust_pe.py::RustPeTests::test_phase1c_quick_dlls -v
```
Expected: all PASS, `0` `falling back to cdylib` lines.

- [ ] **Step 5: Commit Batch 1C-Quick**

```bash
git add win32/dll/{d2d1,evr,cryptui,wldap32,mscms,dsound} scripts/build-rust-pe.py tests/test_rust_pe.py
git commit -m "feat(win32): implement 6 Batch 1C-Quick no_std Rust PE64 DLLs"
```

---

### Task 3: Implement `cfgmgr32.dll` (276 Exports)

**Files:**
- Create: `win32/dll/cfgmgr32/{lib.rs,pnp.rs,devobject.rs,notification.rs,exports.def,advapi32.def,kernel32.def,ntdll.def,sechost.def}`
- Modify: `scripts/build-rust-pe.py`, `tests/test_rust_pe.py`

**Interfaces:**
- Consumes: `win32/common/runtime.rs`, Wine `dlls/cfgmgr32/{cfgmgr32.c,devobject.c,notification.c}` semantics, baseline exports (`276`).
- Produces: `cfgmgr32.dll` (`< 64 KiB`, imports subset of `{advapi32, kernel32, ntdll, sechost}`), pure helpers `map_cr_to_win32_err(cr: u32) -> u32` and `append_multi_sz_entry` in `pnp.rs`.

- [ ] **Step 1: Write failing parity test for `cfgmgr32.dll` in `tests/test_rust_pe.py`**

Add `cfgmgr32.dll` (`({"advapi32.dll", "kernel32.dll", "ntdll.dll", "sechost.dll"}, 276)`, size cap `< 64 * 1024`) to a new `test_phase1b_core_dlls` method.

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m unittest tests/test_rust_pe.py::RustPeTests::test_phase1b_core_dlls -v`
Expected: FAIL (`missing cfgmgr32.dll`).

- [ ] **Step 3: Implement `cfgmgr32` modules + host unit tests + `build-rust-pe.py` target**

Port PnP Registry tree (`CM_Locate_DevNode*`, `CM_Get_Child`/`Parent`/`Sibling`, `CM_Get_Device_ID*`, `CM_Get_DevNode_Status`, `CM_Get_DevNode_Registry_Property*`, `CM_Get_DevNode_PropertyW`, `CM_Open_DevNode_Key`, `CM_Enumerate_Classes`, `CM_Open_Class_Key_ExW`, `CM_Get_Class_PropertyW`, `CM_Get_Device_Interface_List*`/`PropertyW`, `CM_MapCrToWin32Err`), notifications (`CM_Register_Notification`/`CM_Unregister_Notification`), and DevObject query (`DevCreateObjectQuery`/`DevCloseObjectQuery`/`DevGetObjects`/`DevFreeObjects`) plus exact stubs for the 178 Wine stub exports. Add `#[cfg(test)]` pinning `map_cr_to_win32_err` (`CR_SUCCESS -> 0`, `CR_NO_SUCH_DEVNODE -> ERROR_NO_SUCH_DEVICE`, `CR_BUFFER_SMALL -> ERROR_INSUFFICIENT_BUFFER`) and multi-sz double-NUL termination.

- [ ] **Step 4: Run host tests, direct-obj build check, and `test_rust_pe.py`**

Run:
```bash
rustc --edition 2024 --test --crate-type lib win32/dll/cfgmgr32/lib.rs -o /tmp/test_cfgmgr32 && /tmp/test_cfgmgr32
python3 scripts/build-rust-pe.py --target cfgmgr32 --out-dir /tmp/p1b-out 2>&1 | tee /tmp/cfgmgr32-build.log
! grep -q "falling back to cdylib" /tmp/cfgmgr32-build.log
python3 -m unittest tests/test_rust_pe.py::RustPeTests::test_phase1b_core_dlls -v
```
Expected: PASS, 0 `cdylib` fallback.

- [ ] **Step 5: Commit `cfgmgr32.dll`**

```bash
git add win32/dll/cfgmgr32 scripts/build-rust-pe.py tests/test_rust_pe.py
git commit -m "feat(win32): implement no_std Rust cfgmgr32.dll (276 exports)"
```

---

### Task 4: Implement `propsys.dll` (420 Exports incl. 233 `NONAME`)

**Files:**
- Create: `win32/dll/propsys/{lib.rs,propstore.rs,propvar.rs,propkey.rs,exports.def,kernel32.def,ntdll.def,ole32.def,oleaut32.def}`
- Modify: `scripts/build-rust-pe.py`, `tests/test_rust_pe.py`

**Interfaces:**
- Consumes: `win32/common/runtime.rs`, Wine `dlls/propsys/{propstore.c,propsys_main.c,propvar.c}` semantics, baseline exports (`420`, `233 NONAME`).
- Produces: `propsys.dll` (`< 64 KiB`, imports subset of `{kernel32, ntdll, ole32, oleaut32}`), Win64 COM `IPropertyStore`/`IPropertyStoreCache` vtable implementation and pure `PROPERTYKEY` / `PROPVARIANT` helpers.

- [ ] **Step 1: Add failing `propsys.dll` entry to `test_phase1b_core_dlls` in `tests/test_rust_pe.py`**

Spec: `({"kernel32.dll", "ntdll.dll", "ole32.dll", "oleaut32.dll"}, 420)`, size cap `< 64 * 1024`.

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m unittest tests/test_rust_pe.py::RustPeTests::test_phase1b_core_dlls -v`
Expected: FAIL (`missing propsys.dll`).

- [ ] **Step 3: Implement `propsys` modules + host unit tests + `build-rust-pe.py` target**

Generate ordinal-exact `exports.def` preserving all `233 NONAME` entries. Implement:
- `propstore.rs`: heap-backed `IPropertyStore`/`IPropertyStoreCache` (`PSCreateMemoryPropertyStore`) with exact Win64 COM vtable (`QueryInterface`, `AddRef`, `Release`, `GetCount`, `GetAt`, `GetValue`, `SetValue`, `Commit`, plus cache methods).
- `propkey.rs`: `PSPropertyKeyFromString`, `PSStringFromPropertyKey`, `PSGetPropertyKeyFromName`, `PSGetNameFromPropertyKey` (cover common `PKEY_*` entries referenced by Wine/audio/WIC).
- `propvar.rs`: `InitPropVariantFromCLSID`, `PropVariantCompareEx`, `VariantCompare`, `PropVariantChangeType`, `PropVariantToBuffer`, `PropVariantToInt64`, `PropVariantToUInt32`, `PropVariantToBSTR`, `PropVariantToStringAlloc`, plus safe stubs for the 160 Wine stub exports.
Add `#[cfg(test)]` pinning `PSPropertyKeyFromString` ↔ `PSStringFromPropertyKey` round-trip, `PropVariantCompareEx` ordering (`VT_UI4`, `VT_I8`, `VT_EMPTY`), and `IPropertyStore` `SetValue`/`GetValue`/`GetCount`/`GetAt` CRUD.

- [ ] **Step 4: Run host tests, direct-obj build check, and `test_rust_pe.py`**

Run:
```bash
rustc --edition 2024 --test --crate-type lib win32/dll/propsys/lib.rs -o /tmp/test_propsys && /tmp/test_propsys
python3 scripts/build-rust-pe.py --target propsys --out-dir /tmp/p1b-out 2>&1 | tee /tmp/propsys-build.log
! grep -q "falling back to cdylib" /tmp/propsys-build.log
python3 -m unittest tests/test_rust_pe.py::RustPeTests::test_phase1b_core_dlls -v
```
Expected: PASS, 0 `cdylib` fallback.

- [ ] **Step 5: Commit `propsys.dll`**

```bash
git add win32/dll/propsys scripts/build-rust-pe.py tests/test_rust_pe.py
git commit -m "feat(win32): implement no_std Rust propsys.dll (420 exports)"
```

---

### Task 5: Implement `bcrypt.dll` (62 Exports, Pure-Rust Hash/KDF + `bcrypt.so` ABI Bridge)

**Files:**
- Create: `win32/dll/bcrypt/{lib.rs,hash.rs,unix_abi.rs,exports.def,advapi32.def,kernel32.def,ntdll.def}`
- Modify: `scripts/build-rust-pe.py`, `tests/test_rust_pe.py`

**Interfaces:**
- Consumes: `win32/common/runtime.rs`, `build/src/wine-cachyos/dlls/bcrypt/bcrypt_internal.h` ABI, Wine's `bcrypt.so` via `ntdll!__wine_unix_call`.
- Produces: `bcrypt.dll` (`< 64 KiB`, imports subset of `{advapi32, kernel32, ntdll}`), pure Rust hash/HMAC/PBKDF2/RNG in `hash.rs`, and `#[repr(C)]` layout-verified Unixlib bridge in `unix_abi.rs`.

- [ ] **Step 1: Add failing `bcrypt.dll` entry to `test_phase1b_core_dlls` in `tests/test_rust_pe.py`**

Spec: `({"advapi32.dll", "kernel32.dll", "ntdll.dll"}, 62)`, size cap `< 64 * 1024`.

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m unittest tests/test_rust_pe.py::RustPeTests::test_phase1b_core_dlls -v`
Expected: FAIL (`missing bcrypt.dll`).

- [ ] **Step 3: Implement `bcrypt` modules + NIST/RFC & ABI layout unit tests + `build-rust-pe.py` target**

- `hash.rs`: `#![no_std]` MD2, MD4, MD5, SHA-1, SHA-256, SHA-384, SHA-512, HMAC, `BCryptHash`, and `BCryptDeriveKeyPBKDF2` with zero heap allocation on small inputs.
- `unix_abi.rs`: exact `#[repr(C)]` definitions matching `bcrypt_internal.h` (`MAGIC_ALG`, `MAGIC_HASH`, `MAGIC_KEY`, `MAGIC_SECRET`, `enum alg_id`, `enum chain_mode`, `enum ecc_curve_id`, `enum key_funcs` with `unix_funcs_count == 18`, 40-byte x64 `CRITICAL_SECTION`, `struct key_symmetric`, `struct key_asymmetric`, `struct key`, and all `*_params`).
- `lib.rs`: `BCryptGenRandom` via `advapi32!SystemFunction036`, provider/property/enum/buffer management, hash lifecycle routed to `hash.rs`, symmetric/asymmetric cipher & key operations routed to `bcrypt.so` via `unix_abi.rs`, plus stubs for the 23 Wine stubs.
- `#[cfg(test)]`: pin standard test vectors for MD2/MD4/MD5/SHA-1/SHA-256/SHA-384/SHA-512 (`""`, `"abc"`), HMAC-SHA256 (RFC 4231 Case 1), PBKDF2-HMAC-SHA1 (RFC 6070 Case 1), AND `core::mem::size_of` / `core::mem::offset_of!` assertions for `CriticalSection64` (`40`), `KeySymmetric`, `Key`, and `KeyFuncs::Count as usize == 18` cross-checked against `bcrypt_internal.h` offsets.

- [ ] **Step 4: Run host tests, direct-obj build check, and `test_rust_pe.py`**

Run:
```bash
rustc --edition 2024 --test --crate-type lib win32/dll/bcrypt/lib.rs -o /tmp/test_bcrypt && /tmp/test_bcrypt
python3 scripts/build-rust-pe.py --target bcrypt --out-dir /tmp/p1b-out 2>&1 | tee /tmp/bcrypt-build.log
! grep -q "falling back to cdylib" /tmp/bcrypt-build.log
python3 -m unittest tests/test_rust_pe.py::RustPeTests::test_phase1b_core_dlls -v
```
Expected: PASS, 0 `cdylib` fallback.

- [ ] **Step 5: Commit `bcrypt.dll`**

```bash
git add win32/dll/bcrypt scripts/build-rust-pe.py tests/test_rust_pe.py
git commit -m "feat(win32): implement no_std Rust bcrypt.dll (pure hash/KDF + bcrypt.so ABI)"
```

---

### Task 6: Implement `iphlpapi.dll` (181 Exports on Top of Rust `nsi.dll`)

**Files:**
- Create: `win32/dll/iphlpapi/{lib.rs,adapters.rs,tables.rs,icmp.rs,exports.def,advapi32.def,dnsapi.def,kernel32.def,nsi.def,ntdll.def,ws2_32.def}`
- Modify: `scripts/build-rust-pe.py`, `tests/test_rust_pe.py`

**Interfaces:**
- Consumes: `win32/common/runtime.rs`, Rust `nsi.dll` (`NsiAllocateAndGetTable`, `NsiGetAllParameters`, `NsiGetParameter`, `NsiFreeTable`, `NsiSetAllParameters`), Wine `dlls/iphlpapi/iphlpapi_main.c` semantics.
- Produces: `iphlpapi.dll` (`< 96 KiB`, imports subset of `{advapi32, dnsapi, kernel32, nsi, ntdll, ws2_32}`), exact 181 exports.

- [ ] **Step 1: Add failing `iphlpapi.dll` entry to `test_phase1b_core_dlls` in `tests/test_rust_pe.py`**

Spec: `({"advapi32.dll", "dnsapi.dll", "kernel32.dll", "nsi.dll", "ntdll.dll", "ws2_32.dll"}, 181)`, size cap `< 96 * 1024`.

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m unittest tests/test_rust_pe.py::RustPeTests::test_phase1b_core_dlls -v`
Expected: FAIL (`missing iphlpapi.dll`).

- [ ] **Step 3: Implement `iphlpapi` modules + host unit tests + `build-rust-pe.py` target**

- `adapters.rs`: `GetAdaptersAddresses`, `GetAdaptersInfo`, `GetInterfaceInfo`, `GetNetworkParams`, `ConvertInterface*`, `ConvertLengthToIpv4Mask`, `if_indextoname`, `if_nametoindex`, `FreeMibTable`.
- `tables.rs`: `GetIfTable*`, `GetIfEntry*`, `GetIpAddrTable`, `GetIpForwardTable*`, `GetBestInterface*`, `GetBestRoute*`, `GetIpNetTable*`, `SendARP`, `GetExtendedTcpTable`, `GetExtendedUdpTable`, `GetOwnerModuleFrom*`, `Get*Statistics*`, `NotifyAddrChange`, `CancelIPChangeNotify`, `IpReleaseAddress`, `IpRenewAddress`.
- `icmp.rs`: `IcmpCreateFile`, `Icmp6CreateFile`, `IcmpCloseHandle`, `IcmpSendEcho*`, `Icmp6SendEcho2` (plus exact stubs for 61 Wine stub exports).
Add `#[cfg(test)]` pinning `ConvertLengthToIpv4Mask` (`0`, `8`, `24`, `32`, `33 -> error`), `NET_LUID` bitfield packing (`IfType`, `NetLuidIndex`), and `ConvertInterfaceLuidToNameW` ↔ `ConvertInterfaceNameToLuidW` round-trip.

- [ ] **Step 4: Run host tests, direct-obj build check, and `test_rust_pe.py`**

Run:
```bash
rustc --edition 2024 --test --crate-type lib win32/dll/iphlpapi/lib.rs -o /tmp/test_iphlpapi && /tmp/test_iphlpapi
python3 scripts/build-rust-pe.py --target iphlpapi --out-dir /tmp/p1b-out 2>&1 | tee /tmp/iphlpapi-build.log
! grep -q "falling back to cdylib" /tmp/iphlpapi-build.log
python3 -m unittest tests/test_rust_pe.py::RustPeTests::test_phase1b_core_dlls -v
```
Expected: PASS, 0 `cdylib` fallback.

- [ ] **Step 5: Commit `iphlpapi.dll`**

```bash
git add win32/dll/iphlpapi scripts/build-rust-pe.py tests/test_rust_pe.py
git commit -m "feat(win32): implement no_std Rust iphlpapi.dll on top of nsi.dll"
```

---

### Task 7: Implement `winmm.dll` (189 Exports incl. 3 `NONAME`)

**Files:**
- Create: `win32/dll/winmm/{lib.rs,time.rs,driver.rs,mmio.rs,waveform.rs,legacy.rs,exports.def,advapi32.def,dinput8.def,kernel32.def,msacm32.def,ntdll.def,ole32.def,user32.def}`
- Modify: `scripts/build-rust-pe.py`, `tests/test_rust_pe.py`

**Interfaces:**
- Consumes: `win32/common/runtime.rs`, Wine `dlls/winmm/*.c` semantics, baseline exports (`189`, `3 NONAME`).
- Produces: `winmm.dll` (`< 96 KiB`, imports subset of `{advapi32, dinput8, kernel32, msacm32, ntdll, ole32, user32}`).

- [ ] **Step 1: Add failing `winmm.dll` entry to `test_phase1b_core_dlls` in `tests/test_rust_pe.py`**

Spec: `({"advapi32.dll", "dinput8.dll", "kernel32.dll", "msacm32.dll", "ntdll.dll", "ole32.dll", "user32.dll"}, 189)`, size cap `< 96 * 1024`.

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m unittest tests/test_rust_pe.py::RustPeTests::test_phase1b_core_dlls -v`
Expected: FAIL (`missing winmm.dll`).

- [ ] **Step 3: Implement `winmm` modules + host unit tests + `build-rust-pe.py` target**

- `time.rs`: lock-free monotonic `timeGetTime`, atomic min-period refcounted `timeBeginPeriod`/`timeEndPeriod`, `timeGetDevCaps`, `timeGetSystemTime`, and 16-slot `THREAD_PRIORITY_TIME_CRITICAL` `timeSetEvent`/`timeKillEvent` with periodic drift compensation & `TIME_KILL_SYNCHRONOUS`.
- `driver.rs`: `OpenDriver{,A}`, `CloseDriver`, `SendDriverMessage`, `DefDriverProc`, `DriverCallback`, `GetDriverFlags`, `GetDriverModuleHandle`, `Drv*`.
- `mmio.rs`: full RIFF `mmio*` (`Open`, `Close`, `Read`, `Write`, `Seek`, `Flush`, `Descend`, `Ascend`, `CreateChunk`, `StringToFOURCC{A,W}`, etc.) for `avifil32`/`comctl32`.
- `waveform.rs`: `waveOut*`, `waveIn*`, `mixer*` via COM `IMMDeviceEnumerator`/`IAudioClient` (`mmdevapi.dll`), plus `PlaySound{,A,W}` and `sndPlaySound{A,W}`.
- `legacy.rs`: MIDI (`midi*GetNumDevs` = `0`, safe error codes), `aux*` (`auxGetNumDevs` = `0`), `joy*`, `mci*`, and the 3 `NONAME` ordinals.
Add `#[cfg(test)]` pinning atomic min-period refcount transitions (`begin(1) -> begin(5) -> end(1) -> end(5)`), `mmioStringToFOURCCA/W` (including `MMIO_TOUPPER`), and RIFF chunk size/padding descent math.

- [ ] **Step 4: Run host tests, direct-obj build check, and `test_rust_pe.py`**

Run:
```bash
rustc --edition 2024 --test --crate-type lib win32/dll/winmm/lib.rs -o /tmp/test_winmm && /tmp/test_winmm
python3 scripts/build-rust-pe.py --target winmm --out-dir /tmp/p1b-out 2>&1 | tee /tmp/winmm-build.log
! grep -q "falling back to cdylib" /tmp/winmm-build.log
python3 -m unittest tests/test_rust_pe.py::RustPeTests::test_phase1b_core_dlls -v
```
Expected: PASS, 0 `cdylib` fallback.

- [ ] **Step 5: Commit `winmm.dll`**

```bash
git add win32/dll/winmm scripts/build-rust-pe.py tests/test_rust_pe.py
git commit -m "feat(win32): implement no_std Rust winmm.dll (189 exports, lock-free timer)"
```

---

### Task 8: Implement `shlwapi.dll` (851 Exports incl. ~437 Forwarders & 488 `NONAME`)

**Files:**
- Create: `win32/dll/shlwapi/{lib.rs,assoc.rs,path.rs,shared.rs,misc.rs,exports.def,advapi32.def,comdlg32.def,gdi32.def,kernel32.def,kernelbase.def,ole32.def,oleaut32.def,shcore.def,shell32.def,user32.def,winmm.def}`
- Modify: `scripts/build-rust-pe.py`, `tests/test_rust_pe.py`

**Interfaces:**
- Consumes: `win32/common/runtime.rs`, Wine `dlls/shlwapi/shlwapi.spec` `-import` list, baseline `kernelbase.dll`/`shcore.dll`/`shlwapi.dll`.
- Produces: `shlwapi.dll` (`< 96 KiB`, exact `851` exports, `~437` zero-code PE forwarders, zero circular import back to `shlwapi.dll`).

- [ ] **Step 1: Add failing `shlwapi.dll` entry + forwarder cycle check in `tests/test_rust_pe.py`**

Add `shlwapi.dll` (`expected_count = 851`, size cap `< 96 * 1024`) to `test_phase1b_core_dlls`, plus assert every `ForwardedTo:` entry in `shlwapi.dll` resolves to an existing export in its target DLL (`kernelbase.dll`, `shcore.dll`, `user32.dll`, `kernel32.dll`, etc.) and that neither `kernelbase.dll` nor `shcore.dll` has a static import of `shlwapi.dll`.

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m unittest tests/test_rust_pe.py::RustPeTests::test_phase1b_core_dlls -v`
Expected: FAIL (`missing shlwapi.dll`).

- [ ] **Step 3: Generate `exports.def` and implement `shlwapi` modules + host unit tests**

- Keep all `217` existing PE forwarders and forward `201` matching `kernelbase.*` + `19` matching `shcore.*` exports from Wine `shlwapi.spec` `-import` entries (verified cycle-free).
- `assoc.rs`: `AssocCreate`, `AssocGetPerceivedType`, `AssocIsDangerous`, `AssocQueryKey{A,W}`, `AssocQueryString{,ByKey}{A,W}`.
- `path.rs`: `PathFileExistsDefExt{A,W}` (`@3/@4`), `PathFindOnPathEx{A,W}` (`@5/@6`), `PathBuildRoot{A,W}`, `PathCompactPath{A,W}`, `PathCompactPathEx{A,W}`, `PathSetDlgItemPath{A,W}`.
- `shared.rs`: `SHAllocShared`/`SHLockShared`/`SHUnlockShared`/`SHFreeShared` (`@7..@10`), `SHMapHandle` (`@11`), `SHStringFromGUID{A,W}` (`@23/@24`).
- `misc.rs`: `StrFormatByteSize{,64}{A,W}`, `StrFormatKBSize{A,W}`, `StrRetTo*`, `IntlStrEqWorker{A,W}`, `ColorRGBToHLS`, `ColorHLSToRGB`, `ColorAdjustLuma`, `ShellMessageBox{A,W}`, `SHMessageBoxCheck{A,W}`, `SHStripMneumonic{A,W}`, `SHFormatDateTime{A,W}`, `ConnectToConnectionPoint`, `IUnknown_*`, `MLLoadLibrary{A,W}`, `MLFreeLibrary`, `DllGetVersion`, `WhichPlatform`, plus safe stubs for the 125 Wine stubs and unused legacy IE4 `NONAME` ordinals.
Add `#[cfg(test)]` pinning `ColorRGBToHLS` ↔ `ColorHLSToRGB` ↔ `ColorAdjustLuma`, `StrFormatByteSize64A/W` (`512`, `1536`, `1_048_576`), `StrFormatKBSizeA/W`, `PathBuildRootA/W`, `SHStripMneumonicA/W`, and `SHStringFromGUIDA/W`.

- [ ] **Step 4: Run host tests, direct-obj build check, and `test_rust_pe.py`**

Run:
```bash
rustc --edition 2024 --test --crate-type lib win32/dll/shlwapi/lib.rs -o /tmp/test_shlwapi && /tmp/test_shlwapi
python3 scripts/build-rust-pe.py --target shlwapi --out-dir /tmp/p1b-out 2>&1 | tee /tmp/shlwapi-build.log
! grep -q "falling back to cdylib" /tmp/shlwapi-build.log
python3 -m unittest tests/test_rust_pe.py::RustPeTests::test_phase1b_core_dlls -v
```
Expected: PASS, 0 `cdylib` fallback, 0 forwarder cycles or missing targets.

- [ ] **Step 5: Commit `shlwapi.dll`**

```bash
git add win32/dll/shlwapi scripts/build-rust-pe.py tests/test_rust_pe.py
git commit -m "feat(win32): implement no_std Rust shlwapi.dll (851 exports, ~437 forwarders)"
```

---

### Task 9: Wire Packaging, Strip Tests & Update `TODO.md`

**Files:**
- Modify: `scripts/package-runner.sh` (`RUST_PE_DIR` loop)
- Modify: `tests/test_rust_pe.py` (`test_builtin_signature_and_exports_survive_llvm_strip`)
- Modify: `TODO.md`

**Interfaces:**
- Consumes: all 12 new targets from Tasks 2–8.
- Produces: packaged runner overrides all 12 `x86_64-windows` DLLs unconditionally (when `DOLPHIN_PROTON_NO_RUST_PE != 1`); `llvm-strip` test covers all 59 Rust PE64 DLLs; `TODO.md` reflects deferred `msvcp90`/`msvcr90` (Fase 5A) and `comctl32`/`comctl32_v6` (Fase 5D).

- [ ] **Step 1: Add all 12 DLLs to `scripts/package-runner.sh` and `tests/test_rust_pe.py`**

Append `d2d1.dll evr.dll cryptui.dll wldap32.dll mscms.dll dsound.dll cfgmgr32.dll propsys.dll bcrypt.dll iphlpapi.dll winmm.dll shlwapi.dll` to the `RUST_PE_DIR` override loop in `scripts/package-runner.sh` and their `(name, expected_count)` tuples to `test_builtin_signature_and_exports_survive_llvm_strip` in `tests/test_rust_pe.py`.

- [ ] **Step 2: Update `TODO.md`**

Check off Fase 1B (`bcrypt`, `shlwapi`, `cfgmgr32`, `propsys`, `iphlpapi`, `winmm`) and Fase 1C-Quick (`cryptui`, `evr`, `wldap32`, `mscms`, `d2d1`, `dsound`), move `msvcp90.dll`/`msvcr90.dll` under Fase 5A and `comctl32.dll`/`comctl32_v6.dll` under Fase 5D, and update baseline counts (Rust PE64 `47 → 59`, C Wine PE `236 → 224`).

- [ ] **Step 3: Run `tests/test_rust_pe.py`**

Run: `python3 -m unittest tests/test_rust_pe.py -v`
Expected: PASS (all tests including `llvm-strip` across 59 DLLs).

- [ ] **Step 4: Commit packaging, strip test, and `TODO.md`**

```bash
git add scripts/package-runner.sh tests/test_rust_pe.py TODO.md
git commit -m "build(package): include 12 Fase 1B+1C Rust PE64 DLLs and update TODO"
```

---

### Task 10: Full Isolated Build, Verification Suite & 14-Game E2E (STOP Before Merge)

**Files:**
- Modify (metrics only): `TODO.md` (record exact measured unpacked & `.tar.zst` sizes)

**Interfaces:**
- Consumes: worktree `exp/phase1bc-rust-pe` after Task 9.
- Produces: isolated runner `.worktrees/phase1bc-rust-pe/dist/dolphin-proton-0.3.0`, verified test & E2E results, ready for user merge approval.

- [ ] **Step 1: Build all Rust PE64 targets into worktree stage (0 `cdylib` fallback) and package runner**

Run:
```bash
python3 scripts/build-rust-pe.py --target all --out-dir build/stage/rust-pe/x86_64-windows 2>&1 | tee /tmp/p1bc-all-rust-pe.log
! grep -q "falling back to cdylib" /tmp/p1bc-all-rust-pe.log
cargo build --release --workspace
bash scripts/package-runner.sh --stage-dir build/stage --out-dir dist --proton-bin target/release/dolphin-proton
```
Expected: exit 0, 0 `falling back to cdylib` lines, runner created at `.worktrees/phase1bc-rust-pe/dist/dolphin-proton-0.3.0`.

- [ ] **Step 2: Run full static & unit verification suite**

Run:
```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
python3 -m unittest discover -s tests -p "test_*.py" -v
bash tests/packaging_smoke.sh
./dist/dolphin-proton-0.3.0/proton doctor
```
Expected: all PASS with 0 warnings/errors.

- [ ] **Step 3: Run 14-game fresh-prefix E2E test**

Run:
```bash
python3 scripts/e2e-games-test.py \
  --runner "$(pwd)/dist/dolphin-proton-0.3.0" \
  --duration 30 --keep-logs
```
Expected: `Summary: 14 PASS, 0 WARN, 0 FAIL (total 14)`. Inspect logs in `/tmp/dolphin-proton-e2e/logs` for `genshin`, `gfl2`, `hi3`, `aniimo`, `nte`, and `silver_palace` for any `dsound` / `bcrypt` / `shlwapi` / `winmm` / `iphlpapi` / `wldap32` errors.
- *Rollback guard:* if any audio/init failure in those 6 games traces to `dsound.dll`, remove `dsound.dll` from `scripts/package-runner.sh`, move it to Fase 5C in `TODO.md`, repackage, and re-run E2E on the affected games before reporting.

- [ ] **Step 4: Measure exact runner sizes, record in `TODO.md`, commit, and STOP**

Measure exact byte totals of `dist/dolphin-proton-0.3.0`, `files/lib/wine/x86_64-windows`, file counts, and `.tar.zst` archive size; update `TODO.md`; commit:
```bash
git add TODO.md
git commit -m "docs(todo): record Fase 1B+1C measured runner sizes"
```
Verify parent `dist/dolphin-proton-0.3.0` and `main` (`b7fe999`) are untouched, then report full summary to the user and **STOP before merging** into `feat/deep-trim-size-optimization`.
