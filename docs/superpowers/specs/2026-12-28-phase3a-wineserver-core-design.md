# Desain Fase 3 — Wave 3A: `dolphin-wineserver --standalone` Core NT Kernel & 3-Tier Sync

- **Tanggal:** 2026-12-28
- **Status:** Draft untuk review & persetujuan user (belum ada implementasi)
- **Target Branch / Worktree:** `exp/phase3a-wineserver-core` (dari `feat/deep-trim-size-optimization` @ `d9db690`)
- **Acuan Roadmap:** [TODO.md](file:///home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton/TODO.md) (Fase 3 — Buang C `wineserver` 100% Permanen)
- **Cakupan:** **Wave 3A** dari 3 wave (`3A → 3B → 3C`) — **`115` opcode (`4.916.617` req = `73,36%` trafik live)** *(1 opcode `0-hit`, `load_registry`, dipindah ke Wave 3B karena butuh objek `File`)*

---

## 1. Tujuan & Konteks (*Intent & Why*)

Fase 3 bertujuan membuang komponen C Wine `files/bin/wineserver` (`939,2 KiB`, `51.898` baris C, protokol Wine `v932`, `312` opcode) secara permanen dan menggantinya dengan daemon Rust native `dolphin-wineserver --standalone`. Prioritas utama adalah:

1. **Performa & low latency:** `epoll` tanpa overhead alokasi heap di hot-path request tetap, integrasi native `/dev/ntsync` & `fsync` (`futex_waitv`), dan jalur siap untuk shared-memory fast-path di Wave 3C.
2. **Kompatibilitas lintas distro & multi-vendor hardware:** aman untuk GPU/CPU AMD, NVIDIA, dan Intel serta distro Linux modern (`glibc >= 2.34`, kernel `5.16+` hingga `7.x`, Flatpak/container, serta berbagai filesystem).
3. **Zero regresi:** jalur proxy lama (`proxy.rs`) tidak diubah selama Wave 3A–3B sehingga runner harian dan `dist/dolphin-proton-0.3.0` tetap aman sampai Wave 3C lulus 14/14 E2E.

### Peta Jalan 3 Wave Fase 3 (Disetujui User)

| Wave | Fokus | Modul Sumber Wine (`server/*.c`) | Opcode | Aktif | Volume Audit | Gate Verifikasi |
|---|---|---|---:|---:|---:|---|
| **3A** *(dokumen ini)* | Codegen struct protokol, core `epoll`, Unified Object/Handle Table, Namespace, Process/Thread/Token/Job, `RegistryCore` *(minus `load_registry`)*, **3-Tier Sync**, Timer, APC | `handle.c`, `thread.c` *(minus context)*, `process.c` *(minus vm r/w)*, `registry.c` *(minus `load_registry`)*, `inproc_sync.c`, `fsync.c`, `event.c`, `mutex.c`, `semaphore.c`, `timer.c`, `directory.c`, `symlink.c`, `token.c`, `atom.c` | **115** | **93** | **4.916.617 (73,36%)** | Suite wire-protocol Rust (`ntsync` + `fsync` + `server-only`) + differential oracle vs C `wineserver` + `GLIBC <= 2.34` |
| **3B** | I/O, IPC, Memory, Device/D3DKMT, Anti-Cheat Ptrace (`process_vm_readv`/`writev`, thread context), `load_registry` | `fd.c`, `file.c`, `async.c`, `sock.c`, `mapping.c`, `device.c`, `completion.c`, `change.c`, `d3dkmt.c`, `named_pipe.c`, `console.c`, `registry.c::load_registry`, `read/write_process_memory`, `get/set_thread_context` | **80** | **67** | **1.488.995 (22,22%)** | Boot standalone `cmd.exe`, `services.exe`, `winedevice.exe`, `rpcss.exe`, NamedPipe/Socket/IOCP/Mapping/RPM |
| **3C** | GUI/User32 + Wine session shared-memory (`desktop_shm_t`, `queue_shm_t`, `input_shm_t`, `class_shm_t`, `window_shm_t`) + Cutover Permanen | `window.c`, `queue.c`, `hook.c`, `winstation.c`, `class.c`, `user.c`, `clipboard.c` | **105** | **87** | **296.784 (4,43%)** | Tahap 1: 14/14 E2E + WuWa 10m interaktif + uji fallback `PROTON_NO_NTSYNC=1` & `WINEFSYNC=0`. Tahap 2: jadikan default, hapus kode proxy & `files/bin/wineserver` (`-939,2 KiB`) |
| **DEAD** | Zero-hit di semua 14 game + bootstrap | `debugger.c` (7), `mailslot.c` (2), `serial.c` (2), `object.c::allocate_reserve_object` (1) | **12** | **0** | **0 (0,00%)** | Stub eksplisit `STATUS_NOT_IMPLEMENTED` |
| **Total** | | | **312** | **247** | **6.702.396 (100,00%)** | |

---

## 2. Hasil Audit Empiris Opcode (14 Game + `wineboot -u`)

Audit dilakukan secara read-only pada 2026-12-28 terhadap `dist/dolphin-proton-0.3.0` menggunakan `DOLPHIN_PROTON_RUST_WINESERVER=1` + `DOLPHIN_WINESERVER_STATS` (protokol `v932`, `312` opcode). File statistik mentah tersimpan di `/tmp/phase3-opcode-audit/stats/*.json`.

- **Total request:** **`6.702.396`** (`701.956` / `10,47%` saat ini sudah ditangani Rust via engine Registry + LUID; **`0` unknown opcode**)
- **Opcode aktif:** **`247 / 312`**
- **Opcode zero-hit di host CachyOS kernel 7.4 (`/dev/ntsync` aktif):** **`65 / 312`**

### Ringkasan Per Game & Bootstrap

| Target | Total Req | Rust Saat Ini | % Rust | Unique Opcode | Catatan Run Audit |
|---|---:|---:|---:|---:|---|
| `hi3` | 2.290.921 | 39.078 | 1,7% | 182 | PASS 48,3s |
| `genshin` | 1.014.435 | 40.604 | 4,0% | 185 | PASS 48,4s |
| `wuwa` | 857.406 | 63.554 | 7,4% | 210 | 63,6s (WARN `loader_section=6` di baseline `dist/` lama) |
| `pgr` | 469.369 | 53.472 | 11,4% | 205 | PASS 48,4s |
| `arknights` | 423.913 | 48.920 | 11,5% | 194 | PASS 48,4s |
| `endfield` | 385.340 | 91.048 | 23,6% | 220 | PASS 48,5s |
| `nte` | 264.788 | 51.318 | 19,4% | 200 | PASS 48,2s |
| `stella_sora` | 193.728 | 34.265 | 17,7% | 188 | PASS 28,7s (25s cap) |
| `silver_palace` | 160.513 | 51.773 | 32,3% | 198 | PASS 48,5s |
| `gfl2` | 158.283 | 33.784 | 21,3% | 179 | PASS 48,5s |
| `petit_planet` | 139.522 | 40.121 | 28,8% | 188 | PASS 48,7s |
| `aniimo` | 128.655 | 33.096 | 25,7% | 189 | PASS |
| `zzz` | 86.898 | 37.746 | 43,4% | 184 | Berhenti di 14,3s (`rc=5`) setelah `dxvk,swapchain` |
| `bootstrap` (`wineboot -u`) | 82.144 | 54.565 | 66,4% | 153 | Fresh prefix |
| `hsr` | 46.481 | 28.612 | 61,6% | 159 | Berhenti di 8,0s (`rc=3`) setelah `dxvk,swapchain` |

### 12 Opcode Terpanas

1. `select` — `1.361.215` (20,31%) — *Wave 3A*
2. `close_handle` — `1.323.735` (19,75%) — *Wave 3A*
3. `dup_handle` — `760.038` (11,34%) — *Wave 3A*
4. `ioctl` — `314.997` (4,70%) — *Wave 3B*
5. `get_inproc_sync_fd` — `241.724` (3,61%) — *Wave 3A*
6. `enum_key_value` — `192.464` (2,87%) — *Wave 3A (sudah di `registry.rs`)*
7. `set_async_direct_result` — `182.727` (2,73%) — *Wave 3B*
8. `create_semaphore` — `164.026` (2,45%) — *Wave 3A*
9. `get_key_value` — `153.930` (2,30%) — *Wave 3A (sudah di `registry.rs`)*
10. `recv_socket` — `152.105` (2,27%) — *Wave 3B*
11. `get_handle_fd` — `142.250` (2,12%) — *Wave 3B*
12. `get_window_tree` — `126.132` (1,88%) — *Wave 3C*

> [!IMPORTANT]
> **Temuan Kritis Lintas Distro:** `event_op`, `release_mutex`, `release_semaphore`, `query_event`, `query_mutex`, `query_semaphore`, `cancel_timer`, `open_timer`, `get_timer_info`, dan `fsync_free_shm_idx` tercatat **`0` hit** **hanya** karena `/dev/ntsync` aktif di host audit (`get_inproc_sync_fd` = `241.724` hit). Di distro tanpa `/dev/ntsync` (Ubuntu 22.04/24.04 LTS, Debian 12, kernel SteamOS lama), semua opcode itu menjadi jalur panas. **Seluruhnya wajib diimplementasikan penuh di Wave 3A.**

---

## 3. Pendekatan yang Dipertimbangkan (*Approaches*)

| Pendekatan | Deskripsi | Trade-off | Keputusan |
|---|---|---|---|
| **A — Clean `--standalone` di samping proxy lama (3 wave: `3A → 3B → 3C`)** | Bangun modul baru `wineserver-rs/src/standalone/` dengan `ObjectStore` + `HandleTable` + `select()` terpadu; aktif hanya lewat flag `--standalone` / env `DOLPHIN_WINESERVER_STANDALONE=1`. `proxy.rs` tetap utuh hingga cutover di akhir Wave 3C. | Tidak ada jembatan sementara yang dibuang nanti; isolasi regresi 100% selama 3A–3B; game baru bisa boot penuh di Wave 3B/3C. | **DIPILIH** |
| **B — Migrasi bertahap via Strangler Fig proxy per subsistem** | Pindahkan `select()`, `event`, `process`, dsb. satu per satu di dalam `proxy.rs` sambil meneruskan sisanya ke C `wineserver`. | Memaksa jembatan dua tabel handle (*split-brain*) antara Rust dan C `wineserver` untuk `select()`, `dup_handle`, inheritance, dan `Job` — rawan deadlock dan seluruh kode jembatan dibuang saat cutover. | Ditolak |

---

## 4. Goals, Non-Goals, Anti-Goals & Jaminan Lintas Distro/Hardware

### Goals Wave 3A
- Mengimplementasikan fondasi server `dolphin-wineserver --standalone` yang protokol-kompatibel penuh dengan Wine `v932` (`312` opcode).
- Menangani penuh `115` opcode Wave 3A (termasuk opcode fallback sync non-`ntsync` yang 0-hit di CachyOS).
- Menjaga `Cargo.toml` `wineserver-rs` bebas dependensi runtime baru (tetap hanya `libc = "0.2"`).
- Menyatukan kembali engine Registry (`registry.rs`, `2.009` LoC) tanpa duplikasi kode lewat `RegistryCore`.

### Non-Goals Wave 3A
- Tidak mengimplementasikan subsistem Wave 3B (`File`, `Mapping`, `NamedPipe`, `Socket`, `IOCP`, `Device`/`D3DKMT`, `Async`, `Change`, `Console`, `Ptrace`).
- Tidak mengimplementasikan subsistem Wave 3C (`Window`, `Queue`, `Winstation`, `Desktop`, `Class`, `Hook`, `Clipboard`, `User`, Wine SHM session).
- Tidak mengubah default runner (`DOLPHIN_PROTON_RUST_WINESERVER=1` tetap memakai mode proxy kecuali `--standalone` atau `DOLPHIN_WINESERVER_STANDALONE=1` diberikan).
- Tidak menyentuh `files/bin/wineserver`, `scripts/build-wine.sh`, `dist/dolphin-proton-0.3.0`, atau `main`.

### Anti-Goals
- **Jangan** menjadikan `/dev/ntsync` atau `io_uring` syarat keras.
- **Jangan** menambah simbol dinamis `GLIBC > 2.34` (hard version) atau `DT_NEEDED` di luar `{libc.so.6, libgcc_s.so.1}`.
- **Jangan** memasukkan kode spesifik vendor GPU (AMD/NVIDIA/Intel), audio, atau controller ke dalam `wineserver-rs`.

### 4 Jaminan Lintas Distro & Hardware (Wajib Sejak Wave 3A)
1. **3-Tier Sync Fallback Otomatis:**
   - **Tier 1 — `/dev/ntsync` (kernel `6.14+` / patched):** aktif jika `/dev/ntsync` bisa dibuka dan `PROTON_NO_NTSYNC != "1"`. Pada `init_first_thread`, kirim FD device via `SCM_RIGHTS` dengan `reply.inproc_device = pid | 1`.
   - **Tier 2 — `fsync` (`futex_waitv` syscall `449`, kernel `5.16+`):** aktif jika `/dev/ntsync` tidak tersedia/dimatikan, `WINEFSYNC != "0"`, dan probe `syscall(449, 0, 0, 0, 0, 0)` tidak mengembalikan `ENOSYS`/`EPERM`. Pada `init_first_thread`, set `reply.inproc_device = FSYNC_USED_BY_SERVER` (`0x7eadfeef`). Backing store: `/dev/shm/wine-<prefix_ino>-fsync` (`FSYNC_SHM_PAGE_SIZE = 0x10000`, slot 16 byte, indeks `0` dicadangkan, di-unlink saat server keluar). *(Catatan desain: jika `prefix_ino > u32::MAX`, gunakan format `<hi><lo:08x>` persis seperti `fsync.c` agar cocok dengan `ntdll.so`.)*
   - **Tier 3 — Server-side `select()`:** fallback universal pada kernel mana pun, atau saat `PROTON_NO_NTSYNC=1 WINEFSYNC=0`, atau jika `shm_open` gagal (`EACCES`/`ENOSPC`/`EOPNOTSUPP` di container ketat). `reply.inproc_device = 0`.
2. **Event Loop `epoll` Universal:** memakai `epoll_create1(EPOLL_CLOEXEC)` (tanpa wajib `io_uring` agar aman di Flatpak/container/seccomp).
3. **Batas ABI Binary `GLIBC <= 2.34`:** `DT_NEEDED <= {libc.so.6, libgcc_s.so.1}`. Simbol lemah seperti `pidfd_spawnp`/`pidfd_getpid` (`GLIBC_2.39`) hanya boleh hadir jika bertanda `WEAK` (`VER_FLG_WEAK`, diverifikasi via `readelf -V`).
4. **Ketahanan Filesystem & Sandbox:**
   - Menangani `ENOLCK` dan `EACCES` (saat `fcntl(F_GETLK)` gagal) pada lock file dengan fallback keberadaan socket — sama seperti `acquire_lock()` Wine di [request.c](file:///home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton/build/src/wine-cachyos/server/request.c).
   - Direktori `/tmp/.wine-<uid>/server-<dev>-<ino>` tetap mode `0700` dan dicek `uid`/`symlink_metadata`.
   - `SO_PEERCRED` + baca `/proc/<pid>/status` (`PPid:`) untuk asosiasi parent process; jika akses `/proc/<pid>/status` ditolak (`hidepid`/sandbox), fallback aman membuat root process tanpa parent.
   - Hardware neutrality: tidak ada ketergantungan vendor AMD/NVIDIA/Intel (CPU maupun GPU); hanya memakai syscall Linux x86_64 standar.

---

## 5. Arsitektur & Desain Modul (`wineserver-rs`)

### 5.1 CLI & Aktivasi ([main.rs](file:///home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton/wineserver-rs/src/main.rs))
- Tambah flag CLI `--standalone` dan env var `DOLPHIN_WINESERVER_STANDALONE=1`.
- Saat aktif:
  - **Tidak** membutuhkan atau menjalankan binary upstream C `wineserver`.
  - Memegang `SERVER_LOCK_NAME` (`lock`) langsung (bukan `lock.proxy`) dan bind `SERVER_SOCKET_NAME` (`socket`, mode `0600`).
  - Mendukung penuh opsi `-d[n]`, `-f`, `-k[n]`, `-p[n]`, `-w`, `-v`, `-h`, dan `--stats-file`.
  - Daemonization memakai sync pipe persis seperti sekarang agar parent hanya keluar `0` setelah socket siap menerima koneksi.
- Saat **tidak** aktif: perilaku `proxy.rs` 100% tidak berubah.

### 5.2 Upgrade Codegen Protokol ([gen-wineserver-protocol.py](file:///home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton/scripts/gen-wineserver-protocol.py) → [protocol_gen.rs](file:///home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton/wineserver-rs/src/protocol_gen.rs))
- Pertahankan seluruh output lama (`SERVER_PROTOCOL_VERSION = 932`, `REQ_NB_REQUESTS = 312`, `RequestCode`, `REQUEST_NAMES`).
- Perluas parser untuk membaca `build/src/wine-cachyos/include/wine/server_protocol.h` dan men-generate:
  - Struct `#[repr(C)]` untuk **seluruh** `struct <name>_request` dan `struct <name>_reply` (dengan `assert!(size_of::<T>() <= 64)`), plus tipe pendukung: `ObjectAttributes`, `SelectOpcode`, `SelectOp` (wait / signal_and_wait / keyed_event), `ApcType`, `ApcCall`, `ApcResult`, `WakeUpReply` (`cookie: u64, signaled: i32, __pad: i32`), `InprocSyncType`, `StartupInfoData`, `CpuTopologyOverride`, `Luid`, konstanta `FSYNC_SHM_PAGE_SIZE = 0x10000`, `FSYNC_USED_BY_SERVER = 0x7eadfeef`, `TIMEOUT_INFINITE`, `FIRST_USER_HANDLE = 0x0020`, `LAST_USER_HANDLE = 0xffef`.
  - Helper konversi zero-copy berbasis `ptr::copy_nonoverlapping` ke/dari `RawRequest.fixed` / `RawReply.fixed` (`[u8; 64]`), tanpa crate eksternal.
  - Uji layout otomatis (unit test / script yang mengompilasi probe C via `cc` bila `build/src/wine-cachyos/include/wine/server_protocol.h` tersedia) untuk memverifikasi `sizeof` dan `offsetof` setiap struct Wave 3A sama persis dengan compiler C.

### 5.3 Berbagi Engine Registry ([registry.rs](file:///home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton/wineserver-rs/src/registry.rs))
- Refactor tipis agar `RegistryCore` mengekspose API berbasis `KeyId` (tanpa bergantung pada `RUST_KEY_HANDLE_BASE` `0x2000_0000` atau `HashMap` handle internal proxy):
  - `load_prefix_hives(prefix_dir)` (`system.reg`, `user.reg`, `userdef.reg`), `flush_dirty_hives()`, serta `prefix_type()` (`Win64`/`Win32` dari `#arch=` di `system.reg` atau env `WINEARCH=win32` saat fresh prefix — dipakai `init_first_thread` untuk `supported_machines`).
  - `create_key_by_id`, `open_key_by_id`, `delete_key_by_id`, `flush_key_by_id`, `flush_key_done`, `enum_key_by_id`, `set_value_by_id`, `get_value_by_id`, `enum_value_by_id`, `delete_value_by_id`, `rename_key_by_id`, `save_registry_by_id`, `set_notify_by_id`, `query_key_name`, `query_key_sd`, `set_key_sd`, `release_key_handle`, `key_ref_inc`/`key_ref_dec`. *(Catatan: `load_registry` ditunda ke Wave 3B dan mengembalikan `STATUS_NOT_IMPLEMENTED` di Wave 3A karena `server/registry.c` membutuhkan objek `File` / `get_file_unix_fd` yang belum ada di Wave 3A.)*
- `RegistryEngine` lama menjadi wrapper tipis di atas `RegistryCore` sehingga `proxy.rs` tetap identik secara fungsional.
- Di mode standalone, `ObjectKind::Key(KeyId)` langsung disimpan di `HandleTable` terpadu (encoding handle Wine standar `(idx + 1) << 2`), dan `set_registry_notification` langsung men-signal objek `Event` standalone tanpa jembatan proxy.

### 5.4 Pohon Modul `wineserver-rs/src/standalone/`

```text
wineserver-rs/src/standalone/
├── mod.rs         # StandaloneConfig, StandaloneServer, epoll loop, timer heap, signal & shutdown
├── object.rs      # ObjectStore (generational arena), ObjectHeader, ObjectKind, ObjectType table
├── handle.rs      # HandleTable per-proses, pseudo-handles, dup/inherit, security & object info
├── namespace.rs   # Root `\`, standard dirs, `?? -> \GLOBAL??`, symlink loop cap (16)
├── sync.rs        # SyncBackend (Ntsync | Fsync | ServerOnly), Event/KeyedEvent/Mutex/Semaphore/Timer
├── select.rs      # select(), wake_up_reply, wait queue, APC queue & delivery, suspend/resume
├── process.rs     # Process & Job lifecycle, startup_info, env, handle inheritance, teardown
├── thread.rs      # Thread lifecycle, init_first_thread, init_thread, affinity/priority, alert FD
├── token.rs       # Default admin token, SIDs, privileges, LUID allocator, token ops
├── atom.rs        # Global & User atom tables (0xC000..=0xFFFF, MAX_ATOM_LEN=255)
└── dispatch.rs    # Dispatch lengkap 312 opcode -> Wave 3A handlers / STATUS_NOT_IMPLEMENTED + stats
```

#### Kontrak Teknis Antar Modul
- **`mod.rs` (Event Loop & Clock):**
  - `epoll_data.u64` ter-tag: `(kind: u8) << 56 | (gen: u24) << 32 | (slot: u32)` untuk: `LISTENER`, `CLIENT_MSG_FD`, `THREAD_REQ_FD`, `SIGNAL_FD` (`signalfd` untuk `SIGINT`/`SIGTERM`).
  - `BinaryHeap` min-heap timer berbasis `CLOCK_MONOTONIC` (dalam 100ns tick) untuk timeout `select()`, waitable `Timer` periodik, dan grace timer `-p[n]`. Timeout `epoll_wait` dihitung dari selisih deadline terdekat (atau `-1` jika kosong).
  - Konversi `timeout_t` NT (nilai `< 0` relatif 100ns, nilai `>= 0` absolut sejak 1601 UTC `TICKS_1601_TO_1970`, `TIMEOUT_INFINITE = i64::MAX`) mengikuti semantik `server/request.c`.
  - Buffer baca/tulis fixed-size (`64 B`) dialokasikan ulang di struct `StandaloneServer` (*zero heap alloc* pada hot-path tanpa vararg).
- **`object.rs` & `handle.rs`:**
  - `ObjectStore`: arena generational (`Vec<Option<ObjectSlot>>` + freelist) agar pointer internal bebas `Rc<RefCell<_>>` / lifetime rumit dan `O(1)` lookup tanpa hash.
  - `HandleTable`: encoding Wine exact `handle = ((idx + 1) << 2) as u32`. Pseudo-handle dikenali langsung: `0xFFFF_FFFF` (current process), `0xFFFF_FFFE` (current thread), `0xFFFF_FFFC` (current process token), `0xFFFF_FFFB` (current thread token), `0xFFFF_FFFA` (current effective token). Flag handle: `OBJ_INHERIT` (`0x2`), `HANDLE_FLAG_PROTECT_FROM_CLOSE` (diperiksa via `set_handle_info` dan saat `close_handle`).
  - `ObjectKind` Wave 3A: `Directory`, `Symlink`, `Event`, `KeyedEvent`, `Mutex`, `Semaphore`, `Timer`, `Process`, `Thread`, `Job`, `Token`, `Key(KeyId)`, `StartupInfo`. *(Dirancang modular agar varian Wave 3B/3C seperti `File`, `Mapping`, `Socket`, `Window`, `Queue`, dll. tinggal ditambahkan tanpa merombak `ObjectStore`/`HandleTable`.)*
- **`namespace.rs` (persis `server/directory.c` Wine C `v932`):**
  - Root `\` diinisialisasi permanen mengikuti `init_directories()` + `create_session(0/1)` Wine C: `\??` (directory langsung, **bukan** `\GLOBAL??`), `\DosDevices` → `\??`, `\??\GLOBALROOT` → `\`, `\??\Global` → `\??`, `\BaseNamedObjects` (`Global`, `Local`, `Session`), `\Sessions\0`, `\Sessions\1`, `\Sessions\BNOLINKS`, `\Sessions\1\BaseNamedObjects`, `\Windows\WindowStations`, `\Sessions\1\Windows\WindowStations`, `\Driver`, `\Device`, `\NLS`, `\KernelObjects` (event `LowMemoryCondition`..`HighNonPagedPoolCondition` + keyed event `CritSecOutOfMemoryEvent`), dan `\ObjectTypes` (22 tipe objek Wine C). *(Tidak membuat `\GLOBAL??` maupun `\RPC Control`.)*
  - **`\REGISTRY` dimiliki sepenuhnya oleh `RegistryCore`** sebagai objek `Key` yang ditautkan langsung di bawah `\` (sama seperti `server/registry.c:1935`), **bukan** objek `Directory` di `namespace.rs`.
  - Pencarian case-insensitive UTF-16 jika `OBJ_CASE_INSENSITIVE` di-set; traversal symlink dibatasi maksimal `16` hop (`STATUS_OBJECT_NAME_NOT_FOUND` / `STATUS_INVALID_PARAMETER` bila melingkar).
  - *Catatan:* objek `Device` (`NamedPipe`, `MailSlot`, `ConDrv`, `Null`, `Afd`) dan mapping sesi (`NlsSectionLANG_INTL`, `__wine_user_shared_data`, `__wine_session`) ditambahkan di Wave 3B/3C.
- **`sync.rs` (3-Tier Coherent State — sesuai kontrak Wine C `v932`):**
  - Setiap objek waitable (`Event`, `KeyedEvent`, `Mutex`, `Semaphore`, `Timer`, `Process`, `Thread`, `Job`) menyimpan:
    - state server-side (`signaled`, `count`/`max`, `owner_tid`, `recursive_count`, `abandoned`, dll.) + antrean waiter `select()`.
    - handle opsional `InprocSync` (`Ntsync(OwnedFd)` atau `Fsync(u32 /* shm_idx */)`) bila tier 1/2 aktif.
  - Aturan koherensi *(keputusan desainer — mengikuti kontrak C `wineserver`)*:
    - Pada Tier 1 (`ntsync`) & Tier 2 (`fsync`), client memanggil operasi `Event`/`Mutex`/`Semaphore` langsung di in-proc FD/SHM lewat `get_inproc_sync_fd` + `get_inproc_alert_fd` (+ `fsync_free_shm_idx`). Opcode server-side `event_op`, `release_mutex`, `release_semaphore`, `query_event`, `query_mutex`, `query_semaphore` hanya aktif penuh pada **Tier 3 (`ServerOnly`)**; bila dipanggil di Tier 1/2, server mengembalikan `STATUS_NOT_IMPLEMENTED` (bukan `assert`/`SIGABRT` seperti C `wineserver`).
    - Untuk objek hybrid milik server (`Timer`, `Process`, `Thread`, `Job`, dan `alert_fd` thread), setiap transisi state server langsung memanggil `signal_inproc_sync` / `reset_inproc_sync` sehingga wait in-proc client tetap akurat.
  - Saat thread berhenti (request pipe EOF atau `terminate_thread`): jalankan `abandon_owned_mutexes(tid)` untuk server-side mutexes **dan** `NTSYNC_IOC_MUTEX_KILL` (tier 1) / `fsync_abandon_mutex` (tier 2).
  - Khusus `fsync`: saat proses keluar, bersihkan seluruh `fsync_shm_idx` yang dipegang proses tersebut (`fsync_cleanup_process_shm_indices`), dan sediakan `fsync_free_shm_idx` untuk pembebasan eksplisit dari client.
- **`select.rs` (Wait & Dual-Queue APC):**
  - Mendukung `SELECT_WAIT`, `SELECT_WAIT_ALL`, `SELECT_SIGNAL_AND_WAIT`, `SELECT_KEYED_EVENT_WAIT`, `SELECT_KEYED_EVENT_RELEASE`, `SELECT_ALERTABLE`, `SELECT_INTERRUPTIBLE`, flag timeout relatif/absolut, `cookie` wake pipe (`WakeUpReply { cookie, signaled, __pad }`), dan commit hasil `prev_apc`.
  - Dual-queue APC persis `server/thread.c` *(keputusan desainer)*:
    - `user_apc` queue (`APC_USER`): tidak mengalokasikan `apc_handle` dan tidak mengisi `get_apc_result` (sesuai `union apc_result` Wine C).
    - `system_apc` queue (process-targeted system APC seperti `APC_VIRTUAL_ALLOC`, `APC_MAP_VIEW`, `APC_CREATE_THREAD`, `APC_DUP_HANDLE`, dll.): mengalokasikan objek waitable `ThreadApc` (`reply->handle`), mengirim `ApcCall` lewat `select()`, menerima hasil melalui `select(prev_apc, ...)`, dan mengekspos hasilnya di `get_apc_result` — sehingga `get_apc_result` (`400` hit di audit 8 game) benar-benar dapat diuji di Wave 3A. `reserve_handle != 0` mengembalikan `STATUS_INVALID_HANDLE` karena `allocate_reserve_object` berstatus `DEAD`.
  - `suspend_thread` / `resume_thread`: kelola `suspend_count`, batalkan wait interruptible bila perlu untuk suspend, serta expose status `reply.count` (previous suspend count).
  - `Timer`: `create_timer`, `open_timer`, `set_timer` (due time, period, optional APC `func`/`arg`), `cancel_timer`, `get_timer_info`.
- **`process.rs` & `thread.rs`:**
  - `accept()` pada master socket: buat `Process` + `Thread` awal + Unix pipe pair `req_r`/`req_w`; kirim `req_w` via `SCM_RIGHTS` bersama payload `SERVER_PROTOCOL_VERSION` (u32) di `msg_fd` (memakai protokol koneksi `ntdll/unix/server.c`).
  - `init_first_thread`: terima `reply_fd` dan `wait_fd` dari antrean FD `msg_fd`, simpan `unix_pid`/`unix_tid`/`cpu_override`, jawab `pid`, `tid`, `session_id = 1`, `info_size`, `server_start`, `supported_machines` yang diturunkan dari `RegistryCore::prefix_type()` (`Win64` → `[IMAGE_FILE_MACHINE_AMD64 (0x8664), IMAGE_FILE_MACHINE_I386 (0x014c)]`, `Win32` → `[IMAGE_FILE_MACHINE_I386 (0x014c)]`, menghormati `WINEARCH=win32` pada fresh prefix), dan `inproc_device` (sesuai tier sync).
  - `new_process` / `get_new_process_info` / `get_startup_info` / `init_process_done`: dukung `socket_fd` client (dikirim via `SCM_RIGHTS`), pewarisan handle `OBJ_INHERIT`, buffer `startup_info` + `env`, objek `StartupInfo` (waitable sampai `init_process_done` dipanggil), dan `info` handle.
  - `Job`: `create_job`, `open_job`, `assign_job`, `process_in_job`, `set_job_limits`, `set_job_completion_port` *(keputusan desainer: `req->port == 0` → `STATUS_SUCCESS`; `req->port != 0` memvalidasi handle ada di `HandleTable` lalu mengembalikan `STATUS_OBJECT_TYPE_MISMATCH` sesuai kontrak Wine C karena objek `IoCompletion` baru masuk di Wave 3B)*, `get_job_info`, `terminate_job`.
  - Shutdown bersih: saat request pipe EOF pada thread terakhir suatu proses, tutup semua handle proses, lepaskan dari job, signal objek `Process`; jika tidak ada lagi proses non-sistem tersisa dan timer persistensi `-p[n]` habis (atau `-k` / `SIGTERM`), flush hive registry dirty, tulis JSON `--stats-file`, unlink `socket` (hanya bila `inode` masih milik listener ini) dan SHM `fsync` (bila ada), lalu exit `0`.
- **`token.rs`:**
  - Default admin token dengan user SID standar Wine (`S-1-5-21-...-1000`), group Administrators (`S-1-5-32-544`), Everyone (`S-1-1-0`), Authenticated Users (`S-1-5-11`), High Mandatory Integrity (`S-1-16-12288`), privilege set standar, serta monotonic LUID allocator.
  - *Model keamanan Wave 3A (keputusan desainer):* `get_security_object`/`set_security_object` menyimpan & mengembalikan bytes Security Descriptor nyata per objek (default SD kompatibel Wine C seperti `registry.rs`), pembukaan/duplikasi handle normal di Wave 3A bersifat permisif (selaras perilaku `registry.rs` saat ini, tanpa memblokir game/bootstrap), sedangkan opcode eksplisit `access_check` dan `check_token_privileges` mengevaluasi SID/DACL/ACE/generic-mapping/privilege nyata. Enforcing ketat `check_object_access()` di jalur hot-path open/dup dapat diperketat pada tahap hardening pasca-3C bila diperlukan.
  - Implementasi semua 15 opcode `token.c` (termasuk `create_token`, `check_token_privileges`, `access_check` yang 0-hit di audit agar aman bila dipanggil tool/anti-cheat).
- **`atom.rs`:**
  - Dua tabel atom (Global & User): integer atoms (`0x0001..=0xBFFF`) langsung dipetakan tanpa alokasi, string atoms (`0xC000..=0xFFFF`) case-insensitive UTF-16, refcounted, `MAX_ATOM_LEN = 255`.
- **`dispatch.rs`:**
  - `match RequestCode` menyeluruh untuk 312 opcode: `115` handler Wave 3A (`stats.record_rust`), sisanya `STATUS_NOT_IMPLEMENTED` (dengan logging debug jika `-d > 0`).

---

## 6. Pemetaan Lengkap 312 Opcode

### Wave 3A — Diimplementasikan Penuh di Spec Ini (`115` opcode)

| Subsistem | Jumlah | Daftar Opcode (persis `protocol_gen.rs`) |
|---|---:|---|
| **Handle & Object Info** (`handle.c`) | 10 | `close_handle`, `set_handle_info`, `dup_handle`, `compare_objects`, `set_object_permanence`, `set_security_object`, `get_security_object`, `get_system_handles`, `get_object_info`, `get_object_name` |
| **Namespace** (`directory.c`, `symlink.c`) | 8 | `create_directory`, `open_directory`, `get_directory_entries`, `get_object_type`, `get_object_types`, `create_symlink`, `open_symlink`, `query_symlink` |
| **Sync & Timer** (`event.c`, `mutex.c`, `semaphore.c`, `timer.c`, `inproc_sync.c`, `fsync.c`) | 22 | `create_event`, `event_op`*, `query_event`*, `open_event`, `create_keyed_event`, `open_keyed_event`*, `create_mutex`, `release_mutex`*, `open_mutex`, `query_mutex`*, `create_semaphore`, `release_semaphore`*, `query_semaphore`*, `open_semaphore`, `create_timer`, `open_timer`*, `set_timer`, `cancel_timer`*, `get_timer_info`*, `get_inproc_sync_fd`, `get_inproc_alert_fd`, `fsync_free_shm_idx`* |
| **Thread, Select & APC** (`thread.c` minus context) | 14 | `new_thread`, `init_first_thread`, `init_thread`, `terminate_thread`, `get_thread_info`, `get_thread_times`, `set_thread_info`, `suspend_thread`, `resume_thread`, `queue_apc`, `get_apc_result`, `open_thread`, `select`, `get_next_thread`* *(`get_inproc_alert_fd` sudah dihitung di baris Sync)* |
| **Process & Job** (`process.c` minus vm r/w) | 26 | `new_process`, `get_new_process_info`, `get_startup_info`, `init_process_done`, `terminate_process`, `get_process_info`, `get_process_debug_info`, `get_process_image_name`, `get_process_vm_counters`, `set_process_info`, `open_process`, `list_processes`, `get_process_idle_event`, `make_process_system`, `grant_process_admin_token`, `create_job`, `open_job`, `assign_job`, `process_in_job`, `set_job_limits`, `set_job_completion_port`, `get_job_info`*, `terminate_job`, `suspend_process`*, `resume_process`*, `get_next_process`* |
| **Registry** (`registry.c` via `RegistryCore`, minus `load_registry`) | 14 | `create_key`, `open_key`, `delete_key`, `flush_key`, `flush_key_done`, `enum_key`, `set_key_value`, `get_key_value`, `enum_key_value`, `delete_key_value`, `unload_registry`*, `save_registry`*, `set_registry_notification`, `rename_key`* |
| **Token & LUID** (`token.c`) | 15 | `create_token`*, `open_token`, `adjust_token_privileges`, `get_token_privileges`, `check_token_privileges`*, `duplicate_token`, `filter_token`, `access_check`*, `get_token_sid`, `get_token_groups`, `get_token_default_dacl`, `set_token_default_dacl`, `allocate_locally_unique_id`, `get_token_info`, `create_linked_token` |
| **Atom** (`atom.c`) | 6 | `add_atom`, `delete_atom`, `find_atom`, `get_atom_information`, `add_user_atom`, `get_user_atom_name` |

*(Total unik = `10 + 8 + 22 + 14 + 26 + 14 + 15 + 6 = 115`; tanda `*` menandai opcode `0-hit` pada audit CachyOS/ntsync yang tetap diimplementasikan untuk kompatibilitas lintas distro/edge-case.)*

### Ditunda ke Wave 3B (`80` opcode)
- `async.c` (4): `cancel_sync`, `cancel_async`, `get_async_result`, `set_async_direct_result`
- `change.c` (3): `get_directory_cache_entry`, `read_directory_changes`, `read_change`
- `completion.c` (6): `create_completion`, `open_completion`, `add_completion`, `remove_completion`, `get_thread_completion`, `query_completion`
- `console.c` (1): `get_next_console_request`
- `d3dkmt.c` (8): `d3dkmt_object_create`, `d3dkmt_object_update`, `d3dkmt_object_query`, `d3dkmt_object_open`, `d3dkmt_share_objects`, `d3dkmt_object_open_name`, `d3dkmt_mutex_acquire`, `d3dkmt_mutex_release`
- `device.c` (10): `set_irp_result`, `create_device_manager`, `create_device`, `delete_device`, `get_next_device_request`, `get_kernel_object_ptr`, `set_kernel_object_ptr`, `grab_kernel_object`, `release_kernel_object`, `get_kernel_object_handle`
- `fd.c` (16): `open_file_object`, `get_handle_unix_name`, `get_handle_fd`, `flush`, `get_file_info`, `get_volume_info`, `register_async`, `read`, `write`, `ioctl`, `set_completion_info`, `add_fd_completion`, `set_fd_completion_mode`, `set_fd_disp_info`, `set_fd_name_info`, `set_fd_eof_info`
- `file.c` (4): `create_file`, `alloc_file_handle`, `lock_file`, `unlock_file`
- `mapping.c` (13): `create_mapping`, `open_mapping`, `get_mapping_info`, `get_image_map_address`, `map_view`, `map_image_view`, `map_builtin_view`, `get_image_view_info`, `unmap_view`, `get_mapping_committed_range`, `add_mapping_committed_range`, `is_same_mapping`, `get_mapping_filename`
- `named_pipe.c` (3): `create_named_pipe`, `set_named_pipe_info`, `query_directory_file`
- `registry.c` file-backed (1): `load_registry` *(0-hit di audit; butuh objek `File` / `get_file_unix_fd`)*
- `process.c` ptrace (2): `read_process_memory`, `write_process_memory`
- `sock.c` (7): `recv_socket`, `send_socket`, `socket_get_events`, `socket_send_icmp_id`, `socket_get_icmp_id`, `get_tcp_connections`, `get_udp_endpoints`
- `thread.c` ptrace (2): `get_thread_context`, `set_thread_context`

### Ditunda ke Wave 3C (`105` opcode)
- `class.c` (4): `create_class`, `destroy_class`, `set_class_info`, `get_class_info`
- `clipboard.c` (12): `open_clipboard`, `close_clipboard`, `empty_clipboard`, `set_clipboard_data`, `get_clipboard_data`, `get_clipboard_formats`, `enum_clipboard_formats`, `release_clipboard`, `get_clipboard_info`, `set_clipboard_viewer`, `add_clipboard_listener`, `remove_clipboard_listener`
- `hook.c` (5): `set_hook`, `remove_hook`, `start_hook_chain`, `finish_hook_chain`, `get_hook_info`
- `queue.c` (34): `get_msg_queue_handle`, `get_msg_queue`, `set_queue_fd`, `set_queue_mask`, `get_queue_status`, `send_message`, `post_quit_message`, `send_hardware_message`, `track_mouse_from_pointer`, `get_message`, `reply_message`, `accept_hardware_message`, `get_message_reply`, `set_win_timer`, `kill_win_timer`, `is_window_hung`, `register_hotkey`, `unregister_hotkey`, `attach_thread_input`, `get_thread_input`, `set_user_input_time`, `get_key_state`, `set_key_state`, `set_foreground_window`, `set_focus_window`, `set_active_window`, `set_capture_window`, `set_caret_window`, `set_caret_info`, `set_cursor`, `get_cursor_history`, `get_rawinput_buffer`, `update_rawinput_devices`, `set_keyboard_repeat`
- `user.c` (2): `alloc_user_handle`, `free_user_handle`
- `window.c` (31): `create_window`, `destroy_window`, `get_desktop_window`, `set_window_owner`, `get_window_info`, `init_window_info`, `set_window_info`, `set_parent`, `get_window_parents`, `get_window_list`, `get_class_windows`, `get_window_children_from_point`, `get_window_tree`, `set_window_pos`, `get_window_rectangles`, `get_window_text`, `set_window_text`, `get_windows_offset`, `get_visible_region`, `get_window_region`, `set_window_region`, `get_update_region`, `update_window_zorder`, `redraw_window`, `set_window_property`, `remove_window_property`, `get_window_property`, `get_window_properties`, `set_desktop_shell_windows`, `get_window_layered_info`, `set_window_layered_info`
- `winstation.c` (17): `create_winstation`, `open_winstation`, `close_winstation`, `set_winstation_monitors`, `get_process_winstation`, `set_process_winstation`, `enum_winstation`, `create_desktop`, `open_desktop`, `open_input_desktop`, `set_input_desktop`, `close_desktop`, `get_thread_desktop`, `get_thread_layout`, `set_thread_layout`, `set_thread_desktop`, `set_user_object_info`

### DEAD / Zero-Hit (`12` opcode → `STATUS_NOT_IMPLEMENTED`)
- `debugger.c` (7): `create_debug_obj`, `wait_debug_event`, `queue_exception_event`, `get_exception_status`, `continue_debug_event`, `debug_process`, `set_debug_obj_info`
- `mailslot.c` (2): `create_mailslot`, `set_mailslot_info`
- `object.c` (1): `allocate_reserve_object`
- `serial.c` (2): `get_serial_info`, `set_serial_info`

---

## 7. Strategi Verifikasi (Gate Wave 3A)

> [!NOTE]
> Boot penuh `wine cmd.exe` baru dimungkinkan di **Wave 3B** karena `ntdll.so` langsung memanggil `create_file` + `create_mapping` + `map_image_view` untuk memetakan `kernel32.dll` tepat setelah `init_first_thread`. Karena itu, gate Wave 3A dirancang secara penuh melalui protokol wire asli Wine `v932` dan differential oracle melawan C `wineserver`.

1. **Verifikasi Layout ABI Protokol:**
   - `python3 scripts/gen-wineserver-protocol.py --check` lulus.
   - Uji `sizeof`/`offsetof` otomatis terhadap `build/src/wine-cachyos/include/wine/server_protocol.h` (dikompilasi via `cc`) memastikan seluruh struct Wave 3A cocok byte-per-byte.
2. **Suite Integrasi Wire-Protocol (`cargo test -p wineserver-rs`):**
   - Client uji Rust asli terhubung ke `dolphin-wineserver --standalone` via Unix socket `server-<dev>-<ino>/socket` + `SCM_RIGHTS` + request/reply/wait pipes.
   - Uji wajib:
     - Handshake `init_first_thread`, `new_process` + handle inheritance, `new_thread` + `init_thread`, exit bersih, dan abandonment mutex saat thread EOF.
     - **Semua 3 Tier Sync:** default (`/dev/ntsync`), `PROTON_NO_NTSYNC=1` (`fsync` shm + `futex_waitv`), dan `PROTON_NO_NTSYNC=1 WINEFSYNC=0` (server-side `select()`): `WAIT_ANY`, `WAIT_ALL`, `SIGNAL_AND_WAIT`, `KeyedEvent`, relative & absolute timeout, `Timer` periodik + APC, `queue_apc`/`get_apc_result`, `suspend_thread`/`resume_thread`.
     - Unified `HandleTable` (`dup_handle` lintas proses, `set_handle_info` protect-close, `compare_objects`, `get_system_handles`, `get/set_security_object`), `Namespace` (`Directory`, `Symlink`, cap loop `16`), `Atom`, `Token`, `Job`, serta `RegistryCore` persistensi + `set_registry_notification` membangunkan objek `Event` standalone.
3. **Differential Oracle Test vs C `wineserver`:**
   - Jalankan urutan request protokol `v932` yang identik terhadap `dolphin-wineserver --standalone` **dan** `dist/dolphin-proton-0.3.0/files/bin/wineserver` pada prefix temporer terpisah; pastikan `NTSTATUS` dan semantik reply (encoding handle, sync signaling, directory/symlink traversal & `\REGISTRY`, atom IDs, registry round-trip, token SIDs, `supported_machines` Win64/Win32, dual-queue system APC + `get_apc_result`, `set_job_completion_port` error) sama persis.
   - *Catatan sync oracle:* opcode server-side `event_op`, `release_mutex`, `release_semaphore`, `query_event`, `query_mutex`, `query_semaphore` diuji melawan C `wineserver` **khusus pada Tier 3 (`PROTON_NO_NTSYNC=1 WINEFSYNC=0`)** agar C `wineserver` tidak memicu `assert()`/`SIGABRT` in-proc sync; Tier 1 (`ntsync`) & Tier 2 (`fsync`) membandingkan `get_inproc_sync_fd`, `get_inproc_alert_fd`, dan signaling hybrid server objects.
4. **Kualitas Workspace, ABI Lintas Distro & Regresi Proxy:**
   - `cargo test --workspace` dan `cargo clippy --workspace --all-targets -- -D warnings` (`0` warnings).
   - `readelf -d target/release/dolphin-wineserver` (`DT_NEEDED <= {libc.so.6, libgcc_s.so.1}`).
   - `readelf -V target/release/dolphin-wineserver` (hard symbol version `GLIBC <= 2.34`; simbol `GLIBC_2.39` hanya `WEAK`).
   - 1–2 game uji cepat lewat `scripts/e2e-games-test.py` dengan `DOLPHIN_PROTON_RUST_WINESERVER=1` (mode proxy default) untuk memastikan perubahan refactor `RegistryCore` tidak menimbulkan regresi di jalur proxy.

---

## 8. Hal yang Diserahkan ke Implementer (*What's Left to the Builder*)

Selama seluruh format wire `v932`, kode `NTSTATUS`, jaminan 3-tier sync, zero-alloc fixed-size hot-path, dan batas ABI `GLIBC <= 2.34` dipatuhi, implementer bebas memilih:
- Struktur data internal per modul (`HashMap` vs `BTreeMap` vs `Vec` terurut untuk `directory`, `atom`, dan `key`).
- Strategi pertumbuhan slab/arena dan kapasitas awal `ObjectStore`/`HandleTable`.
- Helper harness dan pengorganisasian file test integrasi/oracle di `wineserver-rs/tests/`.
- Detail format log debug ketika `-d[n]` diaktifkan.
