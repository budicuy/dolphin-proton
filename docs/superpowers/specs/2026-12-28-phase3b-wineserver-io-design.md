# Desain Fase 3 — Wave 3B: `dolphin-wineserver --standalone` I/O, IPC, Memory, Device/D3DKMT & Anti-Cheat Ptrace

- **Tanggal:** 2026-12-28
- **Status:** Draft untuk review & persetujuan user (belum ada implementasi)
- **Target Branch / Worktree:** `exp/phase3b-wineserver-io` (dari `feat/deep-trim-size-optimization` @ `6ec1f23`)
- **Acuan Roadmap:** [TODO.md](file:///home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton/TODO.md) (Fase 3 — Buang C `wineserver` 100% Permanen) & [Wave 3A Spec](file:///home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton/docs/superpowers/specs/2026-12-28-phase3a-wineserver-core-design.md)
- **Cakupan:** **Wave 3B** dari 3 wave (`3A → 3B → 3C`) — **`80` opcode (`67` aktif, `1.488.995` req = `22,22%` trafik live)**, sehingga total cakupan kumulatif `3A + 3B` mencapai **`195 / 312` opcode (`6.405.612` req = `95,58%` trafik live)**

---

## 1. Tujuan & Konteks (*Intent & Why*)

Wave 3A (`6ec1f23`) telah menyelesaikan fondasi NT kernel `dolphin-wineserver --standalone` (`115` opcode, `73,36%` trafik live): codegen protokol `v932`, event loop `epoll`, `ObjectStore` + `HandleTable`, `Namespace`, `RegistryCore`, 3-Tier Sync (`/dev/ntsync` → `fsync` `futex_waitv` → `ServerOnly`), `Select`/APC, `Token`/`Atom`, serta `Process`/`Thread`/`Job`.

Wave 3B melengkapi seluruh lapisan **I/O, IPC, virtual memory/PE mapping, device/IRP/D3DKMT broker, console, file-backed registry load, dan anti-cheat memory/context ptrace** (`80` opcode, `22,22%` trafik live, acuan `19.945` baris C di `build/src/wine-cachyos/server/`).

Setelah Wave 3B selesai, `dolphin-wineserver --standalone` mampu:
1. Menjalankan proses PE Windows non-GUI secara nyata (`winepath.exe`, `reg.exe`, `services.exe`, `rpcss.exe`, `winedevice.exe`, serta jalur CUI `cmd.exe` non-GUI) tanpa bantuan C `wineserver`.
2. Mengelola seluruh objek kernel startup Wine yang dibutuhkan `ntdll.so` saat boot proses PE: `\Device\{NamedPipe, MailSlot, ConDrv, Null, Afd}`, symlink `\??\{NUL, PIPE, MAILSLOT, CON, CONIN$, CONOUT$}`, mapping `\NLS\NlsSectionLANG_INTL`, `\KernelObjects\__wine_user_shared_data` (`KUSER_SHARED_DATA` live clock/tick), dan arena mapping `\KernelObjects\__wine_session` (siap dipakai ulang langsung oleh GUI SHM di Wave 3C).
3. Menyediakan seluruh jalur I/O panas game & anti-cheat (`ioctl` 314.997, `set_async_direct_result` 182.727, `recv_socket` 152.105, `get_handle_fd` 142.250, `create_file` 88.573, `get_async_result` 87.599, `open_file_object` 74.278, `add_fd_completion` 68.284, `get_mapping_info` 49.954, `open_mapping` 37.434, `send_socket` 36.295, `create_mapping` 31.657, `get_thread_context` 15.279, `read_process_memory` 11.832, `d3dkmt_mutex_acquire`/`release` 4.177) dengan overhead minimal dan tanpa kode vendor hardware.

---

## 2. Profil Empiris 80 Opcode Wave 3B

Sumber: audit live 14 game aktif + `wineboot -u` (`/tmp/phase3-opcode-audit/stats/*.json`, total `6.702.396` request).

| Modul Wine C (`server/*.c`) | LoC C | Opcode | Aktif | Total Req Audit | Opcode Tercakup |
|---|---:|---:|---:|---:|---|
| `fd.c` | 3.353 | 16 | 15 | 637.622 | `open_file_object`, `get_handle_unix_name`, `get_handle_fd`, `flush`, `get_file_info`, `get_volume_info`, `register_async`, `read`, `write`, `ioctl`, `set_completion_info`, `add_fd_completion`, `set_fd_completion_mode`, `set_fd_disp_info`, `set_fd_name_info`, `set_fd_eof_info` |
| `async.c` | 1.032 | 4 | 4 | 270.355 | `cancel_sync`, `cancel_async`, `get_async_result`, `set_async_direct_result` |
| `sock.c` | 4.759 | 7 | 5 | 199.978 | `recv_socket`, `send_socket`, `socket_get_events`, `socket_send_icmp_id`, `socket_get_icmp_id`, `get_tcp_connections`, `get_udp_endpoints` |
| `mapping.c` | 1.844 | 13 | 9 | 184.854 | `create_mapping`, `open_mapping`, `get_mapping_info`, `get_image_map_address`, `map_view`, `map_image_view`, `map_builtin_view`, `get_image_view_info`, `unmap_view`, `get_mapping_committed_range`, `add_mapping_committed_range`, `is_same_mapping`, `get_mapping_filename` |
| `file.c` | 913 | 4 | 4 | 102.179 | `create_file`, `alloc_file_handle`, `lock_file`, `unlock_file` |
| `device.c` | 1.171 | 10 | 9 | 27.615 | `set_irp_result`, `create_device_manager`, `create_device`, `delete_device`, `get_next_device_request`, `get_kernel_object_ptr`, `set_kernel_object_ptr`, `grab_kernel_object`, `release_kernel_object`, `get_kernel_object_handle` |
| `ptrace.c` (`process.c`/`thread.c`) | 858 | 4 | 4 | 27.473 | `read_process_memory`, `write_process_memory`, `get_thread_context`, `set_thread_context` |
| `completion.c` | 456 | 6 | 4 | 23.353 | `create_completion`, `open_completion`, `add_completion`, `remove_completion`, `get_thread_completion`, `query_completion` |
| `change.c` | 1.261 | 3 | 3 | 10.262 | `get_directory_cache_entry`, `read_directory_changes`, `read_change` |
| `d3dkmt.c` | 795 | 8 | 7 | 4.282 | `d3dkmt_object_create`, `d3dkmt_object_update`, `d3dkmt_object_query`, `d3dkmt_object_open`, `d3dkmt_share_objects`, `d3dkmt_object_open_name`, `d3dkmt_mutex_acquire`, `d3dkmt_mutex_release` |
| `named_pipe.c` | 1.805 | 3 | 2 | 963 | `create_named_pipe`, `set_named_pipe_info`, `query_directory_file` |
| `console.c` | 1.698 | 1 | 1 | 59 | `get_next_console_request` |
| `registry.c` (file-backed) | — | 1 | 0 | 0 | `load_registry` |
| **Total Wave 3B** | **19.945** | **80** | **67** | **1.488.995** | **13 opcode 0-hit tetap diimplementasikan penuh** |

> [!NOTE]
> `13` opcode yang tercatat `0-hit` di sampel audit 14 game (`register_async`, `map_builtin_view`, `get_image_view_info`, `get_mapping_committed_range`, `add_mapping_committed_range`, `get_tcp_connections`, `get_udp_endpoints`, `query_directory_file`, `open_completion`, `query_completion`, `delete_device`, `d3dkmt_object_open_name`, `load_registry`) **tetap diimplementasikan penuh** agar game baru, tool Windows (`netstat`, `reg load`), dan driver kernel (`winedevice.exe`) berjalan stabil lintas konfigurasi.

---

## 3. Pendekatan yang Dipertimbangkan (*Approaches*)

User telah memilih **Opsi A (Single Full Wave 3B)** sebelum penyusunan dokumen ini.

| Pendekatan | Deskripsi | Trade-off | Keputusan |
|---|---|---|---|
| **Opsi A — Single Full Wave 3B (80 opcode sekaligus, terstruktur per sub-modul)** | Membangun seluruh 12 modul I/O, IPC, Memory, Device/D3DKMT, Console, Ptrace, dan `load_registry` dalam satu branch worktree `exp/phase3b-wineserver-io`, dieksekusi bertahap lewat task berurutan dengan per-task review & gate boot PE standalone di akhir. | Satu siklus review/merge, langsung membuka pintu penuh ke Wave 3C (GUI + Cutover); butuh disiplin arsitektur `FdCore` + `AsyncEngine` + `Epoll` yang bersih sejak task pertama agar modul-modul berikutnya tidak saling bertabrakan. | **DIPILIH (Pilihan User)** |
| **Opsi B — Pecah 3B menjadi 3B-1 (FS/Mapping/Async/IOCP) dan 3B-2 (Socket/Pipe/Device/D3DKMT/Ptrace)** | Membagi Wave 3B menjadi dua siklus spec → plan → merge. | Mengurangi ukuran satu PR, tetapi `services.exe`/`rpcss.exe`/`winedevice.exe` butuh keduanya sekaligus (File+Mapping+NamedPipe+Socket+IOCP+Device) sehingga gate boot PE standalone baru bisa dijalankan di 3B-2 dan menambah overhead dua kali merge. | Ditolak |

---

## 4. Goals, Non-Goals, Anti-Goals & Constraints

### Goals Wave 3B
- Mengimplementasikan seluruh **`80` opcode Wave 3B** di `wineserver-rs/src/standalone/` secara protokol-kompatibel penuh dengan Wine `v932` (tidak ada stub `STATUS_NOT_IMPLEMENTED` untuk ke-80 opcode tersebut).
- Mengintegrasikan objek `Fd`, `Async`, `IoCompletion`, `Mapping`, `MemoryView`, dan `Startup` dengan subsistem Wave 3A (`ObjectStore`, `HandleTable`, `Namespace`, `SyncEngine` 3-Tier, `SelectEngine`, `Process`/`Thread`/`Job`, `RegistryCore`, `Epoll` main loop).
- Menambahkan verifikasi ABI C header (`protocol_abi.rs`) untuk seluruh struct protokol Wave 3B termasuk `IrpParams` (yang sengaja ditunda dari Wave 3A), `PeImageInfo`, `AsyncData`, `D3dkmt*`, `ContextData`, `MemoryView`/`Mapping`, dan `TcpConnection`/`UdpEndpoint`.
- Memastikan proses PE Wine non-GUI nyata (`winepath.exe`, `reg.exe`, `services.exe`, `rpcss.exe`, `winedevice.exe`) dapat boot dan berjalan mulus 100% di atas `dolphin-wineserver --standalone`.
- Membereskan 4 temuan kecil yang ditunda dari Wave 3A di file yang memang disentuh Wave 3B (lihat Bagian 6.13).

### Non-Goals Wave 3B
- Tidak mengimplementasikan `105` opcode GUI/User32 Wave 3C (`window.c`, `queue.c`, `hook.c`, `winstation.c`, `class.c`, `user.c`, `clipboard.c`) — semuanya tetap `STATUS_NOT_IMPLEMENTED` hingga Wave 3C.
- Tidak mengimplementasikan `12` opcode DEAD (`debugger.c`, `mailslot.c` opcode khusus, `serial.c`, `allocate_reserve_object`) — tetap `STATUS_NOT_IMPLEMENTED` *(catatan: perangkat `\Device\MailSlot` tetap didaftarkan di namespace startup sebagai objek permanen agar lookup `\??\MAILSLOT` tidak gagal, dengan operasi file/ioctl mengembalikan `STATUS_NOT_SUPPORTED`/`STATUS_NOT_IMPLEMENTED` sesuai ruang lingkup).*
- Tidak mengubah `proxy.rs`, tidak mengubah default mode runner, tidak menyentuh `files/bin/wineserver`, `scripts/build-wine.sh`, `scripts/e2e-games-test.py`, `dist/dolphin-proton-0.3.0`, `~/.local/share/dolphin-launcher`, maupun branch `main`.

### Anti-Goals
- **Jangan** menambah crate dependensi runtime di `wineserver-rs/Cargo.toml` — runtime tetap murni `libc = "0.2"`.
- **Jangan** melanggar ABI dinamis: `DT_NEEDED <= {libc.so.6, libgcc_s.so.1}` dan simbol non-`WEAK` **`GLIBC <= 2.34`**.
- **Jangan** memblokir event loop `epoll` pada I/O jaringan, pipe, inotify, atau `ptrace` (semua FD pollable harus `O_NONBLOCK`; operasi blocking seperti `recv`/`send`/`connect`/`accept`/`FSCTL_PIPE_LISTEN`/`read_directory_changes` harus non-blocking via `epoll` + `AsyncQueue`).
- **Jangan** memasukkan logika spesifik vendor GPU (AMD/NVIDIA/Intel), CPU, audio, atau controller.

### Jaminan Lintas Distro, Filesystem & Hardware (Khusus Wave 3B)
1. **D3DKMT Vendor-Neutral:** `d3dkmt.rs` murni broker handle NT, FD UNIX (`dma-buf`/syncobj via `SCM_RIGHTS`), metadata runtime opaque, dan keyed mutex berbasis `SyncEngine` 3-Tier. Tidak pernah membuka `/dev/dri/*` atau ioctl DRM/AMDGPU/NVidia/i915.
2. **Ketahanan Filesystem (ext4, Btrfs, XFS, ZFS, NTFS `ntfs3`/`ntfs-3g`, FUSE/Flatpak/NFS):**
   - `lock_file` / `unlock_file`: menjaga tabel lock byte-range di server (untuk konflik lintas handle Windows) + advisory lock POSIX `fcntl(F_SETLK)` best-effort; bila kernel/FS mengembalikan `ENOLCK`/`EOPNOTSUPP`/`ENOSYS`, tetap lanjutkan dengan tabel lock server tanpa mematikan aplikasi.
   - `change.c` (`inotify`): buat `inotify_init1(IN_NONBLOCK | IN_CLOEXEC)`; jika `inotify_add_watch` gagal dengan `ENOSPC`/`EACCES`/`EOPNOTSUPP`, kembalikan status NT yang terdefinisi (bukan panic) dan tetap dukung `get_directory_cache_entry`.
   - `mapping.c`: backing store anonymous mapping menggunakan `memfd_create("wine-mapping", MFD_CLOEXEC)` dengan fallback otomatis ke unlinked temp file di `server_dir` (atau `XDG_RUNTIME_DIR`/`/tmp`) bila `memfd_create` ditolak sandbox/seccomp (`ENOSYS`/`EPERM`/`EACCES`).
   - `set_fd_name_info` (rename/hardlink) & `set_fd_disp_info` (delete-on-close): tangani `EXDEV` (`STATUS_NOT_SAME_DEVICE`), `ENOTEMPTY` (`STATUS_DIRECTORY_NOT_EMPTY`), dan filesystem case-sensitive vs case-insensitive.
   - `get_volume_info`: pakai `fstatvfs`/`statfs` standar; untuk FS tidak dikenal (FUSE/overlayfs/ntfs3) kembalikan atribut NTFS-compatible yang aman seperti Wine `fd.c`.
3. **Anti-Cheat `ptrace` & Yama (`kernel.yama.ptrace_scope = 1`):**
   - `read_process_memory` & `write_process_memory`: **jalur utama** memakai `libc::process_vm_readv` / `libc::process_vm_writev` (cepat, tanpa menghentikan target thread, kompatibel dengan proses anak/PR_SET_PTRACER). Jika `process_vm_*` gagal dengan `ENOSYS`/`EPERM`/`EFAULT` tertentu (mis. halaman read-only saat write oleh debugger/loader/anti-cheat yang memerlukan ptrace override), fallback ke `ptrace(PTRACE_ATTACH)` + `/proc/<pid>/mem` (`pread`/`pwrite`) + `PTRACE_PEEKDATA`/`PTRACE_POKEDATA` per-word, lalu `PTRACE_DETACH`, sama persis dengan `server/ptrace.c`.
   - `get_thread_context` & `set_thread_context`: untuk `SERVER_CTX_DEBUG_REGISTERS` (x86_64/i386 `DR0..DR3, DR6, DR7`), gunakan jalur cepat tanpa `ptrace` jika `thread.system_regs & SERVER_CTX_DEBUG_REGISTERS == 0` saat `get_thread_context` (persis `ptrace.c:605-610` — inilah mengapa 15.279 panggilan `get_thread_context` di 13 game tetap ultra-cepat dan bebas error Yama!). Hanya attach `ptrace` (`PTRACE_PEEKUSER`/`PTRACE_POKEUSER` offset `u_debugreg`) saat debug register benar-benar pernah di-set atau sedang ditulis.
   - `SIGCHLD` handling untuk `ptrace` attach/stop: pastikan `waitpid(tid, &status, __WALL)` dibatasi timeout/non-infinite agar event loop tidak pernah hang bila target thread sudah exit atau ditolak Yama (`EPERM` → `STATUS_ACCESS_DENIED`).

---

## 5. Arsitektur & Peta Modul Wave 3B

Semua kode baru ditempatkan di `wineserver-rs/src/standalone/`, mengikuti pola *entity-table + slab + explicit wiring* dari Wave 3A (tanpa `Rc<RefCell<...>>` atau trait-object siklik yang mempersulit borrow checker).

```
wineserver-rs/src/standalone/
├── mod.rs            # [UPDATE] EpollKind::ServerFd(5), pollable FD registry,
│                     #   set_current_time() -> KUSER_SHARED_DATA live update,
│                     #   init_wave3b_startup_objects() (\Device\*, \??\*, \NLS\*, __wine_*),
│                     #   process/thread cleanup hooks (locks, views, asyncs, completion, mutexes)
├── object.rs         # [UPDATE] Tambah varian ObjectKind Wave 3B (lihat §6.1)
├── dispatch.rs       # [UPDATE] Dispatch seluruh 80 opcode Wave 3B + wire FD/SCM_RIGHTS reply
├── select.rs         # [UPDATE] Cooperative SIGUSR1 suspend (`SELECT_COOPERATIVE_SUSPEND`),
│                     #   trailing `ContextData` varargs in `select_request`/`select_reply`,
│                     #   `suspend_thread` two-phase `wait_handle`/`waited_handle`,
│                     #   `APC_ASYNC_IO` interruption via `tgkill(..., SIGUSR1)`
├── process.rs        # [UPDATE] Wire Job <-> IoCompletion, Process::views/exe_file/pe_info,
│                     #   get_process_image_name, new_process exe_file/mapping integration
├── thread.rs         # [UPDATE] Thread::system_regs, Thread::context/context_queue,
│                     #   Thread::completion_waiter, `stop_thread()` (`tgkill(..., SIGUSR1)`),
│                     #   cleanup_exiting_thread -> cancel asyncs, abandon d3dkmt mutexes
├── fd.rs             # [NEW] Unified FdCore (inode sharing, share-mode conflict, byte-range
│                     #   locks, Unix FD cache, poll_events/epoll binding, completion binding,
│                     #   16 opcode fd.c)
├── file.rs           # [NEW] Regular file/dir/symlink open & create, NT<->Unix path & SD/mode,
│                     #   delete-on-close, 4 opcode file.c + UnixDevice (\Device\Null)
├── async_io.rs       # [NEW] Iosb + AsyncQueue + AsyncOp lifecycle, APC_ASYNC_IO delivery,
│                     #   4 opcode async.c
├── completion.rs     # [NEW] IoCompletion port + FIFO queue + waiter waking + Job/Fd integration,
│                     #   6 opcode completion.c
├── mapping.rs        # [NEW] Section/Mapping, PE header parser (PE32/PE32+ -> PeImageInfo),
│                     #   dynamic image base allocator, SharedMap, CommittedRanges, MemoryView,
│                     #   KUSER_SHARED_DATA + SessionShm arena + load_intl_file(), 13 opcode mapping.c
├── named_pipe.rs     # [NEW] \Device\NamedPipe, PipeServer/PipeEnd (SOCK_SEQPACKET/SOCK_STREAM
│                     #   socketpair), listen/connect/wait/transceive/peek/impersonate/disconnect,
│                     #   3 opcode named_pipe.c + FSCTL_PIPE_*
├── sock.rs           # [NEW] \Device\Afd, Winsock/AFD state machine (TCP/UDP/RAW/UNIX,
│                     #   non-blocking connect/accept/poll/event_select/shutdown/bind/sockopts),
│                     #   readiness arbitration (`recv_socket`/`send_socket`), ICMP id map,
│                     #   server-owned socket enumeration (`get_tcp_connections`/`get_udp_endpoints`),
│                     #   7 opcode sock.c + IOCTL_AFD_*
├── device.rs         # [NEW] DeviceManager, Device, DeviceFile, IrpCall queue, kernel_object_ptr
│                     #   registry (winedevice.exe / ntoskrnl.exe), 10 opcode device.c
├── d3dkmt.rs         # [NEW] D3dkmtObject, D3dkmtGlobalTable, D3dkmtMutex (keyed wait via
│                     #   SyncEngine), DXGK shared sync object, 8 opcode d3dkmt.c
├── change.rs         # [NEW] Directory object + inotify manager + DirectoryCache +
│                     #   read_directory_changes/read_change, 3 opcode change.c
├── console.rs        # [NEW] \Device\ConDrv, Console/ConsoleServer/ScreenBuffer/ConsoleInput/
│                     #   ConsoleOutput/HostIoctl queue (conhost.exe), 1 opcode console.c + IOCTL_CONDRV_*
└── ptrace.rs         # [NEW] process_vm_readv/writev + ptrace/proc-mem fallback + x86 debug
                      #   registers (DR0..DR7), 4 opcode ptrace
```

---

## 6. Spesifikasi Detail Per Subsistem

### 6.1 Perluasan `ObjectKind` & `Epoll` Loop (`object.rs`, `mod.rs`)

#### `ObjectKind` baru di `object.rs`
Menambahkan varian berikut (seluruhnya memetakan ke salah satu dari 22 `ObjectTypeId` yang sudah ada di Wave 3A, kecuali objek internal/tanpa nama yang memakai `no_type` sesuai `server/*.c`; catatan: `DxgkSharedSyncObject` dan `DxgkSharedResource` di `d3dkmt.c` tidak masuk `types[]` `get_object_types` — tetap 22 tipe di `get_object_types` persis `directory.c`, sementara `get_object_type` pada handle masing-masing melaporkan `DxgkSharedSyncObject` atau `DxgkSharedResource` dengan `valid_access` dan `GenericMap` persis `d3dkmt.c:145-245`!):
- `File(usize)` (`ObjectTypeId::File`) — regular file & unix device (`/dev/null`)
- `Dir(usize)` (`ObjectTypeId::File`) — directory object dengan dukungan `change.c` inotify & cache
- `Mapping(usize)` (`ObjectTypeId::Section`) — file/anonymous/image section
- `IoCompletion(usize)` (`ObjectTypeId::IoCompletion`) — IOCP
- `NamedPipeDevice` / `PipeServer(usize)` / `PipeEnd(usize)` (`ObjectTypeId::Device` / `ObjectTypeId::File`)
- `MailslotDevice` (`ObjectTypeId::Device`) — placeholder permanen `\Device\MailSlot`
- `SocketDevice` / `Socket(usize)` (`ObjectTypeId::Device` / `ObjectTypeId::File`)
- `ConsoleDevice` / `Console(usize)` / `ConsoleServer(usize)` / `ScreenBuffer(usize)` / `ConsoleInput(usize)` / `ConsoleOutput(usize)` (`ObjectTypeId::Device` / `ObjectTypeId::File`)
- `DeviceManager(usize)` / `Device(usize)` / `DeviceFile(usize)` / `IrpCall(usize)` (`ObjectTypeId::Device` / `ObjectTypeId::File`)
- `D3dkmtObject(usize)` / `D3dkmtMutex(usize)` / `D3dkmtSharedSync(usize)` (`DxgkSharedSyncObject`) / `D3dkmtSharedResource(usize)` (`DxgkSharedResource`)
- `ThreadContext(usize)` — waitable cooperative context capture/restore object untuk `get_thread_context`/`set_thread_context` lintas-thread (`server/thread.c:struct context`)
- `Async(usize)` / `Iosb(usize)` — internal server objects (tidak diekspos ke handle user kecuali via `get_async_result` / `set_irp_result` / `get_next_device_request`)

#### Integrasi `epoll` (`EpollKind::ServerFd = 5`)
Di `mod.rs`, perpanjang `EpollKind` dengan `ServerFd = 5`. Setiap `FdId` (di `fd.rs`) yang memiliki `unix_fd` dan `poll_events != 0` (socket AFD, named pipe `socketpair`, `inotify` fd, console bare input fd) didaftarkan ke `epoll_fd` yang sama via slot ber-generasi (`encode_epoll_tag(EpollKind::ServerFd as u8, gen, slot)`):
- Saat `epoll_wait` mengembalikan event untuk `EpollKind::ServerFd`, dispatcher memanggil `fd_engine.on_poll_event(fd_id, revents)` yang mendelegasikan ke pemilik FD (`Socket`, `PipeEnd`, `ChangeDir`, `Console`), lalu:
  1. Memperbarui state signaled FD (untuk `select()` / 3-Tier `InprocSyncHandle`),
  2. Membangunkan `AsyncOp` yang menunggu di `read_q`/`write_q`/`wait_q` (memicu `APC_ASYNC_IO` / `IoCompletion` / `event` signal),
  3. Memperbarui mask `epoll_ctl(EPOLL_CTL_MOD)` jika set event yang diminati berubah, dan
  4. Menyalurkan `Vec<WaitWakeup>` ke `SelectEngine` + `SyncEngine`.
- Ketika `unix_fd` ditutup atau `Fd` dilepas, WAJIB memanggil `epoll_ctl_del` **sebelum** menutup `OwnedFd` untuk menghindari *stale fd reuse* di kernel Linux.
- **Timer / Async timeout:** `AsyncOp` dengan timeout (mis. `FSCTL_PIPE_WAIT`, `IOCTL_AFD_POLL`, socket `SO_RCVTIMEO`/`SO_SNDTIMEO`) dan `KUSER_SHARED_DATA` clock refresh bergabung ke loop deadline `epoll_wait` yang sudah ada.

#### `SCM_RIGHTS` FD Transfer di `dispatch.rs`
Kontrak protokol Wine `v932` (`server_protocol.h` + `build/src/wine-cachyos/server/*.c`) selalu otoritatif untuk framing `msg_fd`:
- **Client → Server:** `alloc_file_handle` (`req.fd`), `d3dkmt_object_create` (`req.fd` jika `!= -1`, melalui `process.take_pending_fd`). *(Catatan: `d3dkmt_object_update_request` tidak memiliki field `fd`.)*
- **Server → Client:** **hanya** `get_handle_fd` yang mengirim `unix_fd` via `SCM_RIGHTS` ke `process.msg_fd` (berlaku untuk `File`, `Dir`, `Mapping`, `Socket`, `PipeEnd`, `D3dkmtObject` yang memiliki `fd`, dsb.). `d3dkmt_object_open`, `d3dkmt_object_query`, `create_mapping`, `get_mapping_info`, `open_file_object`, dan `create_file` **tidak pernah** mengirim `SCM_RIGHTS` sendiri — `ntdll.so` memanggil `get_handle_fd` pada handle hasil ketika butuh FD UNIX.
- **Kritis (Wine protocol invariant):** setiap `get_handle_fd` yang berhasil (`STATUS_SUCCESS`) WAJIB mengirim tepat 1 pesan `send_fd_msg(msg_fd, dup_fd, req.handle)` sebelum mengirim reply header di `reply_fd`, persis seperti `send_client_fd()` di `server/fd.c`.

---

### 6.2 `fd.rs` & `file.rs` — Unified FD Layer, Inode Sharing, Byte-Range Locks & Regular Files (20 Opcode)

#### `FdCore` (`fd.rs`)
Meniru arsitektur `struct inode` + `struct fd` + `struct closed_fd` dari `server/fd.c`:
- **Inode Table (`HashMap<(u64, u64), InodeEntry>` berdasarkan `(st_dev, st_ino)`):**
  - Menyimpan daftar `FdId` aktif pada inode yang sama untuk **Windows Share-Mode Conflict Check** (`FILE_SHARE_READ`, `FILE_SHARE_WRITE`, `FILE_SHARE_DELETE`) terhadap `access` (`FILE_READ_DATA`, `FILE_WRITE_DATA`, `FILE_APPEND_DATA`, `DELETE`).
  - Menyimpan **Delete-on-Close (`unlink_name`)**: ketika `set_fd_disp_info` (atau flag `FILE_DELETE_ON_CLOSE`) diaktifkan dan inode tidak memiliki mapping `SEC_IMAGE`/write aktif yang melarangnya, `unlink` dijalankan saat `Fd` terakhir pada inode ditutup (`close_handle` / process exit).
  - Menyimpan **Byte-Range File Locks (`Vec<FileLock>`)**: `(owner_pid, fd_id, start, end, shared, wait_queue)`. Mendukung exclusive & shared lock, deteksi overlap, `STATUS_LOCK_NOT_GRANTED`, serta blocking wait via `Event` handle yang dikembalikan oleh `lock_file` (persis `server/fd.c:lock_fd`!). Semua lock milik proses otomatis dibersihkan saat `Fd` ditutup atau proses mati (`remove_process_locks`).
- **FD Options & Cacheability:**
  - `options` (`FILE_SYNCHRONOUS_IO_ALERT`, `FILE_SYNCHRONOUS_IO_NONALERT`, `FILE_DELETE_ON_CLOSE`, `FILE_DIRECTORY_FILE`, `FILE_NON_DIRECTORY_FILE`, `FILE_OVERWRITE_IF`, dsb.).
  - `cacheable`: regular file, dir, unix device (`/dev/null`), dan mapping fd boleh di-cache `ntdll.so`; socket/pipe/console/device pseudo-fd diatur sesuai `allow_fd_caching()` Wine agar `ntdll` tidak salah cache.
  - `sync: Option<InprocSyncHandle>`: FD waitable (non-overlapped file default signaled; pipe/socket/console/device dikendalikan `set_fd_signaled`).
  - `completion: Option<FdCompletionBinding>` (`port_obj`, `key`, `flags` seperti `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS`, `FILE_SKIP_SET_EVENT_ON_HANDLE`).
  - `async_queues`: `read_q`, `write_q`, `wait_q` (daftar `AsyncId`).
- **16 Opcode `fd.c`:**
  1. `open_file_object`: membuka file/device/pipe/socket/console lewat `Namespace` lookup (`rootdir` + UTF-16 `name`), lalu memanggil dispatch `open_file` sesuai `ObjectKind` target (e.g., `\Device\Afd` → buat `Socket`; `\Device\NamedPipe\foo` → connect client `PipeEnd`; `\Device\ConDrv\*` → buka `ConsoleInput`/`ConsoleOutput`/`ConsoleServer`; `\Device\Null` → buka `/dev/null`; `Device` custom → kirim `IRP_MJ_CREATE` ke `DeviceManager`!).
  2. `get_handle_unix_name`: kembalikan path UNIX `Fd` (UTF-8 bytes di vararg) + `reply.name_len`.
  3. `get_handle_fd`: kirim `unix_fd` via `SCM_RIGHTS` ke `process.msg_fd` + isi `reply.{type_, cacheable, access, options}`.
  4. `flush`: sinkronkan buffer (`fsync`/`fdatasync` untuk file; pipe drain / device `IRP_MJ_FLUSH_BUFFERS`; console `IOCTL_CONDRV_FLUSH`), kembalikan event handle jika async.
  5. `get_file_info`: dukung info class standar Wine (`FileNameInformation`, `FileInternalInformation`, `FilePositionInformation`, `FilePipeInformation`, `FilePipeLocalInformation`, `FilePipeRemoteInformation`, `FileIdInformation`, `FileDispositionInformation`, dsb.).
  6. `get_volume_info`: dukung `FileFsVolumeInformation`, `FileFsSizeInformation`, `FileFsDeviceInformation`, `FileFsAttributeInformation`, `FileFsFullSizeInformation`, `FileFsObjectIdInformation` lewat `fstatvfs`/`statfs` + fallback aman.
  7. `register_async`: daftarkan async wait/read/write langsung pada `Fd` dengan `AsyncData` dan `type` (`ASYNC_TYPE_READ`/`WRITE`/`WAIT`).
  8. `read` / `write`: dispatch berdasarkan pemilik `Fd` (Device IRP `IRP_MJ_READ`/`WRITE`, Console `IOCTL_CONDRV_READ/WRITE_FILE`, Pipe `read`/`write`, atau `STATUS_OBJECT_TYPE_MISMATCH`/error untuk regular file karena regular file dibaca langsung di `ntdll.so` lewat cached FD!).
  9. `ioctl`: dispatch ke pemilik `Fd`:
     - `Socket` → seluruh `IOCTL_AFD_*` (lihat §6.7),
     - `PipeServer`/`PipeEnd` → `FSCTL_PIPE_*` (lihat §6.6),
     - `Console*` → `IOCTL_CONDRV_*` (lihat §6.11),
     - `DeviceFile` → `IRP_MJ_DEVICE_CONTROL` ke `DeviceManager` (lihat §6.8),
     - `File`/`Dir` → `FSCTL_*` dasar (`FSCTL_SET_SPARSE`, `FSCTL_SET_ZERO_DATA`, `FSCTL_QUERY_ALLOCATED_RANGES`, `FSCTL_GET_REPARSE_POINT` / `STATUS_NOT_A_REPARSE_POINT`).
  10. `set_completion_info` / `add_fd_completion` / `set_fd_completion_mode`: ikat `Fd` ke `IoCompletion` port, kirim completion packet dengan respect `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS` & `FILE_SKIP_SET_EVENT_ON_HANDLE`, dan perbarui completion mode flags.
  11. `set_fd_disp_info` / `set_fd_name_info` / `set_fd_eof_info`: set/unset delete-on-close (`unlink_on_close`), rename/link file (`renameat`/`linkat` + update `nt_name` & `unix_name` + cek share-delete & replace_if_exists), dan truncate/extend file (`ftruncate` + cek mapping size/share).

#### Regular File & Unix Device (`file.rs` — 4 Opcode)
1. `create_file`: membuka/membuat regular file atau directory di filesystem Linux (`openat` relatif terhadap `rootdir` fd jika ada, atau path absolut UNIX dari vararg `filename` + `nt_name` terpisah di `req.objattr` / vararg sesuai layout `create_file_request`). Terapkan `FILE_CREATE` / `FILE_OPEN` / `FILE_OPEN_IF` / `FILE_OVERWRITE` / `FILE_OVERWRITE_IF` / `FILE_SUPERSEDE`, konversi SD ↔ mode POSIX, cek share-mode di `InodeTable`, dan jika hasil adalah directory buat `ObjectKind::Dir` (mendukung `change.c`), jika bukan buat `ObjectKind::File`.
2. `alloc_file_handle`: ambil FD yang dikirim client via `process.take_pending_fd(req.fd)` (dipakai `ntdll.so` untuk stdin/stdout/stderr, pipe anonim, dsb.) dan bungkus menjadi `ObjectKind::File` (atau `Dir` jika `S_ISDIR`).
3. `lock_file` / `unlock_file`: delegasikan ke `FdCore` byte-range lock manager; bila `wait != 0` dan bentrok, buat/kembalikan waitable handle sehingga client menunggu hingga `unlock_file` membangunkannya.

---

### 6.3 `async_io.rs` — Async I/O & IOSB Engine (4 Opcode)

Meniru `server/async.c`:
- **`Iosb`:** menyimpan `status` (awal `STATUS_PENDING`), `result: u32`, `in_data: Vec<u8>`, `out_data: Vec<u8>`.
- **`AsyncOp`:** menyimpan `thread_tid`, `fd_id`, `queue_type` (`READ`/`WRITE`/`WAIT`), `data: AsyncData` (`handle`, `user`, `iosb`, `event`, `apc`, `apc_context`), `iosb_id`, `status`, `signaled`, `direct_result`, `timeout_ns`, `completion_binding` (`port`, `cvalue`, `ckey`).
- **Siklus Hidup:**
  1. Ketika operasi async (`read`, `write`, `ioctl`, `recv_socket`, `send_socket`, `read_directory_changes`, `FSCTL_PIPE_LISTEN`, `FSCTL_PIPE_WAIT`, `IRP`) belum langsung selesai, server membuat `AsyncOp` + `Iosb`, mengantrekannya ke `AsyncQueue` milik `Fd`, mereset `event` (jika `data.event != 0` dan bukan `FILE_SKIP_SET_EVENT_ON_HANDLE`), dan mengembalikan `STATUS_PENDING` (+ `reply.wait` = handle waitable `AsyncOp` bila diminta).
  2. Ketika operasi selesai (`async_terminate(async_id, status)`):
     - Jika ada `direct_result` atau `apc` / `iosb` client: antrekan `ApcCall::AsyncIo` ke thread target (via `SelectEngine::queue_system_apc` / `user_apc` persis `server/async.c:async_terminate`) **atau** selesaikan langsung dengan menyetel `event` dan mendorong paket ke `IoCompletion` port!
     - Saat thread mengambil hasil lewat `get_async_result`, salin `iosb.out_data` ke vararg reply dan kembalikan `iosb.status` + `iosb.result` (atau `STATUS_PENDING` jika belum selesai).
     - `set_async_direct_result` (`182.727` hit — opcode Wave 3B terpanas ke-2!): dipakai `ntdll.so` setelah menyelesaikan I/O non-blocking di sisi user untuk menginformasikan status/jumlah byte aktual ke server agar server menandai `AsyncOp` selesai, menyetel event, memicu completion port (jika tidak di-skip), dan jika `mark_pending != 0` mengantrekan ulang di `epoll`.
  3. `cancel_async`: membatalkan semua `AsyncOp` pada `handle` (untuk `thread` tertentu atau semua thread jika `only_thread == 0`, dan `iosb` tertentu jika != 0), memanggil callback `cancel_async` pemilik FD, dan menuntaskan tiap `AsyncOp` dengan `STATUS_CANCELLED`.
  4. `cancel_sync`: membatalkan I/O sinkron yang sedang menunggu pada `thread` (`handle`) dengan `STATUS_CANCELLED`.
  5. **Cleanup saat thread exit:** semua `AsyncOp` aktif milik thread yang mati otomatis dibatalkan agar tidak ada *dangling TID* atau leak `Iosb`.

---

### 6.4 `completion.rs` — I/O Completion Ports & `Job` Wiring (6 Opcode)

Meniru `server/completion.c`:
- **`CompletionPort`:**
  - `queue: VecDeque<CompletionPacket>` (`ckey: u64`, `cvalue: u64`, `status: u32`, `information: u64`),
  - `waiters: VecDeque<CompletionWaiter>` (thread yang sedang menunggu di `remove_completion` melalui `SelectEngine` / wait object per-thread),
  - `depth: u32`, `sync: Option<InprocSyncHandle>` (signaled saat `!queue.is_empty()`).
- **6 Opcode `completion.c`:**
  1. `create_completion`: buat named/unnamed `ObjectKind::IoCompletion` dengan `concurrent` threads hint.
  2. `open_completion`: buka named `IoCompletion` lewat `Namespace`.
  3. `add_completion`: dorong paket `(ckey, cvalue, status, information)` ke port; jika ada waiter thread di `remove_completion`, bangunkan waiter terdepan dan serahkan paket langsung ke `thread.completion_msg`; jika tidak, push ke `queue` dan signal port.
  4. `remove_completion`: jika `queue` tidak kosong, pop dan kembalikan langsung (`STATUS_SUCCESS`, `ckey`, `cvalue`, `status`, `information`); jika kosong, daftarkan `current_thread` sebagai waiter dan kembalikan `STATUS_PENDING` + `reply.wait` (handle objek wait thread) sehingga `ntdll.so` menunggu lewat `select()` lalu memanggil `get_thread_completion` saat terbangun!
  5. `get_thread_completion`: ambil paket yang diserahkan ke `current_thread` setelah terbangun dari `remove_completion` (atau `STATUS_NOT_FOUND`/`STATUS_PENDING` jika belum ada).
  6. `query_completion`: kembalikan `reply.depth = queue.len() as u32`.
- **Wiring Wave 3A `Job` ↔ `IoCompletion` (`process.rs`):**
  - Ganti stub Wave 3A di `handle_set_job_completion_port`: terima handle `ObjectKind::IoCompletion` (dengan akses `IO_COMPLETION_MODIFY_STATE`), simpan `job.completion_port = Some(port_obj)` dan `job.completion_key = req.key`.
  - Ketika event lifecycle Job terjadi (proses masuk job `JOB_OBJECT_MSG_NEW_PROCESS = 6`, proses keluar `JOB_OBJECT_MSG_EXIT_PROCESS = 7` / `ABNORMAL_EXIT_PROCESS = 8`, jumlah proses aktif mencapai nol `JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO = 4`), kirim paket ke `CompletionPort` tersebut! (Digunakan oleh `services.exe`, Chromium/CEF webview `KRWebClient`/`ZFGameBrowser`, dan banyak game launcher.)

---

### 6.5 `mapping.rs` — Sections, PE Image Parsing, Memory Views & Startup Shared Mappings (13 Opcode)

Meniru `server/mapping.c`:
- **Tipe Mapping:**
  1. **Anonymous / Pagefile-backed (`file_handle == 0`):** buat backing FD via `memfd_create("wine-mapping", MFD_CLOEXEC)` (fallback: unlinked temp file di `server_dir`), `ftruncate` ke `round_page(size)` saat `SEC_COMMIT` (atau lazy grow untuk `SEC_RESERVE` + `add_mapping_committed_range`).
  2. **Data File Mapping (`file_handle != 0`, tanpa `SEC_IMAGE`):** duplikasi/referensi `Fd` file sumber dengan `get_fd_object_for_mapping` (cek share-mode), perbesar file dengan `grow_file()` bila `size > current_size` dan writable.
  3. **PE Image Mapping (`SEC_IMAGE` / `SEC_IMAGE_NO_EXECUTE`):**
     - **PE32 / PE32+ Header Parser (Pure Rust, zero-panic, bounds-checked):** baca `IMAGE_DOS_HEADER` (`MZ`, `e_lfanew`), `IMAGE_NT_HEADERS` (`PE\0\0`), `IMAGE_FILE_HEADER`, `IMAGE_OPTIONAL_HEADER32/64`, dan tabel `IMAGE_SECTION_HEADER` dari `unix_fd` lewat `pread` untuk mengisi seluruh field `PeImageInfo` (`base`, `entry_point`, `map_size`, `stack_size`, `stack_commit`, `zerobits`, `subsystem`, `subsystem_minor`, `subsystem_major`, `osversion_major`, `osversion_minor`, `image_charact`, `dll_charact`, `machine`, `contains_code`, `image_flags`, `loader_flags`, `header_size`, `file_size`, `checksum`, `alignment`, `dbg_offset`, `dbg_size`, `clr_data`).
     - **Shared PE Sections (`SharedMap`):** jika PE memiliki section dengan `IMAGE_SCN_MEM_SHARED` + `IMAGE_SCN_MEM_WRITE`, alokasikan backing file sementara bersama per-inode sehingga semua proses yang memetakan DLL yang sama berbagi section tersebut (`get_mapping_info` → `reply.shared_file`).
     - **Dynamic Relocation Base Allocator (`get_image_map_address`):** jika PE memiliki `IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE`, alokasikan alamat virtual non-bentrok dari rentang ASLR 64-bit / 32-bit (persis `assign_map_address()` di `mapping.c`) dan bebaskan slot saat mapping/view dilepas.
- **Process `MemoryView` Table (`process.rs` + `mapping.rs`):**
  - Setiap `Process` menyimpan daftar `MemoryView` terurut (`base`, `size`, `start`, `flags`, `fd`, `committed`, `shared`, `image: PeImageInfo`, `builtin_name: Vec<u16>`).
  - `map_view`, `map_image_view`, `map_builtin_view`, `unmap_view`: validasi overlap/alignment, catat view di `Process`, set `current_thread.entry_point` & `process.machine` + `process.image` / `process.image_info` pada view exe pertama (menggantikan placeholder Wave 3A!), serta kembalikan `STATUS_IMAGE_NOT_AT_BASE` atau `STATUS_IMAGE_MACHINE_TYPE_MISMATCH` sesuai `mapping.c:1672-1679`.
  - `get_image_view_info`, `is_same_mapping`, `get_mapping_filename`, `get_mapping_committed_range`, `add_mapping_committed_range`: kueri & manipulasi daftar `MemoryView` / `Ranges` milik proses target.
- **3 Startup Kernel Mappings (Kritis untuk boot `ntdll.so`):**
  1. **`\NLS\NlsSectionLANG_INTL`:** cari `l_intl.nls` dengan urutan pencarian:
     - `WINEPREFIX/drive_c/windows/system32/l_intl.nls`
     - `<exe_dir>/../share/wine/nls/l_intl.nls` dan `<exe_dir>/../../share/wine/nls/l_intl.nls` (layout `dist/dolphin-proton-*/files/bin/dolphin-wineserver` → `files/share/wine/nls/l_intl.nls`!)
     - `/usr/local/share/wine/nls/l_intl.nls`, `/usr/share/wine/nls/l_intl.nls`
     - `WINEBUILDDIR/nls/l_intl.nls` (jika env `WINEBUILDDIR` diset)
     Jika tidak ditemukan sama sekali (mis. unit test terisolasi tanpa file NLS), sediakan fallback minimal synthetic table di `memfd` hanya jika `DOLPHIN_WINESERVER_ALLOW_SYNTHETIC_NLS=1` (atau unit test), sedangkan di mode produksi log peringatan jelas dan buat mapping dari file asli.
  2. **`\KernelObjects\__wine_user_shared_data`:** anonymous mapping berukuran `sizeof(KUSER_SHARED_DATA)` (`0x1000`, 1 page), di-`mmap(PROT_READ|PROT_WRITE, MAP_SHARED)` oleh server sendiri. Setiap iterasi `set_current_time()` di `mod.rs` memperbarui secara atomik (`High2Time` → `LowPart` → `High1Time` release-ordered persis `fd.c:380-430`):
     - `SystemTime` (UTC 100ns ticks sejak 1601)
     - `InterruptTime` (monotonic 100ns ticks)
     - `TickCount` & `TickCountLowDeprecated` (`monotonic / 10_000`)
     - `TimeZoneBias` (di-refresh tiap 1 detik dari `localtime`/`gmtime`)
     - Field statis saat init: `NtMajorVersion = 10`, `NtMinorVersion = 0`, `NtProductType = 1` (`NtProductWinNt`), `SuiteMask`, `TickCountMultiplier = 0x0100_0000`, `NumberOfPhysicalPages` (dari `sysconf(_SC_PHYS_PAGES)`).
  3. **`\KernelObjects\__wine_session`:** arena shared-memory (`SessionShm`, awal `64 KiB`, dapat tumbuh via `grow_file` + `mmap`) yang menampung `session_shm_t` di offset `0` dan alokator blok `shared_object_t` (berbasis seqlock `seq` ganjil/genap + `id` + `offset`). Di Wave 3B, mapping ini sudah live dan dapat dibuka/di-mmap oleh `ntdll.so`/`win32u.so`; di Wave 3C, objek GUI (`desktop_shm_t`, `queue_shm_t`, `input_shm_t`, `class_shm_t`, `window_shm_t`) langsung mengalokasikan slotnya di sini!

---

### 6.6 `named_pipe.rs` — Named Pipes & RPC Transport (3 Opcode + `FSCTL_PIPE_*`)

Meniru `server/named_pipe.c` — jalur kritis untuk `services.exe` ↔ `rpcss.exe` ↔ `winedevice.exe` ↔ `cmd.exe` serta anti-cheat IPC:
- **Objek:**
  - `\Device\NamedPipe` (`ObjectKind::NamedPipeDevice`, permanen) + symlink `\??\PIPE → \Device\NamedPipe`.
  - `PipeServer` (bernama di bawah `\Device\NamedPipe\<name>`, case-insensitive): menyimpan konfigurasi (`max_instances`, `outsize`, `insize`, `timeout`, `sharing`, `flags` byte/message mode) + daftar `PipeEnd` server + `waiters` (`FSCTL_PIPE_WAIT`).
  - `PipeEnd`: state machine (`LISTENING`, `CONNECTED`, `DISCONNECTED`, `CLOSING`), memakai pasangan UNIX `socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC)` untuk byte-mode atau `SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC` untuk message-mode (persis Wine `named_pipe.c`!).
- **3 Opcode + `open_file_object` + `ioctl`:**
  1. `create_named_pipe`: buat atau tambahkan instance `PipeEnd` server pada `PipeServer` (cek `max_instances`, `sharing`, `disposition`), bangunkan waiter `FSCTL_PIPE_WAIT` jika ada.
  2. `open_file_object` pada `\Device\NamedPipe\<name>`: cari `PipeEnd` server dalam state `LISTENING`, hubungkan `socketpair`, selesaikan async `FSCTL_PIPE_LISTEN` server dengan `STATUS_SUCCESS`, set state keduanya `CONNECTED`, dan kembalikan handle client `PipeEnd` (atau `STATUS_PIPE_BUSY` jika tidak ada instance listening).
  3. `set_named_pipe_info`: ubah read mode (byte/message) dan completion mode (`PIPE_WAIT`/`PIPE_NOWAIT` → `O_NONBLOCK`).
  4. `query_directory_file`: enumerasi nama-nama `PipeServer` aktif pada handle `\Device\NamedPipe` (dipakai oleh `FindFirstFile("\\.\pipe\*")`).
  5. `FSCTL_PIPE_*` via `ioctl`: `FSCTL_PIPE_LISTEN` (sync/async), `FSCTL_PIPE_DISCONNECT`, `FSCTL_PIPE_WAIT` (dengan timeout), `FSCTL_PIPE_PEEK` (`MSG_PEEK` + available bytes), `FSCTL_PIPE_TRANSCEIVE` (write + read), `FSCTL_PIPE_IMPERSONATE` (duplikasi token client ke thread server via `TokenStore` Wave 3A!), `FSCTL_PIPE_GET_CONNECTION_ATTRIBUTE`, `FSCTL_PIPE_QUERY_CLIENT_PROCESS`.
  6. `read`/`write`/`flush` pada `PipeEnd`: non-blocking lewat `socketpair` FD + `epoll` async queue jika `EAGAIN`.

---

### 6.7 `sock.rs` — Winsock / `\Device\Afd` Network Stack (7 Opcode + `IOCTL_AFD_*`)

Meniru `server/sock.c` (`199.978` req di 13 game — login, patcher, telemetry, RPC TCP/IP, WebView):
- **Objek:** `\Device\Afd` (`ObjectKind::SocketDevice`, permanen). Membuka `\Device\Afd\Endpoint` (atau `\Device\Afd\AsyncConnectHlp`) lewat `open_file_object` membuat `ObjectKind::Socket`.
- **State Machine `Socket`:**
  - `unix_fd: Option<OwnedFd>` (dibuat saat `IOCTL_AFD_WINE_CREATE` dengan `O_NONBLOCK | SOCK_CLOEXEC`), `family` (`AF_INET`, `AF_INET6`, `AF_UNIX`, `AF_PACKET`), `sock_type` (`SOCK_STREAM`, `SOCK_DGRAM`, `SOCK_RAW`), `protocol`, `state` (`UNBOUND`, `BOUND`, `LISTENING`, `CONNECTING`, `CONNECTED`, `SHUTDOWN`), `errors: [i32; AFD_POLL_BIT_COUNT]`, `event_handle` + `event_mask` (`WSAEventSelect` / `IOCTL_AFD_EVENT_SELECT`), `poll_reqs` (`IOCTL_AFD_POLL`), `read_q` / `write_q` / `connect_q` / `accept_q`.
  - **Integrasi `epoll`:** setiap `Socket` yang punya async aktif, `event_mask != 0`, atau `poll_reqs` aktif mendaftarkan `EPOLLIN`/`EPOLLOUT`/`EPOLLPRI`/`EPOLLERR`/`EPOLLHUP` pada `epoll_fd`. Saat `epoll` aktif, `sock.rs` menghitung bit `AFD_POLL_*` (`READ`, `OOB`, `WRITE`, `HUP`, `CONNECT_ERR`, `ACCEPT`, `CONNECT`, `CLOSE`), men-signal `event_handle` jika mask cocok, menyelesaikan `IOCTL_AFD_POLL` / `connect` / `accept` / `recv_socket` / `send_socket` yang tertunda.
- **7 Opcode `sock.c` (100% paritas protokol Wine `v932` / `server/sock.c`):**
  1. `recv_socket` (`152.105` hit): arbitrasi kesiapan terima persis `server/sock.c:4289-4375` — wire request/reply tidak membawa buffer data; server memeriksa state socket & antrean `read_q`, mengembalikan `STATUS_ALERTED` jika socket langsung siap dibaca oleh `ntdll.so` di userspace (yang kemudian memanggil `recvmsg` sendiri dan melaporkan hasil lewat `set_async_direct_result`), atau mengantrekan `AsyncOp` ke `read_q` + `epoll` dan mengembalikan `STATUS_PENDING` (atau `STATUS_DEVICE_NOT_READY` / status error socket).
  2. `send_socket` (`36.295` hit): arbitrasi kesiapan kirim persis `server/sock.c:4377-4481` — wire request/reply tidak membawa buffer data; server memeriksa kesiapan tulis (`write_q`), mengembalikan `STATUS_ALERTED` agar `ntdll.so` mengeksekusi `sendmsg` di userspace + melapor via `set_async_direct_result`, atau mengantrekan `AsyncOp` ke `write_q` + `epoll` (`STATUS_PENDING`).
  3. `socket_get_events` (`11.215` hit): baca & reset bit `reported_events` + array `errors[]` (untuk `WSAEnumNetworkEvents`).
  4. `socket_send_icmp_id` / `socket_get_icmp_id`: peta `icmp_id` per socket untuk `IcmpSendEcho` (`AF_INET`/`IPPROTO_ICMP` unprivileged `SOCK_DGRAM` atau `SOCK_RAW`).
  5. `get_tcp_connections` / `get_udp_endpoints`: enumerasi semua handle `ObjectKind::Socket` aktif milik server di seluruh proses (persis `server/sock.c:4673-4759`, menyertakan `owner = process.pid`, state TCP / `state_filter`, alamat lokal/remote IPv4/IPv6, dan `STATUS_BUFFER_TOO_SMALL` bila buffer reply kurang) — tidak meng-parse `/proc/net/*` agar cocok 100% dengan oracle C `wineserver`.
- **`IOCTL_AFD_*` via `ioctl`:**
  - `IOCTL_AFD_WINE_CREATE`, `IOCTL_AFD_BIND`, `IOCTL_AFD_LISTEN`, `IOCTL_AFD_WINE_CONNECT`, `IOCTL_AFD_WINE_ACCEPT`, `IOCTL_AFD_WINE_ACCEPT_INTO`, `IOCTL_AFD_WINE_SHUTDOWN`, `IOCTL_AFD_POLL`, `IOCTL_AFD_EVENT_SELECT`, `IOCTL_AFD_WINE_FIONBIO`, `IOCTL_AFD_GETSOCKNAME`, `IOCTL_AFD_WINE_GETPEERNAME`, `IOCTL_AFD_WINE_GET_INFO`, `IOCTL_AFD_WINE_DEFER`, `IOCTL_AFD_WINE_ADDRESS_LIST_CHANGE`, serta seluruh `IOCTL_AFD_WINE_{GET,SET}_SO_*` (`ACCEPTCONN`, `ERROR`, `RCVBUF`, `SNDBUF`, `RCVTIMEO`, `SNDTIMEO`, `REUSEADDR`, `EXCLUSIVEADDRUSE`, `CONNECT_TIME`, `IP_RECVECN`, `IP_RECVTOS`, `IPV6_RECVECN`, `IPV6_RECVTCLASS`).
  - *(Catatan `IOCTL_AFD_WINE_MESSAGE_SELECT` / `WSAAsyncSelect` yang mengirim `PostMessage` ke HWND Wave 3C: simpan `window`/`message` di state socket; bila dipanggil sebelum Wave 3C, kembalikan `STATUS_SUCCESS` tanpa panic dan baru kirim message window saat Wave 3C men-hook `post_message`.)*

---

### 6.8 `device.rs` — Kernel Device Manager & IRP Broker (`winedevice.exe`) (10 Opcode)

Meniru `server/device.c` — inti driver kernel Wine (`mountmgr.sys`, `winebus.sys`, `winehid.sys`, `nsiproxy.sys`, anti-cheat driver stub):
- **Arsitektur:**
  - `DeviceManager` (`create_device_manager`): dimiliki `winedevice.exe`, memiliki `requests: VecDeque<IrpCallId>` + `sync` (signaled saat antrean IRP tidak kosong) + daftar `Device`.
  - `Device` (`create_device`, `delete_device`): objek bernama di namespace (mis. `\Device\MountPointManager`, `\Device\Nsi`, `\Device\HarddiskVolume1`), punya `unix_path` opsional (untuk device UNIX langsung) dan `kernel_obj_ptr: u64`.
  - `DeviceFile`: dibuat saat client memanggil `open_file_object` pada `Device`; setiap `create`/`read`/`write`/`flush`/`ioctl`/`get_volume_info`/`close` pada `DeviceFile` membuat `IrpCall` dengan union `IrpParams`, mendorongnya ke `DeviceManager.requests`, men-signal `DeviceManager`, dan menunggu `winedevice.exe` mengambilnya via `get_next_device_request` dan membalasnya via `set_irp_result`!
  - `kernel_object_ptr` registry (`get_kernel_object_ptr`, `set_kernel_object_ptr`, `grab_kernel_object`, `release_kernel_object`, `get_kernel_object_handle`): menyimpan peta `ObjectId ↔ user_ptr: u64` per `DeviceManager` + extra refcount agar `ntoskrnl.exe` dapat mengonversi `HANDLE ↔ POBJECT` dengan aman.
- **10 Opcode `device.c`:** `create_device_manager`, `create_device`, `delete_device`, `get_next_device_request`, `set_irp_result`, `get_kernel_object_ptr`, `set_kernel_object_ptr`, `grab_kernel_object`, `release_kernel_object`, `get_kernel_object_handle`.

---

### 6.9 `d3dkmt.rs` — Vendor-Neutral D3DKMT Resource & Keyed Mutex Broker (8 Opcode)

Meniru `server/d3dkmt.c` secara eksak (`4.282` hit, termasuk `2.089` acquire + `2.088` release keyed mutex untuk DXVK/VKD3D-Proton/WebView shared surface):
- **Objek:**
  - `D3dkmtObject`: `type_: D3dkmtType` (`RESOURCE`, `MUTEX`, `SYNC`), `global: u32` (format `(index << 6) | 0x4000_0000 | 2` persis `d3dkmt.c:258`), `runtime: Vec<u8>` (opaque client blob), `fd: Option<FdId>` (membungkus `unix_fd` `dma-buf` / `drm_syncobj` yang dititipkan client via `SCM_RIGHTS` saat `create`; client mengambilnya kembali lewat `get_handle_fd`).
  - `D3dkmtMutex` (subclass `D3dkmtObject`): `key_value: u64`, `fence_value: u64`, `abandoned: bool`, `owner_tid: Option<u32>`, `waits: Vec<KeyedWait>` (tiap `KeyedWait` memegang `SyncEngine` event agar client menunggu via `select()` standar).
  - Dua tipe objek shared NT terpisah (persis `d3dkmt.c:145-245`):
    - `D3dkmtSharedResource` (nama tipe `DxgkSharedResource`): menyimpan `(resource, Option<mutex>, Option<sync>)`.
    - `D3dkmtSharedSync` (nama tipe `DxgkSharedSyncObject`): menyimpan `(sync)`.
- **8 Opcode `d3dkmt.c`:**
  1. `d3dkmt_object_create`: alokasikan `D3dkmtObject` (atau `D3dkmtMutex` bila `type == D3DKMT_MUTEX`), simpan `runtime` vararg dan opsional `unix_fd` dari `process.take_pending_fd(req.fd)` bila `req.fd != -1`, kembalikan `handle` (`STANDARD_RIGHTS_ALL`, `OBJ_INHERIT`) + `global`.
  2. `d3dkmt_object_update`: buka `D3dkmtObject` lewat `(req.global, req.type_)` dan ganti `runtime` blob dengan vararg request *(tidak menerima FD)*.
  3. `d3dkmt_object_query`: buka `D3dkmtObject` lewat `req.global` (atau `req.handle` shared object jika `global == 0`), kembalikan `reply.runtime_size` *(tidak mengirim `SCM_RIGHTS` atau vararg)*.
  4. `d3dkmt_object_open`: buka `D3dkmtObject` lewat `req.global` atau `req.handle` shared object; untuk `D3DKMT_RESOURCE` wajib kecocokan ukuran buffer exact bila `max_size != 0` (`STATUS_INVALID_PARAMETER` bila beda), kembalikan `handle`, `global`, `runtime_size`, dan salin `runtime` ke vararg reply *(tidak mengirim `SCM_RIGHTS`; client memanggil `get_handle_fd` pada handle hasil)*.
  5. `d3dkmt_share_objects`: ambil fixed fields `(req.resource, req.mutex, req.sync)` dari request; jika `req.resource != 0` buat `D3dkmtSharedResource` (`DxgkSharedResource`), jika `req.resource == 0` buat `D3dkmtSharedSync` (`DxgkSharedSyncObject`) di `Namespace` (`OBJ_CASE_INSENSITIVE`).
  6. `d3dkmt_object_open_name`: buka `D3dkmtSharedSync` (`D3DKMT_SYNC`) atau `D3dkmtSharedResource` (`D3DKMT_RESOURCE`) berdasarkan nama di `Namespace`.
  7. `d3dkmt_mutex_acquire` / `d3dkmt_mutex_release` (persis `d3dkmt.c:740-795`):
     - `acquire` menggunakan loop dua-fase `(req.wait_handle, req.wait_status)`: jika `req.wait_status != 0` kembalikan `req.wait_status`; jika `mutex.abandoned` kembalikan `STATUS_ABANDONED` (`0x0000_0080`) **tanpa** mengambil kepemilikan; jika `key_value == req.key_value && owner.is_none()` ambil kepemilikan `owner = Some(current_tid)` dan kembalikan `STATUS_SUCCESS` + `fence_value`; jika sibuk atau key berbeda, pakai ulang `req.wait_handle` atau alokasikan handle `KeyedWait` baru dan kembalikan `STATUS_PENDING`. Bila keluar dengan status != `STATUS_PENDING` dan `req.wait_handle != 0`, lepaskan ref `KeyedWait`.
     - `release`: jika `mutex.abandoned` → `STATUS_ABANDONED`; jika `owner != Some(current_tid)` → `STATUS_INVALID_PARAMETER`; jika sah, perbarui `key_value = req.key_value`, `fence_value = req.fence_value`, lepaskan `owner`, set `abandoned = req.abandon != 0`, dan bangunkan `KeyedWait` yang cocok (atau semua bila `abandon != 0`).
     - **Cleanup saat thread exit:** seluruh `D3dkmtMutex` yang masih dimiliki thread tersebut ditandai `abandoned = true`, dilepas kepemilikannya, dan seluruh `KeyedWait`-nya disignalkan agar waiter melihat `STATUS_ABANDONED`.

---

### 6.10 `change.rs` — Directory Change Notifications (`inotify`) & Directory Cache (3 Opcode)

Meniru `server/change.c` (`10.262` req across all 15 targets!):
- **`DirectoryCache` (`get_directory_cache_entry` — `8.382` hit di 15/15 target!):**
  - Mengembalikan `(entry, free)` untuk direktori yang sudah dibuka di `FdCore` agar `ntdll.so` men-cache lookup nama file case-insensitive per direktori di sisi client dan menginvalidasinya saat ada perubahan.
- **`InotifyManager` (`read_directory_changes`, `read_change`):**
  - Satu `inotify` FD non-blocking (`inotify_init1(IN_NONBLOCK | IN_CLOEXEC)`) yang didaftarkan ke `epoll_fd` server (`EpollKind::ServerFd`).
  - Memetakan `wd (watch descriptor) → Vec<DirObjId>` untuk filter `FILE_NOTIFY_CHANGE_*` dan opsi `subtree` (rekursif best-effort hingga batas watch kernel).
  - Saat event `inotify` masuk dari `epoll`, baca `inotify_event`, ubah menjadi record `FILE_NOTIFY_INFORMATION` (`FILE_ACTION_ADDED`/`REMOVED`/`MODIFIED`/`RENAMED_OLD_NAME`/`RENAMED_NEW_NAME`, nama UTF-16LE), simpan ke buffer `Dir.events`, dan bangunkan `AsyncOp` yang menunggu di `read_directory_changes`.
  - `read_change`: ambil buffer `FILE_NOTIFY_INFORMATION` yang terkumpul ke vararg reply (atau `STATUS_NOTIFY_ENUM_DIR` jika buffer overflow).

---

### 6.11 `console.rs` — `\Device\ConDrv` Console Host Broker (1 Opcode + `IOCTL_CONDRV_*`)

Meniru `server/console.c`:
- **Objek:**
  - `\Device\ConDrv` (`ObjectKind::ConsoleDevice`, permanen) + symlink `\??\CON → \Device\ConDrv\Console`, `\??\CONIN$ → \Device\ConDrv\CurrentIn`, `\??\CONOUT$ → \Device\ConDrv\CurrentOut`.
  - Sub-path `lookup_name` pada `\Device\ConDrv`: `Server`, `Console`, `Reference`, `Input`, `Output`, `CurrentIn`, `CurrentOut`, `Connect`, `ScreenBuffer`.
  - `ConsoleServer` (dipegang `conhost.exe` atau mode bare-console dengan attached Unix TTY/pipe FD): memiliki antrean `HostIoctl` (`read_file`, `write_file`, `read_console`, `write_console`, `activate`, `init_output`, `close_output`, `flush`, `peek`, `ctrl_event`, `setup_input`, `bind_pid`, `get_process_list`) + `sync` object.
  - `Console` terikat ke `Process::console` (diwariskan ke child process saat `new_process` kecuali `DETACHED_PROCESS`/`CREATE_NEW_CONSOLE`).
- **1 Opcode (`get_next_console_request`) + `read`/`write`/`flush`/`ioctl`:**
  - `get_next_console_request`: menyelesaikan `HostIoctl` sebelumnya (jika `req.handle`/previous call ada, salin `out_data` ke `Iosb` & tuntaskan `AsyncOp` client), lalu pop `HostIoctl` berikutnya dari antrean `ConsoleServer` (atau kembalikan `STATUS_PENDING` jika kosong).
  - Untuk proses CUI tanpa `conhost.exe` (bare console / stdin-stdout diarahkan ke Unix pipe oleh launcher atau test harness), operasi `read`/`write` langsung memakai `attached Unix FD` / `alloc_file_handle` tanpa perlu memunculkan window `conhost.exe`!

---

### 6.12 `ptrace.rs` & `load_registry` — Anti-Cheat Memory/Context & Registry Hive Load (5 Opcode)

#### `ptrace.rs` (4 Opcode — `27.473` hit di 13 game)
1. `read_process_memory` (`11.832` hit, 9 game):
   - Cek akses `PROCESS_VM_READ` pada `req.handle`, pastikan target `unix_pid > 0` dan masih hidup.
   - **Fast path:** `libc::process_vm_readv(target_unix_pid, &local_iov, 1, &remote_iov, 1, 0)`. Jika berhasil penuh atau sebagian, kembalikan data di vararg (`STATUS_SUCCESS` atau `STATUS_PARTIAL_COPY` bila hanya sebagian byte terbaca).
   - **Fallback path:** jika `process_vm_readv` gagal (`ENOSYS`/`EPERM`/`ESRCH` selain `EFAULT`), lakukan `ptrace(PTRACE_ATTACH, tid)` → `waitpid` bounded → `/proc/<pid>/mem` `pread` (atau `PTRACE_PEEKDATA` aligned-word) → `ptrace(PTRACE_DETACH)`. Map `EPERM` → `STATUS_ACCESS_DENIED`, `EFAULT`/`EIO` → `STATUS_PARTIAL_COPY` / `STATUS_ACCESS_DENIED`.
2. `write_process_memory` (`343` hit, 8 game):
   - Cek akses `PROCESS_VM_WRITE` pada `req.handle`.
   - **Fast path:** `libc::process_vm_writev`.
   - **Fallback path:** jika `EFAULT`/`EPERM`/`ENOSYS` (termasuk kasus CoW/read-only code page patching yang sah di Windows `WriteProcessMemory` lewat `ptrace` seperti `ptrace.c:558-590`), lakukan `ptrace(PTRACE_ATTACH)` → `/proc/<pid>/mem` `pwrite` atau `PTRACE_POKEDATA` → `PTRACE_DETACH`.
   - Kembalikan `reply.written` (jumlah byte tertulis).
3. `get_thread_context` (`15.279` hit, 13 game) & `set_thread_context` (`19` hit, 2 game: `hi3`, `pgr`) — **Keputusan desain (penuh `v932` cooperative `SIGUSR1` + ptrace DR0..DR7):**
   - Cek `THREAD_GET_CONTEXT` / `THREAD_SET_CONTEXT`.
   - **Self-thread (`target == current`) & Debug Registers (`SERVER_CTX_DEBUG_REGISTERS`):**
     - Jika `req.flags & SERVER_CTX_DEBUG_REGISTERS != 0`:
       - Pada `get_thread_context`: jika `thread.system_regs & SERVER_CTX_DEBUG_REGISTERS == 0`, langsung set `ctx.flags |= SERVER_CTX_DEBUG_REGISTERS` (DR0..DR7 = 0) **tanpa ptrace** (persis `ptrace.c:605-610`). Jika `!= 0`, baca `DR0..DR3, DR6, DR7` via `PTRACE_PEEKUSER` pada offset `u_debugreg` (`offsetof(struct user, u_debugreg)` di x86_64 Linux = `848` byte, diverifikasi lewat C ABI test di `protocol_abi.rs`).
       - Pada `set_thread_context`: attach `ptrace` ke `thread.unix_tid`, tulis `DR7 = 0`, `DR0..DR3, DR6`, `DR7 | 0x55`, lalu `DR7` (workaround kernel Linux 2.6.33+ persis `ptrace.c:663-664`), set `thread.system_regs |= SERVER_CTX_DEBUG_REGISTERS`, lalu detach.
     - Jika `target == current` dan ada register non-debug: kembalikan `reply.self = 1` sehingga `ntdll.so` membaca/menulis context dirinya sendiri di userspace.
   - **Cross-thread Cooperative Suspend & Context Capture/Restore (`server/thread.c` + `select.rs`):**
     - Mengimplementasikan mekanisme penuh Wine `v932` agar `GetThreadContext(CONTEXT_FULL)` / `SetThreadContext` lintas-thread dan interupsi `APC_ASYNC_IO` identik 100% dengan C `wineserver`:
       - `ObjectKind::ThreadContext` (`struct context` waitable): memegang `status`, `regs: [ContextData; 2]` (native + WoW64), dan `sync`.
       - `stop_thread(thread)`: jika thread sedang berjalan di userspace (`unix_tid > 0`), kirim `SYS_tgkill(unix_pid, unix_tid, SIGUSR1)` agar signal handler `ntdll.so` masuk ke `select(SELECT_INTERRUPTIBLE | ...)` sambil membawa trailing `ContextData` varargs di `select_request`.
       - `select.rs` / `dispatch.rs`: parsing trailing `ContextData` varargs sesudah `SelectOp` di `select_request` (untuk melengkapi `ThreadContext` yang tertunda pada `get_thread_context` dan menangani `SELECT_COOPERATIVE_SUSPEND` / `suspend_thread` dua-fase `wait_handle`/`waited_handle`), serta menuliskan `ContextData` yang dimodifikasi ke trailing vararg `select_reply` untuk `set_thread_context`.
       - Ketika `get_thread_context` atau `set_thread_context` dipanggil pada thread lain: buat `ThreadContext`, antrekan ke `target.context_queue`, panggil `stop_thread(target)` (`tgkill(..., SIGUSR1)`), kembalikan `reply.handle` (waitable `ThreadContext`) + `STATUS_PENDING`; saat `target` masuk `select` membawa context-nya, isi `ThreadContext`, signal `ThreadContext`, lalu caller memanggil `get_thread_context`/`set_thread_context` fase ke-2 dengan `req.context` untuk mengambil hasil.
       - Mekanisme `tgkill(..., SIGUSR1)` yang sama juga dipakai `async_io.rs` ketika mengantrekan `APC_ASYNC_IO` ke thread target yang sedang berjalan di userspace.

#### `load_registry` (1 Opcode di `registry.rs` + `dispatch.rs`)
- Memeriksa privilege `SeRestorePrivilege` pada token thread saat ini (`TokenStore` Wave 3A); jika tidak punya → `STATUS_PRIVILEGE_NOT_HELD`.
- Mengambil `unix_fd` dari `req.file` (`ObjectKind::File` di `FdCore`), membaca isi file hive format Wine `.reg` (UTF-8/UTF-16 text hive yang sudah didukung parser `registry.rs`!), dan memuat seluruh subkey/value ke key target di `RegistryCore` (dibuat lewat `create_key` di bawah `objattr.rootdir`/`name`).

---

### 6.13 Pembersihan Minor Wave 3A yang Digabung ke Wave 3B

Keempat item minor yang dicatat di review akhir Wave 3A langsung dirapikan saat file terkait disentuh di Wave 3B:
1. `dispatch.rs`: pastikan abort `NewProcess` (anak tidak pernah start) tidak membocorkan `Key` handle count di `ObjectStore`.
2. `mod.rs`: hapus entri `timer_gens` untuk timer yang sudah dicancel & dihancurkan agar map tidak tumbuh tanpa batas.
3. `process.rs` / `thread.rs`: deduplikasi `prepare_named_slot` dan perbaiki `GET_THREAD_INFO_FLAG_LAST` saat hanya ada system threads.
4. `differential_oracle.rs`: tambahkan helper explicit sync-tier selection (tanpa hanya `.env_remove("PROTON_NO_NTSYNC")`) agar differential oracle Wave 3B juga memverifikasi Tier 2 (`fsync`) dan Tier 3 (`server-only`) secara terprogram.

---

## 7. Strategi Verifikasi & Gate Kelulusan Wave 3B

Wave 3B dianggap **LULUS** jika dan hanya jika seluruh 6 gerbang di bawah ini hijau pada commit akhir di branch `exp/phase3b-wineserver-io`:

1. **C-Header ABI Check (`protocol_abi.rs`):**
   - `cargo test --workspace` meluluskan seluruh test unit + ABI baru yang memverifikasi `sizeof` dan `offset_of!` seluruh struct Wave 3B (`IrpParams` beserta 9 varian nested, `PeImageInfo`, `AsyncData`, `D3dkmt*`, `ContextData`, `TcpConnection`, `UdpEndpoint`, serta offset `struct user::u_debugreg` Linux x86_64) terhadap `include/wine/server_protocol.h` & `<sys/user.h>`.
2. **Suite Integrasi Wire-Protocol Wave 3B (`wineserver-rs/tests/standalone_io_integration.rs`):**
   - Menguji seluruh 12 subsistem melalui protokol wire nyata (socket Unix + `SCM_RIGHTS` FD passing):
     - Regular file create/open/share-mode conflict/delete-on-close/rename/EOF/volume-info/byte-range lock+unlock+blocking wait.
     - Anonymous mapping + file mapping + PE32/PE32+ image mapping + `map_view`/`unmap_view` + `is_same_mapping` + `KUSER_SHARED_DATA` live clock update + `\NLS\NlsSectionLANG_INTL` + `\KernelObjects\__wine_session`.
     - NamedPipe byte-mode & message-mode: `create_named_pipe` → `FSCTL_PIPE_LISTEN` async → client `open_file_object` → `read`/`write`/`FSCTL_PIPE_PEEK`/`FSCTL_PIPE_TRANSCEIVE`/`FSCTL_PIPE_IMPERSONATE`/`FSCTL_PIPE_DISCONNECT` + `query_directory_file`.
     - Socket AFD loopback TCP (`create` → `bind` → `listen` → async `accept` + non-blocking `connect` → `send_socket` / `recv_socket` → `IOCTL_AFD_POLL` / `IOCTL_AFD_EVENT_SELECT` / `socket_get_events` → `shutdown`) + UDP + `get_tcp_connections`/`get_udp_endpoints`.
     - IOCP (`create_completion` → `add_completion` → `remove_completion` sync & async → `get_thread_completion` → `query_completion`) + `Job` ↔ `IoCompletion` notification on child process create & exit + `Fd` completion binding (`set_completion_info`, `add_fd_completion`, `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS`).
     - DeviceManager + Device + IRP round-trip (`create_device_manager` → `create_device` → client `open_file_object`/`ioctl`/`read`/`write` → `get_next_device_request` → `set_irp_result` → `get_async_result`) + `kernel_object_ptr` grab/release/handle.
     - D3DKMT (`create` + FD passing + `update` + `query` + `share_objects` + `open_name` + `mutex_acquire`/`release` keyed wakeup + thread-exit abandonment).
     - Directory change notification (`read_directory_changes` + buat/ubah/hapus file nyata → `read_change` menerima `FILE_NOTIFY_INFORMATION`) + `get_directory_cache_entry`.
     - Console (`\Device\ConDrv` server + `get_next_console_request` round-trip).
     - Ptrace & Cooperative Context (`read_process_memory` & `write_process_memory` pada child process nyata + `get_thread_context` fast-path & `set_thread_context` DR0..DR7 + multi-threaded `SIGUSR1` cooperative cross-thread `get_thread_context`/`set_thread_context` & `suspend_thread` two-phase `wait_handle`/`waited_handle`).
     - `load_registry` (dengan & tanpa `SeRestorePrivilege`).
3. **Differential Oracle vs C `wineserver` (`wineserver-rs/tests/differential_oracle.rs`):**
   - Menjalankan urutan request identik ke `dolphin-wineserver --standalone` dan `dist/dolphin-proton-0.3.0/files/bin/wineserver` dan membandingkan status, error code, dan reply payload pada: File + share-mode + lock, Mapping + PE image info, NamedPipe handshake, Socket AFD loopback, IOCP + Job completion, DeviceManager IRP, D3DKMT mutex, Change notify, dan `get_object_types` (memastikan 22 tipe identik).
   - Menjalankan oracle di minimal Tier 1 (`/dev/ntsync`) dan Tier 2/3 (`PROTON_NO_NTSYNC=1` & `WINEFSYNC=0`).
4. **Gate Boot PE Windows Nyata 100% `--standalone` (Keputusan desain — pre-seeded prefix agar bebas Wave 3C `rundll32`/`user32`):**
   - Prefix uji sementara di `/tmp/phase3b-standalone-test/` (tidak menyentuh `dist/` atau prefix game user!) **di-seed satu kali** oleh baseline C `wineserver` (`wineboot -u` untuk membuat struktur `drive_c`, `system.reg`, `user.reg`, `dosdevices/c:`, `dosdevices/z:`), lalu baseline C `wineserver` dimatikan total (`wineserver -k`, diverifikasi nol proses C `wineserver` berjalan).
   - Selanjutnya seluruh uji PE dijalankan **100% di atas `target/release/dolphin-wineserver --standalone`** (`DOLPHIN_WINESERVER_STANDALONE=1`) + `files/bin/wine` dari baseline dengan `WINEDLLOVERRIDES=wineboot.exe=d` untuk utilitas CLI (menghindari `ntdll/unix/env.c:1945` memicu `wineboot --init` → `rundll32.exe` → `user32.dll` Wave 3C):
     - `winepath.exe -w /tmp` → keluar `0`, output `Z:\tmp` (verifikasi full `ntdll` + `kernelbase` + `KUSER_SHARED_DATA` + `NlsSectionLANG_INTL` + PE loader + `create_file` + `alloc_file_handle` stdout!).
     - `reg.exe add HKCU\\Software\\DolphinTest /v Ping /d Pong /f` lalu `reg.exe query HKCU\\Software\\DolphinTest /v Ping` → keluar `0`, nilai `Pong` tersimpan & terbaca.
     - `services.exe` + `rpcss.exe` + `winedevice.exe`: boot & inisialisasi service/RPC/device manager tanpa crash/hang/opcode-Wave-3B-unimplemented (dengan batas waktu terkontrol & cek log tidak ada `STATUS_NOT_IMPLEMENTED` dari 80 opcode Wave 3B).
     - `cmd.exe /c echo DOLPHIN_3B_OK` (dengan `WINEDLLOVERRIDES=wineboot.exe,winex11.drv,winewayland.drv=d`): dicatat hasilnya — jika `user32` `DllMain` memanggil opcode Wave 3C (`get_thread_desktop`/`get_process_winstation`), catat secara eksak opcode Wave 3C yang terpukul agar menjadi baseline pembuka Wave 3C; tidak boleh gagal karena opcode Wave 3A/3B!
5. **Kualitas Kode & Batas ABI Release:**
   - `cargo clippy --workspace --all-targets -- -D warnings` → 0 warning.
   - `python3 scripts/gen-wineserver-protocol.py --check` → OK.
   - `readelf -d target/release/dolphin-wineserver` → `DT_NEEDED <= {libc.so.6, libgcc_s.so.1}`.
   - `readelf -V target/release/dolphin-wineserver` → max non-`WEAK` symbol `GLIBC_2.34`.
   - Zero leftover `/dev/shm/wine-*` setelah test selesai.
6. **Zero Regresi Jalur Proxy Eksisting:**
   - Verifikasi `git diff feat/deep-trim-size-optimization -- wineserver-rs/src/proxy.rs` kosong (0 baris berubah), plus smoke test proxy existing (`cargo test` + 1 game cepat jika diperlukan, tanpa mengubah `dist/dolphin-proton-0.3.0`).

---

## 8. Apa yang Diserahkan ke Implementer (*Left to the Builder*)

Detail berikut diserahkan sepenuhnya kepada implementer saat fase planning & coding (selama mematuhi kontrak protokol Wine `v932` dan acuan `build/src/wine-cachyos/server/*.c`):
- Struktur internal slab/freelist & tipe indeks baru (`FdId`, `AsyncId`, `IosbId`, `MappingId`, `PipeId`, `SockId`, `DevMgrId`, `IrpId`, `D3dkmtId`, `ConsoleId`).
- Pembagian sub-helper internal di dalam modul besar (`sock.rs`, `fd.rs`, `mapping.rs`, `named_pipe.rs`, `console.rs`) agar mudah dibaca & diuji.
- Pemetaan `errno → NTSTATUS` terpusat (`errno_to_ntstatus(err: i32) -> u32`) yang dipakai bersama seluruh modul Wave 3B, mengikuti `server/file.c:file_set_error()`.
- Strategi penomoran global handle `D3dkmt` & alamat virtual relokasi PE (`assign_map_address`).
- Urutan rinci task implementasi (~10–12 task) dalam dokumen rencana `writing-plans`.
