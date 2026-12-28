# Fase 3 — Wave 3B (`dolphin-wineserver --standalone` I/O, IPC, Memory, Device/D3DKMT & Anti-Cheat Ptrace) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Implement all `80` Wave 3B Wine `v932` opcodes (`22.22%` of live 14-game traffic; `195 / 312` = `95.58%` cumulative with Wave 3A) plus startup kernel objects (`\Device\*`, `\??\*`, `\NLS\NlsSectionLANG_INTL`, `\KernelObjects\__wine_user_shared_data`, `\KernelObjects\__wine_session`) and cooperative `SIGUSR1` thread context so real non-GUI Wine PE binaries (`winepath.exe`, `reg.exe`, `services.exe`, `rpcss.exe`, `winedevice.exe`) boot 100% on `dolphin-wineserver --standalone`.

**Architecture:** Extend `wineserver-rs/src/standalone/` with 12 entity-table modules (`fd.rs`, `file.rs`, `async_io.rs`, `completion.rs`, `mapping.rs`, `named_pipe.rs`, `sock.rs`, `device.rs`, `d3dkmt.rs`, `change.rs`, `console.rs`, `ptrace.rs`), wire `EpollKind::ServerFd = 5` and cooperative `SIGUSR1` context capture into `mod.rs`/`select.rs`/`thread.rs`, and keep Wine C `v932` (`build/src/wine-cachyos/server/*.c` + `server_protocol.h`) authoritative for wire framing and oracle parity. Legacy `proxy.rs` stays untouched.

**Tech Stack:** Rust 2024 (`wineserver-rs`, runtime dependency strictly `libc = "0.2"`, dev-dep `tempfile = "3.13"`), Linux `epoll` / `signalfd` / `SCM_RIGHTS` / `memfd_create` / `inotify` / `socketpair` / `process_vm_readv` / `process_vm_writev` / `ptrace` / `SYS_tgkill(SIGUSR1)`, C-header ABI verifier (`cc`), baseline Wine `files/bin/wine` + `files/bin/wineserver` oracle.

**Spec:** [2026-12-28-phase3b-wineserver-io-design.md](file:///home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton/docs/superpowers/specs/2026-12-28-phase3b-wineserver-io-design.md)

## Global Constraints

- **Isolated worktree:** Execute in a fresh git worktree `.worktrees/phase3b-wineserver-io` (`exp/phase3b-wineserver-io` branched from `feat/deep-trim-size-optimization` @ `6ec1f23`); never touch `main` (`b7fe999`), never push/tag, never modify `dist/dolphin-proton-0.3.0`, `~/.local/share/dolphin-launcher`, `scripts/e2e-games-test.py`, `scripts/build-wine.sh`, or `files/bin/wineserver`.
- **Protocol exactness:** Wine `SERVER_PROTOCOL_VERSION = 932`, `REQ_NB_REQUESTS = 312`, `MAX_REQUEST_SIZE = 64`; Wine C `v932` (`server_protocol.h` + `build/src/wine-cachyos/server/*.c`) is authoritative for wire framing, `SCM_RIGHTS` rules, and status codes.
- **Zero new runtime crate dependencies:** `wineserver-rs/Cargo.toml` `[dependencies]` MUST remain strictly `libc = "0.2"`.
- **Cross-distro ABI floor:** `target/release/dolphin-wineserver` MUST have `DT_NEEDED <= {libc.so.6, libgcc_s.so.1}` and hard dynamic symbol version `GLIBC <= 2.34` (any `GLIBC_2.39` symbol must carry `VER_FLG_WEAK` in `readelf -V`).
- **Cross-distro & hardware portability:** Zero GPU/CPU/audio/controller vendor code (`d3dkmt.rs` never opens `/dev/dri/*`); universal `epoll` (no mandatory `io_uring`); non-blocking pollable FDs; graceful handling of `ENOLCK`/`EOPNOTSUPP`/`ENOSYS`/`EXDEV`/`ENOSPC`/`EACCES` across ext4/Btrfs/ZFS/ntfs3/FUSE/Flatpak; Yama `ptrace_scope = 1` safe.
- **Zero proxy regression:** `wineserver-rs/src/proxy.rs` MUST have 0 lines changed.
- **Zero warnings:** `cargo clippy --workspace --all-targets -- -D warnings`, `python3 scripts/gen-wineserver-protocol.py --check`, and `cargo test --workspace` MUST pass cleanly.

## Review Focus

1. **Stale `epoll` FD reuse after closing a pollable server FD:** Removing a `Socket`, `PipeEnd`, or `inotify` FD must call `epoll_ctl_del` *before* dropping `OwnedFd`, and generational tags must discard any stale event already in the `epoll_wait` batch (pinned in Task 10 `stale_server_fd_epoll_generation_ignored`).
2. **`SCM_RIGHTS` `msg_fd` stream framing exactness:** Only `get_handle_fd` sends a `fd_msg` (`id = req.handle`) before its reply; `d3dkmt_object_open`/`query` and `create_mapping`/`open_file_object` must never send unsolicited `SCM_RIGHTS` FDs that desynchronize `ntdll.so` (pinned in Task 3 `get_handle_fd_sends_exact_scm_rights_msg` and Task 8 `d3dkmt_open_and_query_do_not_send_scm_rights`).
3. **Malformed/hostile PE images in `create_mapping(SEC_IMAGE)`:** Truncated files, huge/negative `e_lfanew`, invalid section counts, or integer overflow in virtual sizes must return `STATUS_INVALID_IMAGE_FORMAT` / `STATUS_INVALID_IMAGE_NOT_MZ` without panicking or excessive allocation (pinned in Task 4 `malformed_pe_headers_return_ntstatus_without_panic`).
4. **Non-hanging `ptrace` / Yama `ptrace_scope = 1` & fast-path debug registers:** `get_thread_context(SERVER_CTX_DEBUG_REGISTERS)` when `thread.system_regs == 0` must return zeroed `DR0..DR7` without `ptrace`, and `ptrace` attach/wait on an exiting or permission-denied thread must be bounded and never wedge the `epoll` loop (pinned in Task 9 `ptrace_exiting_target_and_fastpath_debug_regs_never_hang`).
5. **Abrupt process/thread EOF cleanup of all Wave 3B state:** Closing a client abruptly while holding byte-range file locks, `D3dkmtMutex`, pending `AsyncOp`s, `DeviceManager` IRPs, or `delete-on-close` files must release locks, abandon `D3dkmtMutex` (`STATUS_ABANDONED`), cancel asyncs, wake blocked waiters, unlink delete-on-close files, and leak zero FDs/handles (pinned in Task 10 `abrupt_exit_cleans_locks_asyncs_mutexes_and_delete_on_close`).

---

## File Structure

| Path | Action | Responsibility |
|---|---|---|
| `wineserver-rs/src/protocol.rs` | Modify | Wave 3B NTSTATUS codes, `errno_to_ntstatus`, `FILE_*`, `SEC_*`, `FSCTL_PIPE_*`, `IOCTL_AFD_*`, `IOCTL_CONDRV_*`, `D3DKMT_*`, `JOB_OBJECT_MSG_*`, `SERVER_CTX_*`, `AFD_POLL_*` constants |
| `wineserver-rs/tests/protocol_abi.rs` | Modify | C-header `sizeof`/`offsetof` probes for all Wave 3B structs (`IrpParams` + 9 nested variants, `PeImageInfo`, `AsyncData`, `ContextData`, `D3dkmt*`, `TcpConnection`, `UdpEndpoint`, Linux `u_debugreg`) |
| `wineserver-rs/src/standalone/object.rs` | Modify | Add Wave 3B `ObjectKind` variants + `DxgkSharedSyncObject`/`DxgkSharedResource` type descriptors while preserving 22-entry `ObjectTypeId::ALL` |
| `wineserver-rs/src/standalone/async_io.rs` | Create | `Iosb`, `AsyncOp`, `AsyncEngine`, `APC_ASYNC_IO`, `cancel_sync`, `cancel_async`, `get_async_result`, `set_async_direct_result` (4 opcodes) |
| `wineserver-rs/src/standalone/completion.rs` | Create | `CompletionPort`, `CompletionEngine`, `create_completion`, `open_completion`, `add_completion`, `remove_completion`, `get_thread_completion`, `query_completion` (6 opcodes) |
| `wineserver-rs/src/standalone/fd.rs` | Create | `FdCore`, `InodeTable`, Windows share-mode checks, delete-on-close, byte-range locks (with `ENOLCK`/`EOPNOTSUPP` fallback), completion binding, pollable FD registry, 16 `fd.c` opcodes |
| `wineserver-rs/src/standalone/file.rs` | Create | Regular file/dir open & create (`create_file`, `alloc_file_handle`, `lock_file`, `unlock_file`), SD ↔ POSIX mode, `\Device\Null` UnixDevice (4 opcodes) |
| `wineserver-rs/src/registry.rs` | Modify | Add `load_registry_from_fd` core helper for `load_registry` (1 opcode) |
| `wineserver-rs/src/standalone/mapping.rs` | Create | `MappingEngine`, `memfd_create`/temp-file anonymous backing, PE32/PE32+ header parser (`PeImageInfo`), `SharedMap`, ASLR base allocator, `MemoryView`, `load_intl_file()`, `UserSharedData` (`KUSER_SHARED_DATA`), `SessionShm` arena (`\KernelObjects\__wine_session`), 13 `mapping.c` opcodes |
| `wineserver-rs/src/standalone/named_pipe.rs` | Create | `\Device\NamedPipe`, `PipeServer`/`PipeEnd` (`socketpair` `SOCK_STREAM`/`SOCK_SEQPACKET`), `FSCTL_PIPE_*`, 3 `named_pipe.c` opcodes |
| `wineserver-rs/src/standalone/sock.rs` | Create | `\Device\Afd`, Winsock/AFD non-blocking state machine, `recv_socket`/`send_socket` readiness arbitration, `socket_get_events`, ICMP IDs, server-owned `get_tcp_connections`/`get_udp_endpoints`, all `IOCTL_AFD_*` (7 opcodes) |
| `wineserver-rs/src/standalone/device.rs` | Create | `DeviceManager`, `Device`, `DeviceFile`, `IrpCall` queue, `kernel_object_ptr` registry, 10 `device.c` opcodes |
| `wineserver-rs/src/standalone/console.rs` | Create | `\Device\ConDrv`, `Console`/`ConsoleServer`/`ScreenBuffer`/`ConsoleInput`/`ConsoleOutput`, `HostIoctl` queue, bare-console passthrough, `get_next_console_request` + `IOCTL_CONDRV_*` (1 opcode) |
| `wineserver-rs/src/standalone/d3dkmt.rs` | Create | Vendor-neutral `D3dkmtObject`, `D3dkmtMutex` (two-phase acquire, `STATUS_ABANDONED`, exit abandonment), `DxgkSharedResource` + `DxgkSharedSyncObject`, 8 `d3dkmt.c` opcodes |
| `wineserver-rs/src/standalone/change.rs` | Create | Single non-blocking `inotify` manager, `FILE_NOTIFY_INFORMATION` UTF-16LE encoding, `DirectoryCache`, 3 `change.c` opcodes |
| `wineserver-rs/src/standalone/ptrace.rs` | Create | `read_process_memory`/`write_process_memory` (`process_vm_*` + bounded `ptrace`/`/proc/pid/mem` fallback), `get_thread_context`/`set_thread_context` `DR0..DR7` (4 opcodes) |
| `wineserver-rs/src/standalone/select.rs` | Modify | Cooperative `SIGUSR1` suspend (`SELECT_COOPERATIVE_SUSPEND`), trailing `ContextData` varargs in `select_request`/`select_reply`, two-phase `suspend_thread`, `APC_ASYNC_IO` interruption |
| `wineserver-rs/src/standalone/process.rs` | Modify | Wire `Job ↔ IoCompletion`, `Process::views`/`exe_file`/`console`, `get_process_image_name`, Wave 3A minor cleanup (`prepare_named_slot`) |
| `wineserver-rs/src/standalone/thread.rs` | Modify | `Thread::system_regs`/`context_queue`/`completion_waiter`, `stop_thread()` (`tgkill(..., SIGUSR1)`), Wave 3A minor cleanup (`GET_THREAD_INFO_FLAG_LAST`) |
| `wineserver-rs/src/standalone/namespace.rs` | Modify | Startup `\Device\{NamedPipe, MailSlot, ConDrv, Null, Afd}` + `\??\{NUL, PIPE, MAILSLOT, CON, CONIN$, CONOUT$}` + device-relative `lookup_name` hook |
| `wineserver-rs/src/standalone/mod.rs` | Modify | `EpollKind::ServerFd = 5`, live `KUSER_SHARED_DATA` clock updates, startup kernel mappings, Wave 3B engine fields & teardown hooks, Wave 3A minor cleanup (`timer_gens`) |
| `wineserver-rs/src/standalone/dispatch.rs` | Modify | Dispatch all 80 Wave 3B opcodes + `get_handle_fd` `SCM_RIGHTS` + Wave 3A aborted `NewProcess` key-handle cleanup |
| `wineserver-rs/tests/standalone_io_integration.rs` | Create | End-to-end wire-protocol tests covering all 12 Wave 3B subsystems, `SCM_RIGHTS`, `epoll`, `SIGUSR1`, `ptrace`, `inotify`, `KUSER_SHARED_DATA`, `load_registry` |
| `wineserver-rs/tests/differential_oracle.rs` | Modify | Explicit Tier 1/2/3 sync selector + Wave 3B parity oracle vs baseline C `wineserver` |

---

### Task 1: Wave 3B Protocol Constants, C-Header ABI Probes, `ObjectKind` Expansion & Wave 3A Minor Cleanups

**Files:**
- Modify: `wineserver-rs/src/protocol.rs`
- Modify: `wineserver-rs/tests/protocol_abi.rs`
- Modify: `wineserver-rs/src/standalone/object.rs`
- Modify: `wineserver-rs/src/standalone/process.rs` (Wave 3A minor cleanup: `prepare_named_slot`)
- Modify: `wineserver-rs/src/standalone/thread.rs` (Wave 3A minor cleanup: `GET_THREAD_INFO_FLAG_LAST`)
- Modify: `wineserver-rs/src/standalone/mod.rs` (Wave 3A minor cleanup: `timer_gens` pruning)
- Modify: `wineserver-rs/src/standalone/dispatch.rs` (Wave 3A minor cleanup: aborted `NewProcess` key handle cleanup)

**Interfaces:**
- Consumes: `protocol_gen.rs` structs (`IrpParams`, `PeImageInfo`, `AsyncData`, `ContextData`, `D3dkmt*`, `TcpConnection`, `UdpEndpoint`), `ObjectStore`, `ObjectTypeId`, `ObjectKind` (`object.rs`).
- Produces:
  - In `protocol.rs`: `pub fn errno_to_ntstatus(err: i32) -> u32`, Wave 3B NTSTATUS codes (`STATUS_SHARING_VIOLATION`, `STATUS_DELETE_PENDING`, `STATUS_LOCK_NOT_GRANTED`, `STATUS_RANGE_NOT_LOCKED`, `STATUS_FILE_LOCK_CONFLICT`, `STATUS_END_OF_FILE`, `STATUS_PIPE_BUSY`, `STATUS_PIPE_DISCONNECTED`, `STATUS_PIPE_BROKEN`, `STATUS_PIPE_LISTENING`, `STATUS_PIPE_NOT_AVAILABLE`, `STATUS_PIPE_CLOSING`, `STATUS_PIPE_EMPTY`, `STATUS_CANCELLED`, `STATUS_DEVICE_NOT_READY`, `STATUS_NOT_SUPPORTED`, `STATUS_NOT_A_DIRECTORY`, `STATUS_FILE_IS_A_DIRECTORY`, `STATUS_DIRECTORY_NOT_EMPTY`, `STATUS_NOT_SAME_DEVICE`, `STATUS_INVALID_IMAGE_FORMAT`, `STATUS_INVALID_IMAGE_NOT_MZ`, `STATUS_IMAGE_NOT_AT_BASE`, `STATUS_IMAGE_MACHINE_TYPE_MISMATCH`, `STATUS_PARTIAL_COPY`, `STATUS_ABANDONED`, `STATUS_NOTIFY_ENUM_DIR`, `STATUS_NO_MORE_ENTRIES`, `STATUS_NOT_A_REPARSE_POINT`, `STATUS_PRIVILEGE_NOT_HELD`, `STATUS_PORT_DISCONNECTED`, `STATUS_CONNECTION_REFUSED`, `STATUS_CONNECTION_RESET`, `STATUS_ADDRESS_ALREADY_EXISTS`, `STATUS_INVALID_ADDRESS`, `STATUS_HOPLIMIT_EXCEEDED`, `STATUS_BUFFER_ALL_ZEROS`, etc.) and Wine C constants for `FILE_*`, `SEC_*`, `FSCTL_PIPE_*`, `IOCTL_AFD_*`, `IOCTL_CONDRV_*`, `D3DKMT_*`, `JOB_OBJECT_MSG_*`, `SERVER_CTX_*`, `AFD_POLL_*`.
  - In `object.rs`: `ObjectKind` variants `{ File(usize), Dir(usize), Mapping(usize), IoCompletion(usize), NamedPipeDevice, PipeServer(usize), PipeEnd(usize), MailslotDevice, SocketDevice, Socket(usize), ConsoleDevice, Console(usize), ConsoleServer(usize), ScreenBuffer(usize), ConsoleInput(usize), ConsoleOutput(usize), DeviceManager(usize), Device(usize), DeviceFile(usize), IrpCall(usize), D3dkmtObject(usize), D3dkmtMutex(usize), D3dkmtSharedSync(usize), D3dkmtSharedResource(usize), ThreadContext(usize), Async(usize), Iosb(usize) }` and `pub fn object_type_descriptor(kind: &ObjectKind, type_id: ObjectTypeId) -> (&'static str, u32, u32, GenericMap)` returning exact `DxgkSharedSyncObject`/`DxgkSharedResource` descriptors (`d3dkmt.c:145-245`) for `get_object_type` while keeping `ObjectTypeId::ALL.len() == 22` for `get_object_types`.

- [ ] **Step 1: Write failing ABI & unit tests**
  - Add `wave3b_struct_sizes_and_offsets_match_c_header` in `wineserver-rs/tests/protocol_abi.rs` verifying `sizeof`/`offsetof` against `server_protocol.h` & `<sys/user.h>` for `IrpParams` (and all 9 nested structs `IrpParamsCreate..IrpParamsCancel`), `PeImageInfo`, `AsyncData`, `ContextData`, `CreateFileRequest`/`Reply`, `CreateMappingRequest`/`Reply`, `MapViewRequest`, `MapImageViewRequest`, `CreateNamedPipeRequest`, `RecvSocketRequest`/`Reply`, `SendSocketRequest`/`Reply`, `CreateCompletionRequest`, `RemoveCompletionRequest`/`Reply`, `GetNextDeviceRequestReply`, `D3dkmtObjectCreateRequest`/`Reply`, `D3dkmtShareObjectsRequest`, `D3dkmtMutexAcquireRequest`/`Reply`, `ReadDirectoryChangesRequest`, `GetNextConsoleRequestRequest`/`Reply`, `TcpConnection`, `UdpEndpoint`, and Linux x86_64 `offsetof(struct user, u_debugreg) == 848`.
  - Add unit tests in `object.rs` (`dxgk_custom_type_descriptors_preserve_22_global_types`) and `protocol.rs` (`errno_to_ntstatus_core_mappings`).

- [ ] **Step 2: Run tests to verify failure**
  - Run: `cargo test -p wineserver-rs --test protocol_abi wave3b_struct_sizes_and_offsets_match_c_header`
  - Expected: FAIL (new test & helpers missing).

- [ ] **Step 3: Implement Wave 3B constants, ABI probes, `ObjectKind` expansion & Wave 3A cleanups**
  - Populate Wave 3B constants + `errno_to_ntstatus` in `wineserver-rs/src/protocol.rs` matching `server/file.c:file_set_error()` and Wine headers (`winternl.h`, `wine/afd.h`, `wine/condrv.h`, `d3dkmt.c`).
  - Expand `ObjectKind` and add `object_type_descriptor` in `wineserver-rs/src/standalone/object.rs` (update exhaustive matches in `dispatch.rs`/`thread.rs`/`select.rs` cleanly).
  - Apply the 4 Wave 3A minor cleanups from Spec §6.13 in `mod.rs` (`timer_gens.remove`), `dispatch.rs` (aborted `NewProcess` key-handle release), `process.rs` (`prepare_named_slot`), and `thread.rs` (`GET_THREAD_INFO_FLAG_LAST` on system threads).

- [ ] **Step 4: Verify all tests & clippy pass**
  - Run: `cargo test -p wineserver-rs --test protocol_abi && cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings`
  - Expected: PASS with 0 warnings.

- [ ] **Step 5: Commit**
  - Run: `git add wineserver-rs/src/protocol.rs wineserver-rs/tests/protocol_abi.rs wineserver-rs/src/standalone/{object,process,thread,mod,dispatch}.rs && git commit -m "feat(wineserver-rs): add Wave 3B protocol constants, C-ABI probes, ObjectKind variants, and 3A cleanups"`

---

### Task 2: `async_io.rs` & `completion.rs` — Async I/O, IOSB, IOCP (10 Opcodes) & `Job ↔ IoCompletion`

**Files:**
- Create: `wineserver-rs/src/standalone/async_io.rs`
- Create: `wineserver-rs/src/standalone/completion.rs`
- Modify: `wineserver-rs/src/standalone/process.rs` (wire `Job ↔ IoCompletion` port & lifecycle notifications)
- Modify: `wineserver-rs/src/standalone/thread.rs` (add `Thread::completion_waiter: Option<CompletionWaitState>` & `Thread::pending_completion: Option<CompletionPacket>`)
- Modify: `wineserver-rs/src/standalone/mod.rs` (export `pub mod async_io; pub mod completion;`)

**Interfaces:**
- Consumes: `ObjectStore`, `ObjectId`, `ObjectKind::IoCompletion`/`Async`/`Iosb`, `SyncEngine`, `SelectEngine`, `WaitWakeup`, `ProcessTable`, `ThreadTable`, `AsyncData` (`protocol_gen.rs`).
- Produces:
  - In `async_io.rs`:
    - `pub type IosbId = usize; pub type AsyncId = usize;`
    - `pub struct Iosb { pub obj: ObjectId, pub status: u32, pub result: u32, pub in_data: Vec<u8>, pub out_data: Vec<u8> }`
    - `pub enum AsyncQueueType { Read = 0, Write = 1, Wait = 2 }`
    - `pub struct AsyncEngine` with:
      - `pub fn create_async(&mut self, store: &mut ObjectStore, sync: &mut SyncEngine, tid: u32, fd_id: usize, queue_type: AsyncQueueType, data: AsyncData, in_data: Vec<u8>, direct_result: bool, completion: Option<AsyncCompletionInfo>, timeout_ns: Option<i64>) -> (AsyncId, ObjectId)`
      - `pub fn terminate_async(&mut self, id: AsyncId, status: u32, result: u32, out_data: Option<Vec<u8>>, store: &mut ObjectStore, sync: &mut SyncEngine, select: &mut SelectEngine, completions: &mut CompletionEngine, procs: &mut ProcessTable, threads: &mut ThreadTable) -> Vec<WaitWakeup>`
      - `pub fn handle_get_async_result(&mut self, cur_tid: u32, user_arg: u64, max_reply: usize, store: &mut ObjectStore) -> Result<(u32, u32, Vec<u8>), u32>`
      - `pub fn handle_set_async_direct_result(&mut self, req: &SetAsyncDirectResultRequest, store: &mut ObjectStore, sync: &mut SyncEngine, select: &mut SelectEngine, completions: &mut CompletionEngine, procs: &mut ProcessTable, threads: &mut ThreadTable) -> Result<(u32, Vec<WaitWakeup>), u32>`
      - `pub fn cancel_async_for_fd(&mut self, fd_id: usize, only_tid: Option<u32>, iosb_filter: u64, ...) -> (bool, Vec<WaitWakeup>)`
      - `pub fn cancel_sync_for_thread(&mut self, tid: u32, ...) -> Vec<WaitWakeup>`
      - `pub fn cancel_all_for_thread(&mut self, tid: u32, ...) -> Vec<WaitWakeup>`
      - `pub fn next_timeout_ns(&self) -> Option<i64>` and `pub fn expire_timeouts(&mut self, now_ns: i64, ...) -> Vec<WaitWakeup>`
  - In `completion.rs`:
    - `pub struct CompletionPacket { pub ckey: u64, pub cvalue: u64, pub status: u32, pub information: u64 }`
    - `pub struct CompletionEngine` with:
      - `pub fn create_completion(...) -> Result<u32, u32>`
      - `pub fn open_completion(...) -> Result<u32, u32>`
      - `pub fn add_completion_to_obj(&mut self, port_obj: ObjectId, pkt: CompletionPacket, store: &ObjectStore, sync: &mut SyncEngine, select: &mut SelectEngine, threads: &mut ThreadTable) -> Vec<WaitWakeup>`
      - `pub fn handle_add_completion(...) -> Result<Vec<WaitWakeup>, u32>`
      - `pub fn handle_remove_completion(...) -> Result<RemoveCompletionOutcome, u32>`
      - `pub fn handle_get_thread_completion(...) -> Result<CompletionPacket, u32>`
      - `pub fn handle_query_completion(...) -> Result<u32, u32>`
      - `pub fn cleanup_thread(&mut self, tid: u32, threads: &mut ThreadTable)`
  - In `process.rs`: `handle_set_job_completion_port` accepts `ObjectKind::IoCompletion` (`IO_COMPLETION_MODIFY_STATE`), and `notify_job_completion(completions, ...)` posts `JOB_OBJECT_MSG_NEW_PROCESS` (`6`), `JOB_OBJECT_MSG_EXIT_PROCESS` (`7`), `JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS` (`8`), and `JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO` (`4`).

- [ ] **Step 1: Write failing unit tests in `async_io.rs`, `completion.rs`, and `process.rs`**
  - Test `async_lifecycle_terminate_get_result_and_cancel`: create `AsyncOp`, verify `get_async_result` returns `STATUS_PENDING`, terminate with output payload, verify `APC_ASYNC_IO` / event signal / completion packet delivery, and verify `cancel_async` sets `STATUS_CANCELLED`.
  - Test `set_async_direct_result_requeue_and_complete`: verify `mark_pending != 0` vs completion with `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS`.
  - Test `completion_fifo_sync_and_async_waiter_handoff`: verify `add_completion` → `remove_completion` immediate pop, empty-queue `STATUS_PENDING` returning waiter handle + waking into `get_thread_completion`, and `query_completion` depth.
  - Test `job_completion_port_receives_new_exit_and_zero_messages`: verify `set_job_completion_port` with real `ObjectKind::IoCompletion`, process assign → `JOB_OBJECT_MSG_NEW_PROCESS`, exit → `JOB_OBJECT_MSG_EXIT_PROCESS` + `JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO`.

- [ ] **Step 2: Run tests to verify failure**
  - Run: `cargo test -p wineserver-rs --lib async_io && cargo test -p wineserver-rs --lib completion`
  - Expected: FAIL (modules do not exist).

- [ ] **Step 3: Implement `async_io.rs`, `completion.rs`, and `Job ↔ IoCompletion` wiring in `process.rs`/`thread.rs`**
  - Implement exact `server/async.c` and `server/completion.c` semantics (including `remove_completion` waiter object + `get_thread_completion` handoff and `set_async_direct_result` fast path).
  - Replace Wave 3A's `STATUS_OBJECT_TYPE_MISMATCH` placeholder in `process.rs::handle_set_job_completion_port` and post Job lifecycle messages on assign/exit.

- [ ] **Step 4: Run tests & clippy**
  - Run: `cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings`
  - Expected: PASS with 0 warnings.

- [ ] **Step 5: Commit**
  - Run: `git add wineserver-rs/src/standalone/{async_io,completion,process,thread,mod}.rs && git commit -m "feat(wineserver-rs): implement AsyncEngine, IoCompletion ports, and Job completion wiring"`

---

### Task 3: `fd.rs`, `file.rs` & `load_registry` — Unified `FdCore`, Inode Sharing, Byte-Range Locks & Regular Files (21 Opcodes)

**Files:**
- Create: `wineserver-rs/src/standalone/fd.rs`
- Create: `wineserver-rs/src/standalone/file.rs`
- Modify: `wineserver-rs/src/registry.rs` (add `load_registry_from_fd` core helper)
- Modify: `wineserver-rs/src/standalone/mod.rs` (export `pub mod fd; pub mod file;`)

**Interfaces:**
- Consumes: `ObjectStore`, `ObjectKind::{File, Dir}`, `Namespace`, `SyncEngine`, `SelectEngine`, `AsyncEngine`, `CompletionEngine`, `TokenStore`, `Process::take_pending_fd`, `Registry` (`registry.rs`).
- Produces:
  - In `fd.rs`:
    - `pub type FdId = usize;`
    - `pub enum FdOwner { RegularFile, Directory(usize), UnixDevice, Mapping(usize), PipeServer(usize), PipeEnd(usize), Socket(usize), DeviceFile(usize), Console(usize), ConsoleServer(usize), ScreenBuffer(usize), ConsoleInput(usize), ConsoleOutput(usize), D3dkmt(usize) }`
    - `pub struct FdCore` with:
      - `pub fn open_unix_fd(&mut self, root_fd: Option<FdId>, unix_path: &Path, nt_name: Vec<u16>, flags: i32, mode: u32, access: u32, sharing: u32, options: u32, owner: FdOwner, sync: &mut SyncEngine) -> Result<FdId, u32>`
      - `pub fn create_anonymous_fd(&mut self, unix_fd: OwnedFd, owner: FdOwner, options: u32, cacheable: bool, sync: &mut SyncEngine) -> FdId`
      - `pub fn alloc_pseudo_fd(&mut self, owner: FdOwner, options: u32, sync: &mut SyncEngine) -> FdId`
      - `pub fn dup_fd_for_mapping(&mut self, orig: FdId, access: u32, sharing: u32, sync: &mut SyncEngine) -> Result<FdId, u32>`
      - `pub fn get_unix_fd(&self, fd_id: FdId) -> Option<RawFd>`
      - `pub fn get_nt_name(&self, fd_id: FdId) -> &[u16]`
      - `pub fn get_unix_name(&self, fd_id: FdId) -> Option<&[u8]>`
      - `pub fn get_fd_info_for_wire(&self, fd_id: FdId) -> Result<(RawFd, i32, i32, u32, u32), u32>` (for `get_handle_fd` `SCM_RIGHTS` reply)
      - `pub fn set_poll_events(&mut self, fd_id: FdId, events: i32)` and `pub fn drain_epoll_ops(&mut self) -> Vec<FdEpollOp>` (`Add`/`Mod`/`Del` emitted so `mod.rs` updates `epoll_fd` before FD close!)
      - `pub fn lock_fd(&mut self, pid: u32, fd_id: FdId, start: u64, count: u64, shared: bool, wait: bool, store: &mut ObjectStore, sync: &mut SyncEngine) -> Result<Option<ObjectId>, u32>`
      - `pub fn unlock_fd(&mut self, pid: u32, fd_id: FdId, start: u64, count: u64, sync: &mut SyncEngine, select: &mut SelectEngine) -> Result<Vec<WaitWakeup>, u32>`
      - `pub fn close_fd(&mut self, fd_id: FdId, pid_opt: Option<u32>, sync: &mut SyncEngine, select: &mut SelectEngine) -> Vec<WaitWakeup>` (runs delete-on-close `unlink` on last inode ref, removes locks, queues `FdEpollOp::Del`)
      - `pub fn remove_process_locks(&mut self, pid: u32, sync: &mut SyncEngine, select: &mut SelectEngine) -> Vec<WaitWakeup>`
      - Handlers for `get_handle_unix_name`, `flush`, `get_file_info`, `get_volume_info`, `set_completion_info`, `add_fd_completion`, `set_fd_completion_mode`, `set_fd_disp_info`, `set_fd_name_info`, `set_fd_eof_info`.
  - In `file.rs`:
    - `pub fn handle_create_file(...) -> Result<u32, u32>` (regular files & directories, dispositions `FILE_CREATE`..`FILE_SUPERSEDE`, SD↔mode)
    - `pub fn handle_alloc_file_handle(...) -> Result<u32, u32>` (consumes `process.take_pending_fd(req.fd)`)
    - `pub fn open_unix_device_file(...) -> Result<ObjectId, u32>` (for `\Device\Null` → `/dev/null`)
  - In `registry.rs`:
    - `pub fn load_registry_from_fd(&mut self, target_key: KeyId, unix_fd: RawFd) -> Result<(), u32>`

- [ ] **Step 1: Write failing unit tests in `fd.rs`, `file.rs`, and `registry.rs`**
  - Test `share_mode_conflict_and_delete_on_close`: open file without `FILE_SHARE_WRITE` → second write open fails with `STATUS_SHARING_VIOLATION`; `set_fd_disp_info(unlink=true)` unlinks file on last close.
  - Test `byte_range_lock_overlap_wait_and_enlock_resilience`: exclusive vs shared lock overlap returns `STATUS_LOCK_NOT_GRANTED`, blocking `lock_fd(wait=true)` returns waitable event signaled by `unlock_fd`, and process cleanup releases all locks.
  - Test `set_fd_name_info_rename_and_eof_truncate`: rename updates `unix_name` & `nt_name`, `set_fd_eof_info` truncates/extends file size, `get_volume_info` populates `FileFsAttributeInformation`/`FileFsSizeInformation`.
  - Test `get_handle_fd_sends_exact_scm_rights_msg` **(Review Focus #2)**: verify `get_fd_info_for_wire` yields valid `RawFd`, `type_`, `cacheable`, `access`, `options`, and `send_server_fd_to_client` + receive round-trip delivers matching `id == req.handle` and valid dup'd FD over a Unix socketpair.
  - Test `load_registry_from_fd_parses_reg_hive`: write a `.reg` hive to a temp file, call `load_registry_from_fd`, verify subkeys and values are loaded into target `KeyId`.

- [ ] **Step 2: Run tests to verify failure**
  - Run: `cargo test -p wineserver-rs --lib fd && cargo test -p wineserver-rs --lib file`
  - Expected: FAIL (modules missing).

- [ ] **Step 3: Implement `fd.rs`, `file.rs`, and `registry.rs::load_registry_from_fd`**
  - Follow `server/fd.c` and `server/file.c` inode/share-mode/lock/delete-on-close/rename/EOF/volume-info logic; treat POSIX `fcntl(F_SETLK)` `ENOLCK`/`EOPNOTSUPP`/`ENOSYS` as non-fatal while keeping server lock table authoritative.
  - Reuse `registry.rs`'s existing `.reg` parser for `load_registry_from_fd`.

- [ ] **Step 4: Run tests & clippy**
  - Run: `cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings`
  - Expected: PASS with 0 warnings.

- [ ] **Step 5: Commit**
  - Run: `git add wineserver-rs/src/standalone/{fd,file,mod}.rs wineserver-rs/src/registry.rs && git commit -m "feat(wineserver-rs): implement FdCore, regular files, byte-range locks, and load_registry"`

---

### Task 4: `mapping.rs` — Sections, PE32/PE32+ Parser, `MemoryView` & 3 Startup Kernel Mappings (13 Opcodes)

**Files:**
- Create: `wineserver-rs/src/standalone/mapping.rs`
- Modify: `wineserver-rs/src/standalone/process.rs` (add `Process::views: Vec<MemoryView>`, `exe_file: Option<FdId>`, update `get_process_image_name` & `free_mapped_views`)
- Modify: `wineserver-rs/src/standalone/mod.rs` (export `pub mod mapping;`)

**Interfaces:**
- Consumes: `FdCore`, `FdId`, `ObjectStore`, `ObjectKind::Mapping`, `Namespace`, `ProcessTable`, `PeImageInfo` (`protocol_gen.rs`).
- Produces:
  - In `mapping.rs`:
    - `pub type MappingId = usize;`
    - `pub struct MemoryView { pub base: u64, pub size: u64, pub start: u64, pub flags: u32, pub fd: Option<FdId>, pub committed: Option<usize>, pub shared: Option<usize>, pub image: PeImageInfo, pub builtin_name: Vec<u16> }`
    - `pub struct UserSharedData { ... }` with `pub fn create_user_data_mapping(...) -> io::Result<(ObjectId, Self)>` and `pub fn update_time(&mut self, current_nt_ticks: i64, monotonic_ns: i64)` (atomic `High2Time`/`LowPart`/`High1Time` release stores matching `fd.c:380-430`).
    - `pub struct SessionShm { ... }` with `pub fn create_session_mapping(...) -> io::Result<(ObjectId, Self)>`, `pub fn alloc_shared_object(&mut self, shm_size: usize) -> Option<SharedObjRef>`, `pub fn free_shared_object(...)` (foundation ready for Wave 3C GUI SHM!).
    - `pub fn load_intl_mapping(prefix: &Path, server_dir: &Path, allow_synthetic: bool, ...) -> io::Result<ObjectId>` (locates `l_intl.nls` in prefix / `<exe_dir>/../share/wine/nls` / `<exe_dir>/../../share/wine/nls` / system dirs / `WINEBUILDDIR`, binds `\NLS\NlsSectionLANG_INTL`).
    - `pub fn parse_pe_image_info(unix_fd: RawFd) -> Result<(PeImageInfo, Vec<u8>, bool), u32>` (zero-panic PE32/PE32+ parser returning `(PeImageInfo, export_dll_name, has_shared_sections)`).
    - `pub struct MappingEngine` with handlers for all 13 `mapping.c` opcodes: `create_mapping`, `open_mapping`, `get_mapping_info`, `get_image_map_address`, `map_view`, `map_image_view`, `map_builtin_view`, `get_image_view_info`, `unmap_view`, `get_mapping_committed_range`, `add_mapping_committed_range`, `is_same_mapping`, `get_mapping_filename`, plus `free_process_views`.

- [ ] **Step 1: Write failing unit tests in `mapping.rs`**
  - Test `anonymous_and_file_mapping_committed_ranges`: `create_mapping` (anonymous via `memfd_create`/fallback + `SEC_RESERVE`), `add_mapping_committed_range` merging adjacent ranges, `get_mapping_committed_range`, `map_view`, `is_same_mapping`, `unmap_view`.
  - Test `pe32_and_pe64_header_parser_and_dynamic_reloc`: construct valid minimal PE32 & PE32+ binaries (and also parse a real Wine PE from `dist/dolphin-proton-0.3.0/files/lib/wine/x86_64-windows/winepath.exe` when present), assert `PeImageInfo` fields (`machine`, `base`, `entry_point`, `map_size`, `subsystem`, `dll_charact`), `get_image_map_address`, `map_image_view` (`STATUS_IMAGE_NOT_AT_BASE`), `get_mapping_filename`.
  - Test `malformed_pe_headers_return_ntstatus_without_panic` **(Review Focus #3)**: feed empty file, non-MZ header, `e_lfanew = 0x7FFF_FFFF`, `e_lfanew = -1`, `NumberOfSections = 65535`, and truncated optional header to `parse_pe_image_info`; assert clean `STATUS_INVALID_IMAGE_NOT_MZ` / `STATUS_INVALID_IMAGE_FORMAT` with 0 panics.
  - Test `user_shared_data_and_session_shm_live_updates`: create `UserSharedData`, call `update_time()`, `mmap` the backing FD read-only as a simulated client and verify `SystemTime`/`InterruptTime`/`TickCount`/`NtMajorVersion == 10` update live; create `SessionShm`, allocate & free a `shared_object_t` slot and verify even seqlock + non-zero `id`.

- [ ] **Step 2: Run tests to verify failure**
  - Run: `cargo test -p wineserver-rs --lib mapping`
  - Expected: FAIL (`mapping` module missing).

- [ ] **Step 3: Implement `mapping.rs` and `Process::views` integration in `process.rs`**
  - Implement all 13 `mapping.c` opcodes, `memfd_create` with unlinked temp-file fallback in `server_dir`, `SharedMap`, ASLR base allocator, `UserSharedData`, `SessionShm`, and `load_intl_mapping`.
  - Update `process.rs` so `map_image_view` populates `process.image`, `process.image_info`, `process.machine`, and `thread.entry_point` on the initial executable view, and `get_process_image_name` returns it.

- [ ] **Step 4: Run tests & clippy**
  - Run: `cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings`
  - Expected: PASS with 0 warnings.

- [ ] **Step 5: Commit**
  - Run: `git add wineserver-rs/src/standalone/{mapping,process,mod}.rs && git commit -m "feat(wineserver-rs): implement MappingEngine, PE parser, MemoryViews, KUSER_SHARED_DATA, and SessionShm"`

---

### Task 5: `named_pipe.rs` — `\Device\NamedPipe`, `PipeServer`/`PipeEnd` & `FSCTL_PIPE_*` (3 Opcodes + IOCTLs)

**Files:**
- Create: `wineserver-rs/src/standalone/named_pipe.rs`
- Modify: `wineserver-rs/src/standalone/mod.rs` (export `pub mod named_pipe;`)

**Interfaces:**
- Consumes: `FdCore`, `AsyncEngine`, `CompletionEngine`, `ObjectStore`, `ObjectKind::{NamedPipeDevice, PipeServer, PipeEnd}`, `Namespace`, `SyncEngine`, `SelectEngine`, `TokenStore`, `ProcessTable`, `ThreadTable`.
- Produces:
  - In `named_pipe.rs`:
    - `pub struct NamedPipeEngine` with:
      - `pub fn handle_create_named_pipe(...) -> Result<u32, u32>`
      - `pub fn handle_set_named_pipe_info(...) -> Result<(), u32>`
      - `pub fn handle_query_directory_file(...) -> Result<Vec<u8>, u32>`
      - `pub fn open_pipe_client(&mut self, pipe_name: &[u16], access: u32, sharing: u32, options: u32, ...) -> Result<(ObjectId, Vec<WaitWakeup>), u32>` (connects `socketpair`, wakes async `FSCTL_PIPE_LISTEN`)
      - `pub fn handle_pipe_ioctl(&mut self, obj: ObjectId, code: u32, async_id: Option<AsyncId>, in_data: &[u8], max_out: usize, ...) -> Result<(u32, Vec<u8>, Vec<WaitWakeup>), u32>` (`FSCTL_PIPE_{LISTEN,DISCONNECT,WAIT,PEEK,TRANSCEIVE,IMPERSONATE,GET_CONNECTION_ATTRIBUTE,QUERY_CLIENT_PROCESS}`)
      - `pub fn handle_pipe_read / write / flush / get_file_info / on_poll_event / close_pipe_obj`

- [ ] **Step 1: Write failing unit tests in `named_pipe.rs`**
  - Test `pipe_byte_and_message_mode_handshake_peek_transceive`: create message-mode pipe (`SOCK_SEQPACKET`), queue async `FSCTL_PIPE_LISTEN`, connect client via `open_pipe_client` → verify `LISTEN` completes `STATUS_SUCCESS`, write message, `FSCTL_PIPE_PEEK` sees available bytes without consuming, read exact message, `FSCTL_PIPE_TRANSCEIVE` round-trips, `FSCTL_PIPE_DISCONNECT` transitions state & sends `STATUS_PIPE_BROKEN` to peer.
  - Test `pipe_wait_impersonate_and_query_directory`: test `FSCTL_PIPE_WAIT` waking when a new server instance becomes available, `FSCTL_PIPE_IMPERSONATE` duplicating client token onto server thread via `TokenStore`, and `query_directory_file` listing active pipe names.

- [ ] **Step 2: Run tests to verify failure**
  - Run: `cargo test -p wineserver-rs --lib named_pipe`
  - Expected: FAIL (`named_pipe` module missing).

- [ ] **Step 3: Implement `named_pipe.rs`**
  - Implement `PipeServer`/`PipeEnd` state machine (`LISTENING`, `CONNECTED`, `DISCONNECTED`, `CLOSING`), `socketpair(AF_UNIX, SOCK_STREAM|SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC)`, `FSCTL_PIPE_*`, `query_directory_file`, and `epoll` poll callback.

- [ ] **Step 4: Run tests & clippy**
  - Run: `cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings`
  - Expected: PASS with 0 warnings.

- [ ] **Step 5: Commit**
  - Run: `git add wineserver-rs/src/standalone/{named_pipe,mod}.rs && git commit -m "feat(wineserver-rs): implement NamedPipeEngine and FSCTL_PIPE_* ioctls"`

---

### Task 6: `sock.rs` — `\Device\Afd` Winsock State Machine & `IOCTL_AFD_*` (7 Opcodes + IOCTLs)

**Files:**
- Create: `wineserver-rs/src/standalone/sock.rs`
- Modify: `wineserver-rs/src/standalone/mod.rs` (export `pub mod sock;`)

**Interfaces:**
- Consumes: `FdCore`, `AsyncEngine`, `CompletionEngine`, `ObjectStore`, `ObjectKind::{SocketDevice, Socket}`, `SyncEngine`, `SelectEngine`, `ProcessTable`, `ThreadTable`, `TcpConnection`, `UdpEndpoint`.
- Produces:
  - In `sock.rs`:
    - `pub struct SocketEngine` with:
      - `pub fn open_socket_endpoint(...) -> Result<ObjectId, u32>` (`\Device\Afd\Endpoint` / `\Device\Afd\AsyncConnectHlp`)
      - `pub fn handle_recv_socket(...) -> Result<(RecvSocketReply, Vec<WaitWakeup>), u32>` (Wine C `v932` readiness arbitration: `STATUS_ALERTED` / `STATUS_PENDING` / `STATUS_DEVICE_NOT_READY`)
      - `pub fn handle_send_socket(...) -> Result<(SendSocketReply, Vec<WaitWakeup>), u32>` (Wine C `v932` readiness arbitration)
      - `pub fn handle_socket_get_events(...) -> Result<SocketGetEventsReply, u32>`
      - `pub fn handle_socket_send_icmp_id / handle_socket_get_icmp_id`
      - `pub fn handle_get_tcp_connections / handle_get_udp_endpoints` (server-owned `Socket` handle enumeration matching `sock.c:4673-4759`)
      - `pub fn handle_socket_ioctl(...) -> Result<(u32, Vec<u8>, Vec<WaitWakeup>), u32>` (all `IOCTL_AFD_*` listed in Spec §6.7)
      - `pub fn on_poll_event(&mut self, sock_id: usize, revents: i32, ...) -> Vec<WaitWakeup>`
      - `pub fn close_socket(&mut self, sock_id: usize, ...)`

- [ ] **Step 1: Write failing unit tests in `sock.rs`**
  - Test `afd_tcp_loopback_lifecycle_poll_and_event_select`: create listener & client sockets via `IOCTL_AFD_WINE_CREATE`, `IOCTL_AFD_BIND(127.0.0.1:0)`, `IOCTL_AFD_GETSOCKNAME`, `IOCTL_AFD_LISTEN`, `IOCTL_AFD_EVENT_SELECT`, non-blocking `IOCTL_AFD_WINE_CONNECT`, `on_poll_event`, `IOCTL_AFD_WINE_ACCEPT` / `ACCEPT_INTO`, `send_socket`/`recv_socket` readiness (`STATUS_ALERTED` & `STATUS_PENDING`), `socket_get_events`, `IOCTL_AFD_POLL`, and `IOCTL_AFD_WINE_SHUTDOWN`.
  - Test `afd_sockopts_icmp_and_tcp_udp_table_enum`: verify `SO_RCVBUF`/`SO_SNDBUF`/`SO_REUSEADDR`/`SO_RCVTIMEO`/`FIONBIO`/`IP_RECVECN`/`IPV6_RECVTCLASS`, `socket_send_icmp_id`/`socket_get_icmp_id`, and `get_tcp_connections`/`get_udp_endpoints` returning exact server-owned sockets with `owner == process.pid` and `STATUS_BUFFER_TOO_SMALL` when reply buffer is too small.

- [ ] **Step 2: Run tests to verify failure**
  - Run: `cargo test -p wineserver-rs --lib sock`
  - Expected: FAIL (`sock` module missing).

- [ ] **Step 3: Implement `sock.rs`**
  - Follow `build/src/wine-cachyos/server/sock.c` state transitions, `AFD_POLL_*` bit mapping, Winsock `sockaddr` ↔ Linux `sockaddr` translation (`AF_INET`/`AF_INET6`/`AF_UNIX`), `recv_socket`/`send_socket` readiness arbitration (`sock.c:4289-4481`), and server-owned TCP/UDP enumeration (`sock.c:4673-4759`). Ensure `IOCTL_AFD_WINE_MESSAGE_SELECT` stores `(window, msg)` cleanly without panicking before Wave 3C.

- [ ] **Step 4: Run tests & clippy**
  - Run: `cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings`
  - Expected: PASS with 0 warnings.

- [ ] **Step 5: Commit**
  - Run: `git add wineserver-rs/src/standalone/{sock,mod}.rs && git commit -m "feat(wineserver-rs): implement AFD SocketEngine and IOCTL_AFD_* state machine"`

---

### Task 7: `device.rs` & `console.rs` — Kernel Device/IRP Broker & `\Device\ConDrv` (11 Opcodes + IOCTLs)

**Files:**
- Create: `wineserver-rs/src/standalone/device.rs`
- Create: `wineserver-rs/src/standalone/console.rs`
- Modify: `wineserver-rs/src/standalone/process.rs` (add `Process::console: Option<ObjectId>` + inheritance on `new_process`)
- Modify: `wineserver-rs/src/standalone/mod.rs` (export `pub mod device; pub mod console;`)

**Interfaces:**
- Consumes: `FdCore`, `AsyncEngine`, `CompletionEngine`, `ObjectStore`, `ObjectKind::{DeviceManager, Device, DeviceFile, IrpCall, ConsoleDevice, Console, ConsoleServer, ScreenBuffer, ConsoleInput, ConsoleOutput}`, `Namespace`, `SyncEngine`, `SelectEngine`, `ProcessTable`, `ThreadTable`, `IrpParams`, `IrpType`.
- Produces:
  - In `device.rs`:
    - `pub struct DeviceEngine` with all 10 `device.c` handlers (`create_device_manager`, `create_device`, `delete_device`, `get_next_device_request`, `set_irp_result`, `get_kernel_object_ptr`, `set_kernel_object_ptr`, `grab_kernel_object`, `release_kernel_object`, `get_kernel_object_handle`), plus `open_device_file`, `queue_device_irp` (for `create`/`read`/`write`/`flush`/`ioctl`/`get_volume_info`/`close`), and `cleanup_device_manager`.
  - In `console.rs`:
    - `pub struct ConsoleEngine` with `lookup_condrv_subpath` (`Server`, `Console`, `Reference`, `Input`, `Output`, `CurrentIn`, `CurrentOut`, `Connect`, `ScreenBuffer`), `open_console_object`, `handle_get_next_console_request`, `handle_console_read`/`write`/`flush`/`ioctl` (`IOCTL_CONDRV_*`), bare-console Unix FD passthrough, and `cleanup_process_console`.

- [ ] **Step 1: Write failing unit tests in `device.rs` and `console.rs`**
  - Test `device_manager_irp_roundtrip_and_kernel_obj_ptrs`: create `DeviceManager` + named `Device` (`\Device\TestDev`), open `DeviceFile` (queues `IrpType::Create`), verify `get_next_device_request` pops IRP + signals manager, `set_irp_result` completes async with output payload; test `IRP_MJ_DEVICE_CONTROL` + `set/get/grab/release/handle` kernel object ptr lifecycle + `delete_device` cancelling pending IRPs.
  - Test `condrv_server_ioctl_queue_and_bare_console_passthrough`: open `\Device\ConDrv\Server`, bind `Console`, send `IOCTL_CONDRV_WRITE_FILE` & `READ_FILE` → verify `get_next_console_request` receives request and completes previous `Iosb`; test bare-console mode attached to Unix pipe FD.

- [ ] **Step 2: Run tests to verify failure**
  - Run: `cargo test -p wineserver-rs --lib device && cargo test -p wineserver-rs --lib console`
  - Expected: FAIL (modules missing).

- [ ] **Step 3: Implement `device.rs`, `console.rs`, and `Process::console` inheritance**
  - Match `server/device.c` `IrpParams` union layouts and `server/console.c` `IOCTL_CONDRV_*` + `get_next_console_request` previous-request completion semantics.

- [ ] **Step 4: Run tests & clippy**
  - Run: `cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings`
  - Expected: PASS with 0 warnings.

- [ ] **Step 5: Commit**
  - Run: `git add wineserver-rs/src/standalone/{device,console,process,mod}.rs && git commit -m "feat(wineserver-rs): implement DeviceEngine IRP broker and ConDrv ConsoleEngine"`

---

### Task 8: `d3dkmt.rs` & `change.rs` — Vendor-Neutral D3DKMT Broker & `inotify` Directory Change/Cache (11 Opcodes)

**Files:**
- Create: `wineserver-rs/src/standalone/d3dkmt.rs`
- Create: `wineserver-rs/src/standalone/change.rs`
- Modify: `wineserver-rs/src/standalone/mod.rs` (export `pub mod d3dkmt; pub mod change;`)

**Interfaces:**
- Consumes: `FdCore`, `AsyncEngine`, `ObjectStore`, `ObjectKind::{Dir, D3dkmtObject, D3dkmtMutex, D3dkmtSharedSync, D3dkmtSharedResource}`, `Namespace`, `SyncEngine`, `SelectEngine`, `Process::take_pending_fd`.
- Produces:
  - In `d3dkmt.rs`:
    - `pub struct D3dkmtEngine` with all 8 `d3dkmt.c` handlers (`d3dkmt_object_create`, `d3dkmt_object_update`, `d3dkmt_object_query`, `d3dkmt_object_open`, `d3dkmt_share_objects`, `d3dkmt_object_open_name`, `d3dkmt_mutex_acquire`, `d3dkmt_mutex_release`), global handle encoding `(index << 6) | 0x4000_0000 | 2`, `get_fd_id` (so `get_handle_fd` serves the underlying `unix_fd`), and `abandon_thread_mutexes(tid, ...) -> Vec<WaitWakeup>`.
  - In `change.rs`:
    - `pub struct ChangeEngine` with `inotify_raw_fd() -> Option<RawFd>`, `register_dir_obj`, `unregister_dir_obj`, `handle_get_directory_cache_entry`, `handle_read_directory_changes`, `handle_read_change`, `on_inotify_readable(...) -> Vec<WaitWakeup>`.

- [ ] **Step 1: Write failing unit tests in `d3dkmt.rs` and `change.rs`**
  - Test `d3dkmt_open_and_query_do_not_send_scm_rights` **(Review Focus #2)**: create `D3DKMT_RESOURCE` with `unix_fd` + runtime blob, call `d3dkmt_object_update` (runtime-only), `d3dkmt_object_query` (returns `runtime_size` only), `d3dkmt_object_open` (exact-size check for `RESOURCE`, returns `handle` + `global` + `runtime`, and `get_fd_id` returns the attached `FdId` for `get_handle_fd`), `d3dkmt_share_objects` creating both `DxgkSharedResource` and `DxgkSharedSyncObject`, and `d3dkmt_object_open_name`.
  - Test `d3dkmt_keyed_mutex_two_phase_acquire_release_and_abandon`: acquire key 0, second thread tries key 1 → `STATUS_PENDING` + `wait_handle`, release to key 1 with `fence_value = 42` wakes thread 2 → second-phase acquire succeeds with `fence_value == 42`; thread exit while holding mutex marks `abandoned = true`, wakes waiter, and subsequent acquire returns `STATUS_ABANDONED` (`0x80`) without granting ownership.
  - Test `inotify_dir_change_and_cache_entry`: open temp dir, `get_directory_cache_entry`, queue `read_directory_changes`, create + rename + remove real files in temp dir, invoke `on_inotify_readable`, assert `read_change` returns valid `FILE_NOTIFY_INFORMATION` UTF-16LE records (`FILE_ACTION_ADDED`, `RENAMED_OLD_NAME`, `RENAMED_NEW_NAME`, `REMOVED`).

- [ ] **Step 2: Run tests to verify failure**
  - Run: `cargo test -p wineserver-rs --lib d3dkmt && cargo test -p wineserver-rs --lib change`
  - Expected: FAIL (modules missing).

- [ ] **Step 3: Implement `d3dkmt.rs` and `change.rs`**
  - Implement exact `server/d3dkmt.c` two-phase `d3dkmt_mutex_acquire`, `DxgkSharedResource`/`DxgkSharedSyncObject` split, and zero `/dev/dri/*` touches.
  - Implement `change.rs` with `inotify_init1(IN_NONBLOCK | IN_CLOEXEC)` and graceful degradation on `ENOSPC`/`EACCES`/`EOPNOTSUPP`.

- [ ] **Step 4: Run tests & clippy**
  - Run: `cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings`
  - Expected: PASS with 0 warnings.

- [ ] **Step 5: Commit**
  - Run: `git add wineserver-rs/src/standalone/{d3dkmt,change,mod}.rs && git commit -m "feat(wineserver-rs): implement vendor-neutral D3dkmtEngine and inotify ChangeEngine"`

---

### Task 9: `ptrace.rs` & Cooperative `SIGUSR1` Thread Context (`select.rs`, `thread.rs`) (4 Opcodes)

**Files:**
- Create: `wineserver-rs/src/standalone/ptrace.rs`
- Modify: `wineserver-rs/src/standalone/select.rs` (trailing `ContextData` varargs in `select_request`/`select_reply`, `SELECT_COOPERATIVE_SUSPEND`, `suspend_thread` two-phase `wait_handle`/`waited_handle`, `APC_ASYNC_IO` `SIGUSR1` trigger)
- Modify: `wineserver-rs/src/standalone/thread.rs` (`Thread::system_regs`, `Thread::context_queue`, `ObjectKind::ThreadContext`, `stop_thread()` via `SYS_tgkill(..., SIGUSR1)`)
- Modify: `wineserver-rs/src/standalone/mod.rs` (export `pub mod ptrace;`)

**Interfaces:**
- Consumes: `ObjectStore`, `ObjectKind::ThreadContext`, `SyncEngine`, `SelectEngine`, `ProcessTable`, `ThreadTable`, `ContextData` (`protocol_gen.rs`).
- Produces:
  - In `ptrace.rs`:
    - `pub fn handle_read_process_memory(procs: &ProcessTable, threads: &ThreadTable, cur_tid: u32, handle: u32, addr: u64, max_size: usize) -> Result<(u32, Vec<u8>), u32>`
    - `pub fn handle_write_process_memory(procs: &ProcessTable, threads: &ThreadTable, cur_tid: u32, handle: u32, addr: u64, data: &[u8]) -> Result<u32, u32>`
    - `pub fn get_debug_registers(unix_tid: i32, system_regs: u32, ctx: &mut ContextData) -> Result<(), u32>` (zero-ptrace fast path when `system_regs & SERVER_CTX_DEBUG_REGISTERS == 0`)
    - `pub fn set_debug_registers(unix_tid: i32, system_regs: &mut u32, ctx: &ContextData) -> Result<(), u32>` (`DR7=0`, `DR0..DR3,DR6`, `DR7|0x55`, `DR7`)
  - In `thread.rs` & `select.rs`:
    - `pub fn stop_thread(unix_pid: i32, unix_tid: i32)` (`SYS_tgkill(unix_pid, unix_tid, SIGUSR1)`)
    - `pub fn handle_get_thread_context(...) -> Result<GetThreadContextOutcome, u32>` (self fast-path, `DR0..DR7`, and cross-thread `ObjectKind::ThreadContext` two-phase cooperative capture)
    - `pub fn handle_set_thread_context(...) -> Result<SetThreadContextOutcome, u32>` (self fast-path, `DR0..DR7`, and cross-thread cooperative restore delivered in target's `select_reply` trailing `ContextData`)
    - Updated `select()` entry accepting trailing `ContextData` slice from `select_request` and returning trailing `ContextData` bytes for `select_reply`, plus two-phase `suspend_thread` (`wait_handle`/`waited_handle`).

- [ ] **Step 1: Write failing unit tests in `ptrace.rs`, `select.rs`, and `thread.rs`**
  - Test `read_and_write_process_memory_self_and_child`: read/write known bytes in current process / spawned child via `process_vm_readv`/`process_vm_writev`, assert exact data round-trip & `STATUS_ACCESS_DENIED` without `PROCESS_VM_READ`/`WRITE`.
  - Test `ptrace_exiting_target_and_fastpath_debug_regs_never_hang` **(Review Focus #4)**: verify `get_debug_registers` when `system_regs == 0` succeeds with zeroed `DR0..DR7` without calling `ptrace`, and verify `read_process_memory` / `set_debug_registers` against a non-existent/exited PID returns `STATUS_ACCESS_DENIED` / error immediately without blocking.
  - Test `cooperative_cross_thread_context_capture_and_restore`: thread A calls `get_thread_context` on thread B → receives `STATUS_PENDING` + `ThreadContext` handle; thread B enters `select` carrying trailing `ContextData` → `ThreadContext` becomes signaled with B's registers; thread A completes phase-2 `get_thread_context`; repeat for `set_thread_context` verifying thread B's `select_reply` carries the updated `ContextData` vararg and two-phase `suspend_thread` (`wait_handle`/`waited_handle`).

- [ ] **Step 2: Run tests to verify failure**
  - Run: `cargo test -p wineserver-rs --lib ptrace && cargo test -p wineserver-rs --lib cooperative_cross_thread_context`
  - Expected: FAIL (`ptrace` module & cooperative context support missing).

- [ ] **Step 3: Implement `ptrace.rs` and cooperative `SIGUSR1` context support in `select.rs`/`thread.rs`**
  - Implement `process_vm_readv`/`writev` primary path + bounded `ptrace(PTRACE_ATTACH)` + `/proc/<pid>/mem` + `PTRACE_PEEKDATA`/`POKEDATA` fallback (with bounded wait loop so `waitpid` never hangs `epoll`).
  - Implement `ObjectKind::ThreadContext`, `copy_context`, `stop_thread()` (`SYS_tgkill(..., SIGUSR1)`), `SELECT_COOPERATIVE_SUSPEND`, and trailing `ContextData` varargs in `select.rs`/`thread.rs`.

- [ ] **Step 4: Run tests & clippy**
  - Run: `cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings`
  - Expected: PASS with 0 warnings.

- [ ] **Step 5: Commit**
  - Run: `git add wineserver-rs/src/standalone/{ptrace,select,thread,mod}.rs && git commit -m "feat(wineserver-rs): implement ptrace RPM/WPM/DRx and cooperative SIGUSR1 thread context"`

---

### Task 10: Full `StandaloneServer` Wiring (`mod.rs`, `namespace.rs`, `dispatch.rs`) — `EpollKind::ServerFd`, Startup Kernel Objects & All 80 Opcodes Live

**Files:**
- Modify: `wineserver-rs/src/standalone/namespace.rs`
- Modify: `wineserver-rs/src/standalone/mod.rs`
- Modify: `wineserver-rs/src/standalone/dispatch.rs`

**Interfaces:**
- Consumes: All 12 new Wave 3B engines (`FdCore`, `AsyncEngine`, `CompletionEngine`, `MappingEngine`, `UserSharedData`, `SessionShm`, `NamedPipeEngine`, `SocketEngine`, `DeviceEngine`, `ConsoleEngine`, `D3dkmtEngine`, `ChangeEngine`, `ptrace` + cooperative `select`/`thread`).
- Produces:
  - `StandaloneServer` holding all Wave 3B engines, `EpollKind::ServerFd = 5`, live `UserSharedData::update_time()` inside `set_current_time()`, async timeout scheduling inside `epoll_wait` timeout calculation, startup objects (`\Device\{NamedPipe, MailSlot, ConDrv, Null, Afd}`, `\??\{NUL, PIPE, MAILSLOT, CON, CONIN$, CONOUT$}`, `\NLS\NlsSectionLANG_INTL`, `\KernelObjects\__wine_user_shared_data`, `\KernelObjects\__wine_session`), and unified `release_object_from_handle` / thread-exit / process-exit cleanup hooks across every Wave 3B resource.
  - `dispatch.rs` handling all **195** opcodes (`115` Wave 3A + `80` Wave 3B) with exact `get_handle_fd` `SCM_RIGHTS` framing and `117` remaining `STATUS_NOT_IMPLEMENTED` (`105` Wave 3C + `12` DEAD).

- [ ] **Step 1: Write failing unit tests in `mod.rs` and `dispatch.rs`**
  - Update `dispatch.rs` exhaustive 312-opcode test (`all_195_wave3a_and_3b_opcodes_dispatched_117_not_implemented`) asserting exact count `195` handled (`!= STATUS_NOT_IMPLEMENTED` on valid/invalid-handle dispatch) and `117` returning `STATUS_NOT_IMPLEMENTED`.
  - Test `startup_namespace_has_all_wave3b_devices_symlinks_and_mappings`: boot `StandaloneServer::new()` with temp prefix, verify `\Device\{NamedPipe, MailSlot, ConDrv, Null, Afd}`, `\??\{NUL, PIPE, MAILSLOT, CON, CONIN$, CONOUT$}`, `\NLS\NlsSectionLANG_INTL`, `\KernelObjects\__wine_user_shared_data`, and `\KernelObjects\__wine_session` resolve cleanly via `Namespace`.
  - Test `stale_server_fd_epoll_generation_ignored` **(Review Focus #1)**: register a pollable `ServerFd`, remove it (verifying `epoll_ctl_del` before FD close), allocate a new `ServerFd` in the same slot, deliver stale tag from previous generation → assert ignored without panicking or waking new FD.
  - Test `abrupt_exit_cleans_locks_asyncs_mutexes_and_delete_on_close` **(Review Focus #5)**: simulate client holding byte-range file lock, delete-on-close file, `D3dkmtMutex`, and pending `AsyncOp`, then tear down thread & process → assert file unlinked, lock released, `D3dkmtMutex` abandoned (`STATUS_ABANDONED`), async cancelled, and zero leaked handles/FDs.

- [ ] **Step 2: Run tests to verify failure**
  - Run: `cargo test -p wineserver-rs --lib all_195_wave3a_and_3b_opcodes_dispatched`
  - Expected: FAIL (`80` Wave 3B opcodes still return `STATUS_NOT_IMPLEMENTED`).

- [ ] **Step 3: Wire `namespace.rs`, `mod.rs`, and `dispatch.rs`**
  - Add startup devices/symlinks/mappings + device-relative path dispatch (`\Device\NamedPipe\foo`, `\Device\Afd\Endpoint`, `\Device\ConDrv\Server`, `\Device\Null`, custom `\Device\*`) in `namespace.rs` & `mod.rs`.
  - Wire `EpollKind::ServerFd` dispatch (including `FdCore::drain_epoll_ops()` after every request/poll/teardown and `ChangeEngine::inotify_raw_fd()`), `UserSharedData::update_time()`, and `AsyncEngine::expire_timeouts()` in `mod.rs`.
  - Wire all 80 Wave 3B opcode arms + `get_handle_fd` `SCM_RIGHTS` send + `select` trailing `ContextData` varargs in `dispatch.rs`, plus Wave 3B cleanup in `release_handle_obj` / `reap_thread` / `reconcile_exited_processes`.

- [ ] **Step 4: Run tests & clippy**
  - Run: `cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings`
  - Expected: PASS with 0 warnings.

- [ ] **Step 5: Commit**
  - Run: `git add wineserver-rs/src/standalone/{namespace,mod,dispatch}.rs && git commit -m "feat(wineserver-rs): wire EpollKind::ServerFd, startup kernel objects, and all 80 Wave 3B opcodes"`

---

### Task 11: Live Wire-Protocol Integration Suite & Differential Oracle vs C `wineserver`

**Files:**
- Create: `wineserver-rs/tests/standalone_io_integration.rs`
- Modify: `wineserver-rs/tests/differential_oracle.rs`

**Interfaces:**
- Consumes: `target/debug/dolphin-wineserver --standalone`, baseline `dist/dolphin-proton-0.3.0/files/bin/wineserver`, wire protocol helpers (`wineserver_rs::protocol`, `wineserver_rs::wire`).
- Produces:
  - End-to-end multi-process/multi-thread wire-protocol test suite in `wineserver-rs/tests/standalone_io_integration.rs` covering all 12 Wave 3B subsystems over real Unix sockets + `SCM_RIGHTS`.
  - Extended differential oracle in `wineserver-rs/tests/differential_oracle.rs` with explicit sync-tier selection (`SyncTierMode::{Auto, Fsync, ServerOnly}` — resolving Wave 3A's `.env_remove("PROTON_NO_NTSYNC")` limitation) and Wave 3B parity comparisons against baseline C `wineserver`.

- [ ] **Step 1: Write `wineserver-rs/tests/standalone_io_integration.rs` and Wave 3B oracle tests in `differential_oracle.rs`**
  - Integration tests in `standalone_io_integration.rs`:
    1. `wire_files_locks_mappings_and_user_shared_data`: `create_file` → `get_handle_fd` (`SCM_RIGHTS`) → write → `lock_file`/`unlock_file` → `create_mapping` → `map_view`/`unmap_view` → open `\KernelObjects\__wine_user_shared_data` & `\NLS\NlsSectionLANG_INTL` & `\KernelObjects\__wine_session` → `mmap` `KUSER_SHARED_DATA` and assert live clock ticks → `set_fd_disp_info` delete-on-close.
    2. `wire_named_pipe_socket_afd_and_iocp_job`: NamedPipe server/client `FSCTL_PIPE_LISTEN` + `read`/`write` + `query_directory_file`; AFD TCP loopback `CREATE`/`BIND`/`LISTEN`/`CONNECT`/`ACCEPT`/`send_socket`/`recv_socket`/`IOCTL_AFD_POLL`/`get_tcp_connections`; IOCP `create_completion`/`add_completion`/`remove_completion`/`get_thread_completion` + `Job` completion notifications.
    3. `wire_device_irp_d3dkmt_change_console_ptrace_load_reg`: `DeviceManager` IRP round-trip; `D3dkmtObject` + `D3dkmtMutex` keyed acquire/release + abandonment; `read_directory_changes` + real FS mutation → `read_change`; `\Device\ConDrv\Server` `get_next_console_request`; `read_process_memory`/`write_process_memory` + `get_thread_context`/`set_thread_context` (fast-path + cooperative `SIGUSR1`); `load_registry` (with & without `SeRestorePrivilege`).
  - Differential oracle tests in `differential_oracle.rs`:
    1. `oracle_wave3b_files_mappings_pipes_sockets_iocp` (run on Tier 1 `/dev/ntsync`, plus Tier 2 `fsync` & Tier 3 `server-only` variants).
    2. `oracle_wave3b_device_d3dkmt_change_and_object_types` (asserting identical status codes, payload headers, `DxgkSharedResource`/`DxgkSharedSyncObject` type names, and exact 22-entry `get_object_types`).

- [ ] **Step 2: Run integration & oracle tests and fix any protocol discrepancy exposed by C `wineserver`**
  - Run: `cargo test -p wineserver-rs --test standalone_io_integration && cargo test -p wineserver-rs --test differential_oracle`
  - Expected: All integration tests and differential oracle tests PASS against baseline C `wineserver` across all sync tiers.

- [ ] **Step 3: Commit**
  - Run: `git add wineserver-rs/tests/standalone_io_integration.rs wineserver-rs/tests/differential_oracle.rs && git commit -m "test(wineserver-rs): add Wave 3B wire integration suite and multi-tier differential oracle"` *(plus any bugfix files if oracle uncovered discrepancies)*

---

### Task 12: Real PE Boot Gate (`winepath.exe`, `reg.exe`, `services.exe`, `rpcss.exe`, `winedevice.exe`, `cmd.exe` Probe) & Release ABI Verification

**Files:**
- Verify only (and fix any real `ntdll.so` wire discrepancies uncovered during PE boot inside `wineserver-rs/src/standalone/*.rs` + add regression unit test for each fix).

**Interfaces:**
- Consumes: Release binary `target/release/dolphin-wineserver --standalone`, baseline `dist/dolphin-proton-0.3.0/files/bin/wine` (read-only), temporary prefix `/tmp/phase3b-standalone-test/` (deleted after verification).
- Produces: Verified Wave 3B release binary meeting all 6 Spec §7 gates.

- [ ] **Step 1: Build release binary and verify ABI + code quality + zero proxy diff**
  - Run:
    ```bash
    cargo build --release -p wineserver-rs && \
    python3 scripts/gen-wineserver-protocol.py --check && \
    cargo clippy --workspace --all-targets -- -D warnings && \
    cargo test --workspace && \
    readelf -d target/release/dolphin-wineserver | grep NEEDED && \
    readelf -V target/release/dolphin-wineserver | grep -E "GLIBC_2\.(3[5-9]|[4-9][0-9])" || true && \
    git diff feat/deep-trim-size-optimization -- wineserver-rs/src/proxy.rs
    ```
  - Expected: `DT_NEEDED <= {libc.so.6, libgcc_s.so.1}`, any `GLIBC > 2.34` symbol strictly `WEAK`, `proxy.rs` diff empty, 0 clippy warnings, all workspace tests PASS.

- [ ] **Step 2: Run Gate 4 real PE boot verification 100% on `dolphin-wineserver --standalone`**
  - Pre-seed `/tmp/phase3b-standalone-test/` once via baseline `wineboot -u`, shut down baseline C `wineserver` completely (`wineserver -k`, confirm 0 baseline `wineserver` processes running).
  - Run with `WINEPREFIX=/tmp/phase3b-standalone-test`, `WINESERVER=<worktree>/target/release/dolphin-wineserver`, `DOLPHIN_WINESERVER_STANDALONE=1`, `DOLPHIN_WINESERVER_STATS=/tmp/phase3b-standalone-test/stats.json`:
    1. `WINEDLLOVERRIDES=wineboot.exe=d <baseline>/files/bin/wine winepath.exe -w /tmp` → exit `0`, stdout `Z:\tmp`.
    2. `WINEDLLOVERRIDES=wineboot.exe=d <baseline>/files/bin/wine reg.exe add 'HKCU\Software\DolphinTest' /v Ping /d Pong /f` followed by `reg.exe query 'HKCU\Software\DolphinTest' /v Ping` → exit `0`, stdout contains `Pong`.
    3. Direct standalone launch of `services.exe`, `rpcss.exe`, and `winedevice.exe` (bounded timeout) → boot & initialize without crash/hang and 0 `STATUS_NOT_IMPLEMENTED` hits on any of the 195 Wave 3A+3B opcodes.
    4. Probe `WINEDLLOVERRIDES=wineboot.exe,winex11.drv,winewayland.drv=d <baseline>/files/bin/wine cmd.exe /c echo DOLPHIN_3B_OK` → record exact output or exact Wave 3C (`user32`) opcodes hit; must have 0 Wave 3A/3B failures.
  - Verify clean server shutdown (`dolphin-wineserver -k`), remove `/tmp/phase3b-standalone-test/`, and verify zero leftover `/dev/shm/wine-*` files.

- [ ] **Step 3: Fix any real-world `ntdll.so` compatibility findings (if any) + add regression tests + commit**
  - If Step 2 exposes any subtle `ntdll.so` protocol nuance (e.g. `create_file` vararg layout, `get_mapping_info` PE name length, `KUSER_SHARED_DATA` field offset), fix it cleanly, add a targeted regression test, re-run Steps 1–2 until 100% green, and commit.
