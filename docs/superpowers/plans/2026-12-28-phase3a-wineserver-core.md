# Fase 3 — Wave 3A (`dolphin-wineserver --standalone` Core NT Kernel & 3-Tier Sync) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the standalone Rust Wine v932 kernel server (`dolphin-wineserver --standalone`) covering all `115` Wave 3A opcodes (`73.36%` of live 14-game traffic) with unified `ObjectStore`/`HandleTable`, Wine C namespace + `RegistryCore`, `epoll` event loop, dual-queue APCs, and automatic 3-tier sync (`/dev/ntsync` → `fsync` `futex_waitv` → server-side `select()`), without altering the existing proxy mode.

**Architecture:** Add a self-contained `wineserver-rs/src/standalone/` module tree activated strictly via `--standalone` or `DOLPHIN_WINESERVER_STANDALONE=1`, backed by auto-generated `#[repr(C)]` Wine v932 request/reply structs (`scripts/gen-wineserver-protocol.py`) and a shared `KeyId`-based `RegistryCore` extracted from `registry.rs`. Legacy `proxy.rs` stays intact until Wave 3C cutover.

**Tech Stack:** Rust 2024 (`wineserver-rs`, runtime dependency strictly `libc = "0.2"`, dev-dep `tempfile = "3.13"`), Python 3 (`scripts/gen-wineserver-protocol.py`), Linux `epoll` / `signalfd` / `SCM_RIGHTS` / `/dev/ntsync` / `futex_waitv` (`SYS_futex_waitv = 449`) / POSIX `shm_open`.

**Spec:** [2026-12-28-phase3a-wineserver-core-design.md](file:///home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton/docs/superpowers/specs/2026-12-28-phase3a-wineserver-core-design.md)

## Global Constraints

- **Isolated worktree:** Execute in a fresh git worktree (`exp/phase3a-wineserver-core` branched from `feat/deep-trim-size-optimization` @ `d9db690`); never touch `main` (`b7fe999`), never push/tag, never modify `dist/dolphin-proton-0.3.0`, `~/.local/share/dolphin-launcher`, `scripts/e2e-games-test.py`, or `files/bin/wineserver`.
- **Protocol exactness:** Wine `SERVER_PROTOCOL_VERSION = 932`, `REQ_NB_REQUESTS = 312`, `MAX_REQUEST_SIZE = 64`, `FSYNC_SHM_PAGE_SIZE = 0x10000`, `FSYNC_USED_BY_SERVER = 0x7eadfeef`.
- **Zero new runtime crate dependencies:** `wineserver-rs/Cargo.toml` `[dependencies]` MUST remain strictly `libc = "0.2"`.
- **Cross-distro ABI floor:** `target/release/dolphin-wineserver` MUST have `DT_NEEDED <= {libc.so.6, libgcc_s.so.1}` and hard dynamic symbol version `GLIBC <= 2.34` (any `GLIBC_2.39` weak symbol must carry `VER_FLG_WEAK` in `readelf -V`).
- **Cross-distro runtime portability:** Never hard-require `/dev/ntsync` or `io_uring`; use `epoll_create1(EPOLL_CLOEXEC)` and 3-tier sync fallback (`/dev/ntsync` → `fsync` → `ServerOnly`); handle `ENOLCK`/`EACCES` on lock files and `hidepid` on `/proc/<pid>/status`; zero GPU/CPU/audio/controller vendor-specific code.
- **Zero proxy regression:** Existing `proxy.rs` behavior when `--standalone` / `DOLPHIN_WINESERVER_STANDALONE=1` is NOT set MUST remain 100% unchanged.
- **Zero warnings:** `cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace` MUST pass cleanly.

## Review Focus

1. **Stale `epoll` events after slot reuse in the same batch:** Closing/reaping a thread or process FD and reallocating its slot in the same `epoll_wait` cycle must not misdispatch stale readiness events (pinned in Task 8 `stale_epoll_generation_ignored`).
2. **`fsync` `/dev/shm` failure & 64-bit inode naming:** If `shm_open` fails (`EACCES`/`ENOSPC`) in strict containers, `SyncBackend::detect` must cleanly degrade to `ServerOnly`, and prefix inodes `> u32::MAX` must format as `/wine-<hi><lo:08x>-fsync` matching Wine C `server/fsync.c` (pinned in Task 4 `fsync_shm_name_and_fallback_to_server_only`).
3. **Symlink loop termination & `\REGISTRY` root collision:** Circular symlinks (`\??\A -> \??\B -> \??\A`) must stop at hop limit `16` without looping, and `\REGISTRY` must coexist as a `Key` under `\` so both `get_directory_entries(\)` and `open_key(rootdir=0, "\Registry\Machine")` work (pinned in Task 3 `symlink_loop_capped_and_registry_root_coexists`).
4. **Protected handle close & `dup_handle(DUPLICATE_CLOSE_SOURCE)` error atomicity:** Closing a handle with `HANDLE_FLAG_PROTECT_FROM_CLOSE` must return `STATUS_HANDLE_NOT_CLOSABLE` without decrementing handle count, and `dup_handle` with `DUPLICATE_CLOSE_SOURCE` must still close the source handle when destination duplication fails (pinned in Task 3 `protected_handle_and_dup_close_source_semantics`).
5. **Ungraceful thread EOF while holding mutexes & pending waits/APCs:** Abrupt request-pipe EOF must abandon owned mutexes across all 3 sync tiers (`STATUS_ABANDONED_WAIT_0` / `EOWNERDEAD`), wake blocked waiters, cancel queued waits, and free process `fsync` SHM indices on last-thread exit (pinned in Task 5 `thread_eof_abandons_mutex_and_wakes_waiter` and Task 9 `standalone_three_tier_sync_and_abandonment`).

---

## File Structure

| Path | Action | Responsibility |
|---|---|---|
| `scripts/gen-wineserver-protocol.py` | Modify | Parse `server_protocol.h` to emit `#[repr(C)]` request/reply structs, protocol enums/unions, constants, and `from_raw`/`into_raw` helpers |
| `wineserver-rs/src/protocol_gen.rs` | Regenerate | Generated Wine `v932` opcodes + `#[repr(C)]` structs (`<= 64 B` compile-time assertions) |
| `wineserver-rs/src/protocol.rs` | Modify | Add NTSTATUS codes, handle/sync/select/APC/token/job constants, and zero-copy struct helpers |
| `wineserver-rs/tests/protocol_abi.rs` | Create | `cc`-compiled `sizeof`/`offsetof` verifier against `build/src/wine-cachyos/include/wine/server_protocol.h` |
| `wineserver-rs/src/registry.rs` | Modify | Expose `KeyId`-based `RegistryCore` methods, `root_key_id()`, `WINEARCH=win32` fresh-prefix detection, and standalone notification callback while preserving proxy API |
| `wineserver-rs/src/server_dir.rs` | Modify | Add `acquire_server_lock_resilient()` with Wine C `ENOLCK`/`EACCES` socket-existence fallback |
| `wineserver-rs/src/standalone/object.rs` | Create | Generational `ObjectStore`, `ObjectId`, `ObjectHeader`, `ObjectKind`, `ObjectType` metadata (22 Wine types) |
| `wineserver-rs/src/standalone/handle.rs` | Create | Per-process `HandleTable` (`(idx + 1) << 2`), 5 pseudo-handles, inherit/protect/dup/security/info/system_handles |
| `wineserver-rs/src/standalone/namespace.rs` | Create | Exact Wine C `directory.c` root tree (`\??`, `\DosDevices`, `\Sessions\{0,1,BNOLINKS}`, `\Windows\WindowStations`, `\KernelObjects`, `\NLS`, `\ObjectTypes`, `\REGISTRY` key link), UTF-16 CI lookup, symlink cap `16` |
| `wineserver-rs/src/standalone/sync.rs` | Create | 3-tier `SyncBackend` (`Ntsync` / `Fsync` / `ServerOnly`), `Event`/`KeyedEvent`/`Mutex`/`Semaphore`/`Timer`, `get_inproc_sync_fd`, `get_inproc_alert_fd`, `fsync_free_shm_idx` |
| `wineserver-rs/src/standalone/select.rs` | Create | `select()` wait engine (`WAIT`, `WAIT_ALL`, `SIGNAL_AND_WAIT`, `KEYED_EVENT_*`), `WakeUpReply`, dual-queue `user_apc`/`system_apc` + `ThreadApc` + `prev_apc` + `get_apc_result`, `suspend`/`resume` |
| `wineserver-rs/src/standalone/token.rs` | Create | Default admin token, SIDs, privileges, LUID allocator, real `access_check` & `check_token_privileges`, all 15 `token.c` opcodes |
| `wineserver-rs/src/standalone/atom.rs` | Create | Global & User atom tables (`0x0001..=0xBFFF` int, `0xC000..=0xFFFF` CI UTF-16 string, `MAX_ATOM_LEN = 255`), all 6 `atom.c` opcodes |
| `wineserver-rs/src/standalone/process.rs` | Create | Process & Job lifecycle, `StartupInfo`, handle inheritance, `supported_machines`, clean teardown |
| `wineserver-rs/src/standalone/thread.rs` | Create | Thread lifecycle, `init_first_thread`/`init_thread`, `alert_fd`, affinity/priority/times |
| `wineserver-rs/src/standalone/dispatch.rs` | Create | Exhaustive 312-opcode dispatcher (`115` Wave 3A handlers + `STATUS_NOT_IMPLEMENTED` + `OpcodeStats`) |
| `wineserver-rs/src/standalone/mod.rs` | Create | `StandaloneConfig`, `StandaloneServer`, tagged `epoll` loop, `signalfd`, timer min-heap, zero-alloc scratch buffers, clean shutdown |
| `wineserver-rs/src/lib.rs` | Modify | Export `pub mod standalone;` |
| `wineserver-rs/src/main.rs` | Modify | Wire `--standalone` / `DOLPHIN_WINESERVER_STANDALONE=1` CLI path alongside untouched proxy path |
| `wineserver-rs/tests/standalone_integration.rs` | Create | Live Unix-socket + `SCM_RIGHTS` + request/reply/wait pipe integration tests across all 3 sync tiers |
| `wineserver-rs/tests/differential_oracle.rs` | Create | Differential protocol oracle comparing `dolphin-wineserver --standalone` vs `dist/dolphin-proton-0.3.0/files/bin/wineserver` |

---

### Task 1: Protocol Struct Codegen & ABI Layout Verification

**Files:**
- Modify: `scripts/gen-wineserver-protocol.py:1-181`
- Modify: `wineserver-rs/src/protocol_gen.rs` (regenerated)
- Modify: `wineserver-rs/src/protocol.rs:1-602`
- Test: `wineserver-rs/tests/protocol_abi.rs`

**Interfaces:**
- Consumes: `build/src/wine-cachyos/server/protocol.def`, `build/src/wine-cachyos/include/wine/server_protocol.h`, `RawRequest`, `RawReply` (`wineserver-rs/src/protocol.rs`).
- Produces:
  - In `protocol_gen.rs`: `SERVER_PROTOCOL_VERSION = 932`, `REQ_NB_REQUESTS = 312`, `RequestCode`, `REQUEST_NAMES`, `FSYNC_SHM_PAGE_SIZE: usize = 0x10000`, `FSYNC_USED_BY_SERVER: u32 = 0x7eadfeef`, `TIMEOUT_INFINITE: i64 = i64::MAX`, `FIRST_USER_HANDLE: u32 = 0x0020`, `LAST_USER_HANDLE: u32 = 0xffef`, `RequestHeader`, `ReplyHeader`, `WakeUpReply`, `ObjectAttributes`, `SelectOpcode`, `SelectOp`, `ApcType`, `ApcCall`, `ApcResult`, `InprocSyncType`, `StartupInfoData`, `CpuTopologyOverride`, `Luid`, `LuidAttr`, and `#[repr(C)]` structs `<PascalName>Request` / `<PascalName>Reply` covering all 115 Wave 3A opcodes (and all other standard-typed protocol structs) with compile-time `const _: () = assert!(core::mem::size_of::<T>() <= MAX_REQUEST_SIZE);`.
  - In `protocol.rs`: `pub fn decode_req<T: Copy>(raw: &RawRequest) -> T`, `pub fn encode_reply<T: Copy>(val: &T, vararg: Vec<u8>) -> RawReply`, `pub fn encode_reply_into<T: Copy>(dst: &mut RawReply, val: &T)`, plus NTSTATUS constants (`STATUS_ABANDONED_WAIT_0 = 0x0000_0080`, `STATUS_USER_APC = 0x0000_00C0`, `STATUS_ALERTED = 0x0000_0101`, `STATUS_TIMEOUT = 0x0000_0102`, `STATUS_OBJECT_TYPE_MISMATCH = 0xC000_0024`, `STATUS_HANDLE_NOT_CLOSABLE = 0xC000_0235`, `STATUS_MUTANT_NOT_OWNED = 0xC000_0046`, `STATUS_SEMAPHORE_LIMIT_EXCEEDED = 0xC000_0047`, `STATUS_SUSPEND_COUNT_EXCEEDED = 0xC000_004A`, `STATUS_PROCESS_IS_TERMINATING = 0xC000_010A`, `STATUS_NO_MORE_FILES = 0x8000_0006`, `STATUS_BUFFER_OVERFLOW = 0x8000_0005`, `STATUS_MORE_ENTRIES = 0x0000_0105`, `STATUS_INVALID_SID = 0xC000_0078`, `STATUS_INVALID_ACL = 0xC000_0077`, `STATUS_INVALID_SECURITY_DESCR = 0xC000_0079`, `STATUS_BAD_IMPERSONATION_LEVEL = 0xC000_00A5`, `STATUS_CANT_OPEN_ANONYMOUS = 0xC000_00A6`, `STATUS_NOT_ALL_ASSIGNED = 0x0000_0106`, `STATUS_NO_TOKEN = 0xC000_007C`) and select/handle/process/job/token flag constants.

- [ ] **Step 1: Write failing ABI verification test (`wineserver-rs/tests/protocol_abi.rs`)**
  - Test `wave3a_struct_sizes_and_offsets_match_c_header`: compiles a small temporary C probe against `build/src/wine-cachyos/include/wine/server_protocol.h` (using `cc -I...`) when the header exists (skipping gracefully if absent) and asserts `size_of` and `offset_of!` of key Wave 3A structs (`InitFirstThreadRequest`/`Reply`, `NewProcessRequest`/`Reply`, `NewThreadRequest`/`Reply`, `SelectRequest`/`Reply`, `CreateEventRequest`/`Reply`, `CreateMutexRequest`/`Reply`, `CreateSemaphoreRequest`/`Reply`, `CreateTimerRequest`/`Reply`, `SetTimerRequest`/`Reply`, `GetInprocSyncFdRequest`/`Reply`, `GetInprocAlertFdRequest`/`Reply`, `FsyncFreeShmIdxRequest`, `QueueApcRequest`/`Reply`, `GetApcResultRequest`/`Reply`, `DupHandleRequest`/`Reply`, `OpenTokenRequest`/`Reply`, `AccessCheckRequest`/`Reply`, `CreateJobRequest`/`Reply`, `SetJobCompletionPortRequest`, `WakeUpReply`, `SelectOp`, `ApcCall`, `ApcResult`) match C `sizeof`/`offsetof` byte-for-byte.
  - Test `zero_copy_roundtrip_encode_decode`: verifies `encode_reply_into` writes into a pre-existing `RawReply` without altering capacity and `decode_req` reads exact fields.

- [ ] **Step 2: Run test to verify it fails**
  - Run: `cargo test -p wineserver-rs --test protocol_abi`
  - Expected: FAIL (compile error: generated structs and `decode_req`/`encode_reply_into` do not exist yet).

- [ ] **Step 3: Upgrade `scripts/gen-wineserver-protocol.py` and regenerate `wineserver-rs/src/protocol_gen.rs`**
  - Extend `scripts/gen-wineserver-protocol.py` to parse `server_protocol.h` request/reply structs (`struct <op>_request` / `struct <op>_reply`), map Wine C typedefs (`obj_handle_t`→`u32`, `process_id_t`→`u32`, `thread_id_t`→`u32`, `data_size_t`→`u32`, `atom_t`→`u32`, `ioctl_code_t`→`u32`, `client_ptr_t`/`mem_size_t`/`file_pos_t`/`lparam_t`/`apc_param_t`/`affinity_t`/`object_id_t`/`mod_handle_t`→`u64`, `timeout_t`/`abstime_t`→`i64`, `unsigned int`→`u32`, `int`→`i32`, `unsigned short`/`WCHAR`→`u16`, `short`→`i16`, `unsigned char`/`char`→`u8`, `union select_op`→`SelectOp`, `union apc_call`→`ApcCall`, `union apc_result`→`ApcResult`, `struct request_header`→`RequestHeader`, `struct reply_header`→`ReplyHeader`), preserve explicit `__pad_*` fields, emit `const _: () = assert!(core::mem::size_of::<T>() <= MAX_REQUEST_SIZE);`, and support `--check`.
  - Run: `python3 scripts/gen-wineserver-protocol.py`
  - Add `decode_req`, `encode_reply`, `encode_reply_into`, and missing NTSTATUS/flag constants in `wineserver-rs/src/protocol.rs`.

- [ ] **Step 4: Run verification tests**
  - Run: `python3 scripts/gen-wineserver-protocol.py --check && cargo test -p wineserver-rs --test protocol_abi && cargo test -p wineserver-rs --lib protocol`
  - Expected: `[protocol-gen] OK`, all ABI `sizeof`/`offsetof` assertions PASS, existing protocol unit tests PASS.

- [ ] **Step 5: Commit**
  - Run: `git add scripts/gen-wineserver-protocol.py wineserver-rs/src/protocol_gen.rs wineserver-rs/src/protocol.rs wineserver-rs/tests/protocol_abi.rs && git commit -m "feat(wineserver-rs): generate Wine v932 repr(C) protocol structs and ABI tests"`

---

### Task 2: `RegistryCore` `KeyId` API & `WINEARCH` Prefix Detection

**Files:**
- Modify: `wineserver-rs/src/registry.rs:133-1900`

**Interfaces:**
- Consumes: `KeyId`, `PrefixType`, `KeyNode`, `RawRequest`, `RawReply` (`registry.rs`, `protocol.rs`).
- Produces (on `pub struct Registry`, keeping all existing `handle_*` proxy methods intact):
  - `pub fn root_key_id(&self) -> KeyId` (returns the `\REGISTRY` root key ID)
  - `pub fn load_from_prefix_with_arch(prefix: &Path, winearch: Option<&str>) -> std::io::Result<Self>` (sets `PrefixType::Win32` when `system.reg` is missing and `winearch == Some("win32")`, else `Win64`; `load_from_prefix(prefix)` delegates to it reading `std::env::var("WINEARCH").ok()`)
  - `pub fn create_key_core(&mut self, parent_key: Option<KeyId>, name_utf16: &[u16], class: &[u8], sd: &[u8], access: u32, options: u32, attributes: u32, is_wow64: bool) -> Result<(KeyId, u32), u32>`
  - `pub fn open_key_core(&mut self, parent_key: Option<KeyId>, name_utf16: &[u16], access: u32, attributes: u32, is_wow64: bool) -> Result<KeyId, u32>`
  - `pub fn delete_key_core(&mut self, key_id: KeyId) -> Result<Vec<StandaloneNotify>, u32>`
  - `pub fn flush_key_core(&mut self, key_id: KeyId) -> Result<(i64, u32, u32, Vec<u8>), u32>`
  - `pub fn flush_key_done_core(&mut self, ts: i64, branch: u32) -> Result<(), u32>`
  - `pub fn enum_key_core(&self, key_id: KeyId, index: i32, info_class: i32, max_reply: usize) -> RawReply`
  - `pub fn set_value_core(&mut self, key_id: KeyId, name_utf16: &[u16], val_type: u32, data: &[u8]) -> Result<Vec<StandaloneNotify>, u32>`
  - `pub fn get_value_core(&self, key_id: KeyId, name_utf16: &[u16], max_reply: usize) -> RawReply`
  - `pub fn enum_value_core(&self, key_id: KeyId, index: i32, info_class: i32, max_reply: usize) -> RawReply`
  - `pub fn delete_value_core(&mut self, key_id: KeyId, name_utf16: &[u16]) -> Result<Vec<StandaloneNotify>, u32>`
  - `pub fn rename_key_core(&mut self, key_id: KeyId, new_name_utf16: &[u16]) -> Result<Vec<StandaloneNotify>, u32>`
  - `pub fn save_registry_core(&self, key_id: KeyId, max_reply: usize) -> RawReply`
  - `pub fn unload_registry_core(&mut self, key_id: KeyId) -> Result<(), u32>`
  - `pub fn set_notify_core(&mut self, key_id: KeyId, owner_tag: u64, event_token: u64, subtree: bool, filter: u32) -> Result<(), u32>`
  - `pub fn remove_notify_owner(&mut self, owner_tag: u64)`
  - `pub fn query_key_full_name_utf16(&self, key_id: KeyId) -> Vec<u16>`
  - `pub fn key_sd(&self, key_id: KeyId) -> Vec<u8>` / `pub fn set_key_sd(&mut self, key_id: KeyId, sd: Vec<u8>)`
  - `pub fn inc_key_handle_count(&mut self, key_id: KeyId)` / `pub fn dec_key_handle_count(&mut self, key_id: KeyId)`
  - `pub struct StandaloneNotify { pub owner_tag: u64, pub event_token: u64 }`

- [ ] **Step 1: Write failing unit tests in `wineserver-rs/src/registry.rs`**
  - `registry_core_key_id_crud_and_notify`: tests `create_key_core`, `open_key_core`, `set_value_core`, `get_value_core`, `enum_key_core`, `enum_value_core`, `rename_key_core`, `delete_value_core`, `delete_key_core`, and `set_notify_core` returning `StandaloneNotify` on mutation.
  - `registry_fresh_prefix_respects_winearch_win32`: creates an empty tempdir, calls `Registry::load_from_prefix_with_arch(dir, Some("win32"))` → asserts `prefix_type() == PrefixType::Win32`, and `load_from_prefix_with_arch(dir, None)` → asserts `PrefixType::Win64`.

- [ ] **Step 2: Run test to verify it fails**
  - Run: `cargo test -p wineserver-rs --lib registry::tests::registry_core_key_id_crud_and_notify`
  - Expected: FAIL (`create_key_core` / `load_from_prefix_with_arch` not found).

- [ ] **Step 3: Implement `KeyId`-based core API and `WINEARCH` detection in `wineserver-rs/src/registry.rs`**
  - Keep existing proxy `handle_*` methods delegating or untouched so all existing `registry::tests::*` and `proxy.rs` continue passing with zero behavior change.
  - Note `load_registry` stays deferred to Wave 3B (`STATUS_NOT_IMPLEMENTED` in dispatch).

- [ ] **Step 4: Run all registry unit tests**
  - Run: `cargo test -p wineserver-rs --lib registry`
  - Expected: ALL existing and new registry tests PASS.

- [ ] **Step 5: Commit**
  - Run: `git add wineserver-rs/src/registry.rs && git commit -m "refactor(wineserver-rs): expose KeyId RegistryCore API and WINEARCH detection"`

---

### Task 3: Unified `ObjectStore`, `HandleTable`, and Wine C `Namespace`

**Files:**
- Create: `wineserver-rs/src/standalone/object.rs`
- Create: `wineserver-rs/src/standalone/handle.rs`
- Create: `wineserver-rs/src/standalone/namespace.rs`
- Create: `wineserver-rs/src/standalone/mod.rs` (minimal module exports until Task 8 adds the `epoll` loop)
- Modify: `wineserver-rs/src/lib.rs:1-8` (add `pub mod standalone;`)

**Interfaces:**
- Consumes: `Registry`, `KeyId`, `cmp_utf16_ci`, `ascii_to_utf16` (`registry.rs`), protocol constants (`protocol.rs`).
- Produces:
  - `object.rs`:
    - `#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)] pub struct ObjectId { pub index: u32, pub generation: u32 }`
    - `pub enum ObjectTypeId` (22 Wine C types matching `directory.c:144`: `Type`, `Directory`, `SymbolicLink`, `Token`, `Job`, `Process`, `Thread`, `Event`, `Mutant`, `Semaphore`, `Timer`, `KeyedEvent`, `Key`, `Section`, `File`, `Device`, `Driver`, `IoCompletion`, `WindowStation`, `Desktop`, `DebugObject`, `Callback`)
    - `pub enum ObjectKind` (`ObjectType(ObjectTypeId)`, `Directory(DirectoryData)`, `Symlink(SymlinkData)`, `Event(usize)`, `KeyedEvent(usize)`, `Mutex(usize)`, `Semaphore(usize)`, `Timer(usize)`, `Process(u32)`, `Thread(u32)`, `Job(usize)`, `Token(usize)`, `Key(KeyId)`, `StartupInfo(usize)`, `ThreadApc(usize)`)
    - `pub struct ObjectHeader { pub kind: ObjectKind, pub type_id: ObjectTypeId, pub ref_count: u32, pub handle_count: u32, pub permanent: bool, pub parent_dir: Option<ObjectId>, pub name: Vec<u16>, pub sd: Vec<u8> }`
    - `pub struct ObjectStore` with `insert`, `get`, `get_mut`, `grab`, `release`, `iter_live`, `type_info(ObjectTypeId)`, `all_types()`.
  - `handle.rs`:
    - `pub const PSEUDO_CURRENT_PROCESS: u32 = 0xFFFF_FFFF;`, `PSEUDO_CURRENT_THREAD = 0xFFFF_FFFE`, `PSEUDO_CURRENT_PROCESS_TOKEN = 0xFFFF_FFFC`, `PSEUDO_CURRENT_THREAD_TOKEN = 0xFFFF_FFFB`, `PSEUDO_CURRENT_EFFECTIVE_TOKEN = 0xFFFF_FFFA`
    - `pub const HANDLE_FLAG_INHERIT: u32 = 0x0000_0001;`, `HANDLE_FLAG_PROTECT_FROM_CLOSE: u32 = 0x0000_0002;`
    - `pub struct HandleEntry { pub obj: ObjectId, pub access: u32, pub flags: u32 }`
    - `pub struct HandleTable` with `alloc(obj, access, flags) -> Result<u32, u32>` (`((idx + 1) << 2)`), `get(handle) -> Option<&HandleEntry>`, `close(handle) -> Result<ObjectId, u32>`, `set_info(handle, mask, flags) -> Result<u32, u32>`, `dup_into(src_handle, dst_table, access, attr, options) -> Result<(u32, Option<ObjectId>), u32>`, `inherit_into(dst_table)`, `drain_all() -> Vec<ObjectId>`, `entries()`.
  - `namespace.rs`:
    - `pub struct Namespace { pub root: ObjectId, pub dos_devices: ObjectId, pub base_named_objects: ObjectId, pub sessions: ObjectId, pub object_types: ObjectId, pub kernel_objects: ObjectId, pub registry_root: ObjectId }`
    - `Namespace::init(store: &mut ObjectStore, registry: &Registry) -> Self`: initializes the exact Wine C `server/directory.c` tree (`\`, `\??`, `\DosDevices -> \??`, `\??\GLOBALROOT -> \`, `\??\Global -> \??`, `\BaseNamedObjects\{Global,Local,Session}`, `\Sessions\{0,1,BNOLINKS}`, `\Sessions\1\BaseNamedObjects`, `\Windows\WindowStations`, `\Sessions\1\Windows\WindowStations`, `\Driver`, `\Device`, `\NLS`, `\KernelObjects`, `\ObjectTypes` with all 22 types, and links `\REGISTRY` directly to `ObjectKind::Key(registry.root_key_id())`).
    - `resolve_path(store, root_dir: Option<ObjectId>, path_utf16: &[u16], case_insensitive: bool, open_link: bool) -> Result<ResolvedPath, u32>` (`MAX_SYMLINK_HOPS = 16`), `insert_named`, `unlink_named`, `full_object_name(store, obj) -> Vec<u16>`, `list_directory_entries(store, dir_obj, index) -> Result<Vec<(Vec<u16>, Vec<u16>)>, u32>`.

- [ ] **Step 1: Write failing unit tests in `object.rs`, `handle.rs`, and `namespace.rs`**
  - `handle_encoding_and_pseudo_handles`: asserts allocated handles are `0x0004, 0x0008, 0x000c`, freed slot is reused, and pseudo-handles resolve cleanly.
  - `protected_handle_and_dup_close_source_semantics` *(Review Focus #4)*: marks handle `HANDLE_FLAG_PROTECT_FROM_CLOSE`, asserts `close` returns `STATUS_HANDLE_NOT_CLOSABLE` without changing `handle_count`; asserts `dup_handle` with `DUPLICATE_CLOSE_SOURCE` closes source even when target duplication fails.
  - `wine_c_directory_layout_exact`: verifies `\??`, `\DosDevices -> \??`, `\??\GLOBALROOT -> \`, `\??\Global -> \??`, `\BaseNamedObjects\Global`, `\Sessions\1\BaseNamedObjects`, `\Sessions\1\Windows\WindowStations`, `\KernelObjects`, `\ObjectTypes` (22 entries), and absence of `\GLOBAL??` / `\RPC Control`.
  - `symlink_loop_capped_and_registry_root_coexists` *(Review Focus #3)*: creates cycle `\??\LoopA -> \??\LoopB -> \??\LoopA`, asserts `resolve_path` stops at `16` hops with error; asserts `\` lists `REGISTRY` with type `Key` and `resolve_path(None, "\REGISTRY\Machine", true, false)` stops at `\REGISTRY` with remaining subpath `"Machine"`.

- [ ] **Step 2: Run test to verify it fails**
  - Run: `cargo test -p wineserver-rs --lib standalone`
  - Expected: FAIL (`standalone` module not defined).

- [ ] **Step 3: Implement `object.rs`, `handle.rs`, `namespace.rs`, and expose `pub mod standalone` in `lib.rs`**
  - Implement all 10 `handle.c` operations and all 8 `directory.c`/`symlink.c` operations as clean methods on `ObjectStore`/`HandleTable`/`Namespace`.

- [ ] **Step 4: Run tests to verify they pass**
  - Run: `cargo test -p wineserver-rs --lib standalone`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - Run: `git add wineserver-rs/src/lib.rs wineserver-rs/src/standalone/ && git commit -m "feat(wineserver-rs): add unified ObjectStore, HandleTable, and Wine C Namespace"`

---

### Task 4: 3-Tier `SyncBackend` (`ntsync` → `fsync` → `ServerOnly`) & Sync/Timer Objects

**Files:**
- Create: `wineserver-rs/src/standalone/sync.rs`
- Modify: `wineserver-rs/src/standalone/mod.rs` (export `pub mod sync;`)

**Interfaces:**
- Consumes: `NtsyncDevice`, `NtsyncEvent`, `NtsyncMutex`, `NtsyncSemaphore` (`ntsync.rs`), `ObjectId`, `ObjectStore` (`object.rs`), `FSYNC_SHM_PAGE_SIZE`, `FSYNC_USED_BY_SERVER`, `InprocSyncType` (`protocol_gen.rs`).
- Produces:
  - `pub enum SyncTier { Ntsync, Fsync, ServerOnly }`
  - `pub enum InprocSyncHandle { NtsyncEvent(NtsyncEvent), NtsyncMutex(NtsyncMutex), NtsyncSem(NtsyncSemaphore), Fsync { shm_idx: u32, ty: InprocSyncType } }`
  - `pub struct FsyncShm`: manages `/dev/shm/wine-<ino>-fsync` (`shm_open`, `ftruncate`, `mmap` per `0x10000` page, 16-byte slot bitmap allocator skipping index `0`, per-process index tracking, `alloc_slot(low, high)`, `grab_slot(idx)`, `free_slot(idx)`, `set_event(idx)`, `reset_event(idx)`, `abandon_mutex(idx, tid)`, `cleanup_process(pid)`, `Drop` unlinking SHM).
  - `pub struct SyncEngine` with:
    - `SyncEngine::detect(prefix_ino: u64, no_ntsync: bool, no_fsync: bool) -> Self` (Tier 1 `/dev/ntsync` → Tier 2 `syscall(449, 0,0,0,0,0)` + `FsyncShm::open` → Tier 3 `ServerOnly`)
    - `tier(&self) -> SyncTier`, `ntsync_device_fd(&self) -> Option<RawFd>`, `inproc_device_handle(&self, pid: u32) -> u32`
    - `create_internal_sync(&mut self, manual: bool, signaled: bool) -> Option<InprocSyncHandle>` + `signal_inproc(&self, h: &InprocSyncHandle)` + `reset_inproc(&self, h: &InprocSyncHandle)`
    - Handlers for all 22 Sync & Timer opcodes: `create_event`, `event_op` (Tier 3 full; Tier 1/2 `STATUS_NOT_IMPLEMENTED`), `query_event`, `open_event`, `create_keyed_event`, `open_keyed_event`, `create_mutex`, `release_mutex` (Tier 3 full; Tier 1/2 `STATUS_NOT_IMPLEMENTED`), `open_mutex`, `query_mutex`, `create_semaphore`, `release_semaphore` (Tier 3 full; Tier 1/2 `STATUS_NOT_IMPLEMENTED`), `query_semaphore`, `open_semaphore`, `create_timer`, `open_timer`, `set_timer`, `cancel_timer`, `get_timer_info`, `get_inproc_sync_for_obj`, `fsync_free_shm_idx`, `abandon_thread_mutexes(tid: u32) -> Vec<ObjectId>`.
    - `is_signaled(&self, obj: ObjectId, store: &ObjectStore, tid: u32) -> bool` & `satisfy_wait(&mut self, obj: ObjectId, store: &ObjectStore, tid: u32) -> u32`.
    - `pub fn format_fsync_shm_name(ino: u64) -> String` (matches Wine C `fsync.c:96-99`).

- [ ] **Step 1: Write failing unit tests in `wineserver-rs/src/standalone/sync.rs`**
  - `fsync_shm_name_and_fallback_to_server_only` *(Review Focus #2)*: verifies `format_fsync_shm_name(0x1234) == "/wine-1234-fsync"` and `format_fsync_shm_name(0x1_0000_0005) == "/wine-100000005-fsync"`; tests `SyncEngine::detect(ino, true, true)` selects `ServerOnly` (`inproc_device_handle == 0`); tests `SyncEngine::detect_with_shm_opener` returning `EACCES` degrades cleanly from `Fsync` to `ServerOnly`.
  - `server_only_event_mutex_semaphore_timer_semantics`: tests manual/auto-reset events, `pulse`, recursive mutex acquire/release/not-owned (`STATUS_MUTANT_NOT_OWNED`), semaphore count/max/overflow (`STATUS_SEMAPHORE_LIMIT_EXCEEDED`), and timer due-time/period/cancel/query.
  - `tier1_and_tier2_inproc_sync_lifecycle`: tests `SyncEngine::detect(ino, false, false)` (when `/dev/ntsync` present) and `SyncEngine::detect(ino, true, false)` (`fsync` shm allocation, `futex` word mutation on `set_event`/`reset_event`/`abandon_mutex`, `fsync_free_shm_idx`, and `STATUS_NOT_IMPLEMENTED` on Tier-3-only `event_op` without panicking).

- [ ] **Step 2: Run test to verify it fails**
  - Run: `cargo test -p wineserver-rs --lib standalone::sync`
  - Expected: FAIL (`sync` module does not exist).

- [ ] **Step 3: Implement `wineserver-rs/src/standalone/sync.rs`**
  - Use raw `libc::syscall(libc::SYS_futex, ...)` for `FUTEX_WAKE` and `449` (`__NR_futex_waitv`) for runtime probe.
  - Ensure `FsyncShm` cleans up its `/dev/shm` file on `Drop` and tracks per-process grabbed indices for `cleanup_process(pid)`.
  - Ensure `Timer` objects carry an internal `InprocSyncHandle` (manual-reset event) signaled on expiration and reset on re-arm (`set_timer`).

- [ ] **Step 4: Run tests to verify they pass**
  - Run: `cargo test -p wineserver-rs --lib standalone::sync`
  - Expected: PASS across all 3 tiers.

- [ ] **Step 5: Commit**
  - Run: `git add wineserver-rs/src/standalone/sync.rs wineserver-rs/src/standalone/mod.rs && git commit -m "feat(wineserver-rs): implement 3-tier SyncBackend (ntsync/fsync/server) and Timer"`

---

### Task 5: `Select` Wait Engine, Dual-Queue APC, and Suspend/Resume

**Files:**
- Create: `wineserver-rs/src/standalone/select.rs`
- Modify: `wineserver-rs/src/standalone/mod.rs` (export `pub mod select;`)

**Interfaces:**
- Consumes: `SyncEngine`, `ObjectId`, `ObjectStore`, `HandleTable`, `SelectOp`, `SelectOpcode`, `ApcCall`, `ApcResult`, `WakeUpReply`, `TIMEOUT_INFINITE`.
- Produces:
  - `pub struct PendingWait { pub tid: u32, pub cookie: u64, pub wait_all: bool, pub alertable: bool, pub interruptible: bool, pub targets: Vec<ObjectId>, pub keyed_key: Option<u64>, pub keyed_release: bool, pub deadline_ns: Option<i64> }`
  - `pub struct ThreadApc { pub id: ObjectId, pub call: ApcCall, pub caller_tid: u32, pub target_tid: u32, pub executed: bool, pub result: ApcResult }`
  - `pub struct WaitWakeup { pub tid: u32, pub reply: WakeUpReply }`
  - `pub struct SelectEngine` with `select_op(...) -> SelectOutcome`, `queue_user_apc`, `queue_system_apc`, `get_apc_result`, `notify_object_signaled`, `expire_timeouts`, `cancel_thread_wait`, `next_deadline_ns`, `suspend_thread_state`, `resume_thread_state`.

- [ ] **Step 1: Write failing unit tests in `wineserver-rs/src/standalone/select.rs`**
  - `select_wait_any_all_signal_and_wait_and_keyed_event`: exercises `SELECT_WAIT`, `SELECT_WAIT_ALL`, `SELECT_SIGNAL_AND_WAIT`, `SELECT_KEYED_EVENT_WAIT`/`RELEASE` matching on identical key and blocking on different key.
  - `dual_queue_user_and_system_apc_with_get_apc_result`: verifies `APC_USER` delivers via alertable `select()` without creating an `apc_handle`; verifies system APC (`APC_VIRTUAL_ALLOC`) returns a waitable `ThreadApc` handle, delivers `ApcCall` on `select()`, commits `ApcResult` on next `select(prev_apc)`, signals the `ThreadApc` object, and returns the exact `ApcResult` from `get_apc_result`; verifies `reserve_handle != 0` returns `STATUS_INVALID_HANDLE`.
  - `thread_eof_abandons_mutex_and_wakes_waiter` *(Review Focus #5)*: thread A acquires mutex, thread B blocks in `SELECT_WAIT`, thread A terminates/EOFs → `abandon_thread_mutexes` + `notify_object_signaled` yields `WaitWakeup` for thread B with `signaled == STATUS_ABANDONED_WAIT_0 as i32`.

- [ ] **Step 2: Run test to verify it fails**
  - Run: `cargo test -p wineserver-rs --lib standalone::select`
  - Expected: FAIL (`select` module does not exist).

- [ ] **Step 3: Implement `wineserver-rs/src/standalone/select.rs`**
  - Convert NT `timeout_t` (`< 0` relative 100ns ticks; `>= 0` absolute 100ns ticks since 1601 UTC converted via `CLOCK_REALTIME` delta to `CLOCK_MONOTONIC`; `TIMEOUT_INFINITE` → `None`).
  - Ensure `SELECT_WAIT_ALL` checks all objects are signaled *before* consuming any auto-reset event/semaphore/mutex (atomic satisfy).

- [ ] **Step 4: Run tests to verify they pass**
  - Run: `cargo test -p wineserver-rs --lib standalone::select`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - Run: `git add wineserver-rs/src/standalone/select.rs wineserver-rs/src/standalone/mod.rs && git commit -m "feat(wineserver-rs): add select wait engine, dual-queue APCs, and suspend/resume"`

---

### Task 6: Security `Token` & `Atom` Tables

**Files:**
- Create: `wineserver-rs/src/standalone/token.rs`
- Create: `wineserver-rs/src/standalone/atom.rs`
- Modify: `wineserver-rs/src/standalone/mod.rs` (export `pub mod token; pub mod atom;`)

**Interfaces:**
- Consumes: `Luid`, `LuidAttr`, NTSTATUS constants (`protocol.rs`, `protocol_gen.rs`), `cmp_utf16_ci` (`registry.rs`).
- Produces:
  - `token.rs`: `pub struct TokenStore` with `create_default_admin_token() -> usize` (SIDs `S-1-5-21-0-0-0-1000`, Administrators `S-1-5-32-544`, Everyone `S-1-1-0`, Authenticated Users `S-1-5-11`, High Integrity `S-1-16-12288`; default Wine admin privileges & default DACL), `allocate_luid() -> Luid`, and handlers for all 15 `token.c` opcodes (`create_token`, `open_token`, `adjust_token_privileges`, `get_token_privileges`, `check_token_privileges`, `duplicate_token`, `filter_token`, `access_check`, `get_token_sid`, `get_token_groups`, `get_token_default_dacl`, `set_token_default_dacl`, `allocate_locally_unique_id`, `get_token_info`, `create_linked_token`).
  - `atom.rs`: `pub struct AtomTables { pub global: AtomTable, pub user: AtomTable }` covering all 6 `atom.c` opcodes (`add_atom`, `delete_atom`, `find_atom`, `get_atom_information`, `add_user_atom`, `get_user_atom_name`) with `0x0001..=0xBFFF` integer atoms, `0xC000..=0xFFFF` CI UTF-16 refcounted string atoms, `MAX_ATOM_LEN = 255`.

- [ ] **Step 1: Write failing unit tests in `token.rs` and `atom.rs`**
  - `token_admin_sids_privileges_duplicate_and_access_check`: verifies default admin SID/groups, `allocate_luid` monotonicity, `adjust_token_privileges` + `check_token_privileges`, `duplicate_token` + `filter_token` + `create_linked_token`, and `access_check` granting allowed ACE and denying explicit `ACCESS_DENIED_ACE_TYPE`.
  - `atom_tables_ci_refcount_integer_and_length_cap`: verifies `#42` → atom `42`, case-insensitive add/find `"Foo"` / `"FOO"` returns same `>= 0xC000` atom with refcount `2`, delete decrements then removes, and `len > 255` returns `STATUS_INVALID_PARAMETER`.

- [ ] **Step 2: Run test to verify it fails**
  - Run: `cargo test -p wineserver-rs --lib standalone::token && cargo test -p wineserver-rs --lib standalone::atom`
  - Expected: FAIL (`token` / `atom` modules do not exist).

- [ ] **Step 3: Implement `wineserver-rs/src/standalone/token.rs` and `wineserver-rs/src/standalone/atom.rs`**
  - Follow Wine C `server/token.c` binary SID/ACL/TOKEN_GROUPS/LUID_AND_ATTRIBUTES wire serialization exactly.

- [ ] **Step 4: Run tests to verify they pass**
  - Run: `cargo test -p wineserver-rs --lib standalone::token && cargo test -p wineserver-rs --lib standalone::atom`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - Run: `git add wineserver-rs/src/standalone/token.rs wineserver-rs/src/standalone/atom.rs wineserver-rs/src/standalone/mod.rs && git commit -m "feat(wineserver-rs): add Token security engine and Global/User Atom tables"`

---

### Task 7: `Process`, `Thread`, and `Job` Lifecycle

**Files:**
- Create: `wineserver-rs/src/standalone/process.rs`
- Create: `wineserver-rs/src/standalone/thread.rs`
- Modify: `wineserver-rs/src/standalone/mod.rs` (export `pub mod process; pub mod thread;`)

**Interfaces:**
- Consumes: `ObjectStore`, `ObjectId`, `HandleTable`, `SyncEngine`, `InprocSyncHandle`, `SelectEngine`, `TokenStore`, `Registry` (`prefix_type()`), `wire.rs` (`create_pipe_cloexec`, `send_server_fd_to_client`, `recv_client_fd_from_client`).
- Produces:
  - `process.rs`: `pub struct Process`, `pub struct Job`, handlers for all 26 Wave 3A `process.c` opcodes (`new_process`, `get_new_process_info`, `get_startup_info`, `init_process_done`, `terminate_process`, `get_process_info`, `get_process_debug_info`, `get_process_image_name`, `get_process_vm_counters`, `set_process_info`, `open_process`, `list_processes`, `get_process_idle_event`, `make_process_system`, `grant_process_admin_token`, `create_job`, `open_job`, `assign_job`, `process_in_job`, `set_job_limits`, `set_job_completion_port` [`port == 0` → `STATUS_SUCCESS`; `port != 0` → handle lookup then `STATUS_OBJECT_TYPE_MISMATCH`], `get_job_info`, `terminate_job`, `suspend_process`, `resume_process`, `get_next_process`), `supported_machines_for_prefix(PrefixType) -> &'static [u16]`, `read_parent_pid_from_proc(i32) -> Option<i32>`.
  - `thread.rs`: `pub struct Thread`, handlers for all 14 Wave 3A `thread.c` opcodes + `get_inproc_alert_fd`, and clean teardown routines `cleanup_exiting_thread` / `cleanup_exiting_process`.

- [ ] **Step 1: Write failing unit tests in `process.rs` and `thread.rs`**
  - `supported_machines_win64_and_win32`: asserts `Win64` returns `[0x8664, 0x014c]` and `Win32` returns `[0x014c]`.
  - `process_handle_inheritance_and_job_completion_port_errors`: verifies `OBJ_INHERIT` selective inheritance on `new_process`; verifies `set_job_completion_port` with `0` → `STATUS_SUCCESS`, invalid handle → `STATUS_INVALID_HANDLE`, Event handle → `STATUS_OBJECT_TYPE_MISMATCH`.
  - `process_and_thread_teardown_signals_and_cleans_handles`: verifies last thread exit signals thread object, drains process `HandleTable`, signals process object, and updates `non_system_process_count == 0`.

- [ ] **Step 2: Run test to verify it fails**
  - Run: `cargo test -p wineserver-rs --lib standalone::process && cargo test -p wineserver-rs --lib standalone::thread`
  - Expected: FAIL (`process` / `thread` modules do not exist).

- [ ] **Step 3: Implement `wineserver-rs/src/standalone/process.rs` and `wineserver-rs/src/standalone/thread.rs`**
  - Allocate Wine-compatible PIDs/TIDs (multiples of 4 starting at `0x0008`, never `0`).
  - Wire `init_first_thread` to consume `reply_fd` and `wait_fd` from `process.pending_client_fds`, set `reply.inproc_device` per `SyncEngine::tier()`, and send `/dev/ntsync` FD via `send_server_fd_to_client` in Tier 1.

- [ ] **Step 4: Run tests to verify they pass**
  - Run: `cargo test -p wineserver-rs --lib standalone::process && cargo test -p wineserver-rs --lib standalone::thread`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - Run: `git add wineserver-rs/src/standalone/process.rs wineserver-rs/src/standalone/thread.rs wineserver-rs/src/standalone/mod.rs && git commit -m "feat(wineserver-rs): implement Process, Thread, and Job lifecycle"`

---

### Task 8: `epoll` Event Loop, Complete 312-Opcode Dispatcher, & `--standalone` CLI

**Files:**
- Create: `wineserver-rs/src/standalone/dispatch.rs`
- Modify: `wineserver-rs/src/standalone/mod.rs` (full `StandaloneConfig`, `StandaloneServer`, `epoll` loop)
- Modify: `wineserver-rs/src/server_dir.rs:135-175` (add `acquire_server_lock_resilient`)
- Modify: `wineserver-rs/src/main.rs:1-491` (add `--standalone` / `DOLPHIN_WINESERVER_STANDALONE=1`)

**Interfaces:**
- Consumes: All `standalone/*` modules, `Registry`, `OpcodeStats`, `server_dir`, `wire`.
- Produces:
  - `server_dir.rs`: `pub enum LockAcquisition { Locked(File), NoLockFsFallback, AlreadyHeld }` and `pub fn acquire_server_lock_resilient(path: &Path) -> io::Result<LockAcquisition>` (handles `ENOLCK`, and `EACCES` when `F_GETLK` fails, matching Wine C `server/request.c:810-828`).
  - `standalone/mod.rs`: `StandaloneConfig`, `StandaloneServer::new`, `StandaloneServer::run`, `encode_epoll_tag(kind: u8, gen: u32, slot: u32) -> u64` / `decode_epoll_tag(tag: u64) -> (u8, u32, u32)`, `signalfd`, timer min-heap, reusable `RawRequest`/`RawReply` scratch buffers, and `cleanup_and_flush()`.
  - `standalone/dispatch.rs`: `pub fn dispatch_request(server: &mut StandaloneServer, tid: u32, req: &RawRequest, reply: &mut RawReply)` routing all `115` Wave 3A opcodes (`stats.record_rust(code)`) and returning `STATUS_NOT_IMPLEMENTED` for all `197` deferred/DEAD opcodes.
  - `main.rs`: `--standalone` / `DOLPHIN_WINESERVER_STANDALONE=1` running standalone daemon directly on `SERVER_LOCK_NAME`/`SERVER_SOCKET_NAME` without touching proxy mode.

- [ ] **Step 1: Write failing unit tests in `standalone/mod.rs`, `standalone/dispatch.rs`, and `server_dir.rs`**
  - `stale_epoll_generation_ignored` *(Review Focus #1)*: encodes tag for `(THREAD_REQ_FD, gen=1, slot=3)`, reallocates slot 3 at `gen=2`, asserts `is_tag_current` rejects `gen=1` and accepts `gen=2`.
  - `dispatch_covers_all_312_opcodes_without_panic`: verifies exhaustive Wave 3A count (`115` handled, `197` returning `STATUS_NOT_IMPLEMENTED`) and `OpcodeStats` accounting.
  - `server_lock_resilient_acquire_and_contention`: tests `acquire_server_lock_resilient` returning `Locked` on fresh lock file and `AlreadyHeld` on contention from a forked child.

- [ ] **Step 2: Run test to verify it fails**
  - Run: `cargo test -p wineserver-rs --lib standalone::tests && cargo test -p wineserver-rs --lib server_dir::tests`
  - Expected: FAIL (`StandaloneServer` / `acquire_server_lock_resilient` not defined).

- [ ] **Step 3: Implement `dispatch.rs`, `standalone/mod.rs`, `server_dir.rs`, and `main.rs` CLI wiring**
  - Register listener, `signalfd` (`SIGINT`/`SIGTERM`), process `msg_fd`s, and thread `req_fd`s on `epoll_create1(EPOLL_CLOEXEC)`.
  - Implement `-p[n]` persistence countdown (`None` exits when `non_system_process_count == 0`, `Some(None)` stays alive until signal/`-k`, `Some(Some(secs))` cancels if a new client connects).
  - Bind standalone socket with `chmod 0600` and `listen(fd, 128)`.

- [ ] **Step 4: Run unit tests and build release binary**
  - Run: `cargo test -p wineserver-rs --lib && cargo build --release -p wineserver-rs`
  - Expected: ALL unit tests PASS and `target/release/dolphin-wineserver --help` lists `--standalone`.

- [ ] **Step 5: Commit**
  - Run: `git add wineserver-rs/src/standalone/mod.rs wineserver-rs/src/standalone/dispatch.rs wineserver-rs/src/server_dir.rs wineserver-rs/src/main.rs && git commit -m "feat(wineserver-rs): add epoll standalone event loop, 312-opcode dispatcher, and --standalone CLI"`

---

### Task 9: Wire-Protocol Integration Suite, Differential Oracle vs C `wineserver`, & Wave 3A Final Gate

**Files:**
- Create: `wineserver-rs/tests/standalone_integration.rs`
- Create: `wineserver-rs/tests/differential_oracle.rs`

**Interfaces:**
- Consumes: `env!("CARGO_BIN_EXE_dolphin-wineserver")`, `dist/dolphin-proton-0.3.0/files/bin/wineserver` (read-only oracle, skipped cleanly if absent), `wineserver_rs::{protocol, protocol_gen, wire, server_dir}`.
- Produces: End-to-end automated wire-protocol test suite + differential oracle proving Wave 3A completeness across all 3 sync tiers, cross-distro ABI compliance, and proxy non-regression.

- [ ] **Step 1: Write wire-protocol integration tests (`wineserver-rs/tests/standalone_integration.rs`)**
  - Reusable `WineClient` helper connecting to `/tmp/.wine-<uid>/server-<dev>-<ino>/socket`, receiving `(req_w_fd, SERVER_PROTOCOL_VERSION)` via `SCM_RIGHTS`, sending `reply`/`wait` pipes, and completing `init_first_thread`.
  - Tests:
    - `standalone_handshake_multiprocess_inherit_and_stats_json`: `--standalone -f --stats-file <path>`, `init_first_thread`, `new_process` + handle inheritance, `new_thread` + `init_thread`, clean shutdown, valid stats JSON.
    - `standalone_three_tier_sync_and_abandonment` *(Review Focus #5)*: runs sync suite under (a) default (`/dev/ntsync`), (b) `PROTON_NO_NTSYNC=1` (`fsync` `0x7eadfeef`), and (c) `PROTON_NO_NTSYNC=1 WINEFSYNC=0` (`ServerOnly` `0`): verifies `inproc_device`, `get_inproc_sync_fd`, `get_inproc_alert_fd`, `select` (`WAIT_ANY`, `WAIT_ALL`, `SIGNAL_AND_WAIT`, `KeyedEvent`, timeouts), `Timer` periodic + APC, dual-queue `queue_apc` + `get_apc_result`, `suspend_thread`/`resume_thread`, and mutex abandonment on abrupt thread EOF.
    - `standalone_namespace_registry_notify_atom_token_job`: verifies `\??`, `\DosDevices`, `\REGISTRY` persistence across restart, `set_registry_notification` waking a standalone `Event`, `Atom`, `Token` (`access_check`, `duplicate_token`, `allocate_locally_unique_id`), and `Job`.

- [ ] **Step 2: Write differential oracle tests (`wineserver-rs/tests/differential_oracle.rs`)**
  - Runs identical Wine `v932` request sequences against BOTH `dolphin-wineserver --standalone` AND `dist/dolphin-proton-0.3.0/files/bin/wineserver` on separate clean temporary prefixes, asserting matching `NTSTATUS` and reply semantics for:
    - `init_first_thread` (`supported_machines` on Win64 and `WINEARCH=win32`), handle encoding (`0x0004`, `0x0008`), `dup_handle`, `set_handle_info`, `compare_objects`, `get_object_info`, `get_object_name`.
    - Directory/symlink traversal (`\`, `\??`, `\DosDevices`, `\BaseNamedObjects`, `\ObjectTypes`, `\REGISTRY` key).
    - Tier 3 (`PROTON_NO_NTSYNC=1 WINEFSYNC=0`) `event_op`/`release_mutex`/`release_semaphore`/`query_*`/`select`/`Timer`, plus Tier 1/2 `get_inproc_sync_fd`/`get_inproc_alert_fd` & hybrid server objects.
    - Dual-queue system APC + `get_apc_result`, `set_job_completion_port` error codes, `Atom`, `Registry` CRUD, and `Token` SID/groups/LUIDs.

- [ ] **Step 3: Run full integration + differential oracle suite and fix any mismatches**
  - Run: `cargo test -p wineserver-rs --tests -- --nocapture`
  - Expected: ALL tests in `protocol_abi`, `standalone_integration`, and `differential_oracle` PASS (0 failures).

- [ ] **Step 4: Run complete Wave 3A workspace, cross-distro ABI, and proxy-regression gate**
  - Run:
    ```bash
    python3 scripts/gen-wineserver-protocol.py --check && \
    cargo test --workspace && \
    cargo clippy --workspace --all-targets -- -D warnings && \
    cargo build --release -p wineserver-rs && \
    readelf -d target/release/dolphin-wineserver | grep NEEDED && \
    readelf -V target/release/dolphin-wineserver | grep -E 'Name: GLIBC_'
    ```
  - Expected: `[protocol-gen] OK`, all workspace tests PASS, `0` clippy warnings, `DT_NEEDED <= {libc.so.6, libgcc_s.so.1}`, every non-`WEAK` `GLIBC_` entry `<= GLIBC_2.34`.
  - Proxy-mode regression check (read-only against `dist/dolphin-proton-0.3.0`, without mutating `dist/`):
    ```bash
    DOLPHIN_PROTON_RUST_WINESERVER=1 \
    DOLPHIN_PROTON_RUST_WINESERVER_BIN="$PWD/target/release/dolphin-wineserver" \
    python3 scripts/e2e-games-test.py --runner "$PWD/dist/dolphin-proton-0.3.0" --games stella_sora,gfl2 --duration 30
    ```
  - Expected: `Summary: 2 PASS, 0 WARN, 0 FAIL (total 2)` and `stat -c '%Y' dist/dolphin-proton-0.3.0` unchanged (`1798366268`).

- [ ] **Step 5: Commit**
  - Run: `git add wineserver-rs/tests/standalone_integration.rs wineserver-rs/tests/differential_oracle.rs && git commit -m "test(wineserver-rs): add Wave 3A standalone integration suite and C wineserver differential oracle"`
