use std::fs::File;
use std::io::{self, Write};
use std::path::Path;

pub use crate::protocol_gen::*;

pub const INIT_FIRST_THREAD_REQ_REPLY_FD_OFF: usize = 24;
pub const INIT_FIRST_THREAD_REPLY_PID_OFF: usize = 8;
pub const INIT_FIRST_THREAD_REPLY_TID_OFF: usize = 12;

pub const INIT_THREAD_REQ_REPLY_FD_OFF: usize = 16;

pub const NEW_THREAD_REQ_REQUEST_FD_OFF: usize = 24;
pub const NEW_THREAD_REPLY_TID_OFF: usize = 8;

pub const NEW_PROCESS_REQ_SOCKET_FD_OFF: usize = 28;
pub const NEW_PROCESS_REPLY_PID_OFF: usize = 12;

pub const ALLOC_LUID_REPLY_LOW_OFF: usize = 8;
pub const ALLOC_LUID_REPLY_HIGH_OFF: usize = 12;

#[repr(C)]
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct RequestHeader {
    pub req: i32,
    pub request_size: u32,
    pub reply_size: u32,
}

#[repr(C)]
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct ReplyHeader {
    pub error: u32,
    pub reply_size: u32,
}

#[repr(C)]
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct SendFd {
    pub tid: u32,
    pub fd: i32,
}

#[repr(C)]
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct WakeUpReply {
    pub cookie: u64,
    pub signaled: i32,
    pub _pad: i32,
}

#[repr(C)]
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct Luid {
    pub low_part: u32,
    pub high_part: i32,
}

const _: () = assert!(std::mem::size_of::<RequestHeader>() == REQUEST_HEADER_SIZE);
const _: () = assert!(std::mem::size_of::<ReplyHeader>() == REPLY_HEADER_SIZE);
const _: () = assert!(std::mem::size_of::<SendFd>() == 8);
const _: () = assert!(std::mem::size_of::<WakeUpReply>() == 16);
const _: () = assert!(std::mem::size_of::<Luid>() == 8);

#[derive(Debug, Clone)]
pub struct RawRequest {
    pub fixed: [u8; MAX_REQUEST_SIZE],
    pub data: Vec<u8>,
}

impl RawRequest {
    pub fn zeroed() -> Self {
        Self {
            fixed: [0u8; MAX_REQUEST_SIZE],
            data: Vec::new(),
        }
    }

    pub fn req_code_raw(&self) -> i32 {
        self.read_i32(0)
    }

    pub fn req_code(&self) -> Option<RequestCode> {
        RequestCode::from_i32(self.req_code_raw())
    }

    pub fn request_size(&self) -> u32 {
        self.read_u32(4)
    }

    pub fn reply_max_size(&self) -> u32 {
        self.read_u32(8)
    }

    pub fn read_i32(&self, off: usize) -> i32 {
        i32::from_ne_bytes([
            self.fixed[off],
            self.fixed[off + 1],
            self.fixed[off + 2],
            self.fixed[off + 3],
        ])
    }

    pub fn read_u32(&self, off: usize) -> u32 {
        u32::from_ne_bytes([
            self.fixed[off],
            self.fixed[off + 1],
            self.fixed[off + 2],
            self.fixed[off + 3],
        ])
    }

    pub fn write_i32(&mut self, off: usize, val: i32) {
        self.fixed[off..off + 4].copy_from_slice(&val.to_ne_bytes());
    }

    pub fn write_u32(&mut self, off: usize, val: u32) {
        self.fixed[off..off + 4].copy_from_slice(&val.to_ne_bytes());
    }
}

#[derive(Debug, Clone)]
pub struct RawReply {
    pub fixed: [u8; MAX_REQUEST_SIZE],
    pub data: Vec<u8>,
}

impl RawReply {
    pub fn zeroed() -> Self {
        Self {
            fixed: [0u8; MAX_REQUEST_SIZE],
            data: Vec::new(),
        }
    }

    pub fn error(&self) -> u32 {
        self.read_u32(0)
    }

    pub fn reply_size(&self) -> u32 {
        self.read_u32(4)
    }

    pub fn set_error(&mut self, err: u32) {
        self.write_u32(0, err);
    }

    pub fn set_reply_size(&mut self, size: u32) {
        self.write_u32(4, size);
    }

    pub fn read_u32(&self, off: usize) -> u32 {
        u32::from_ne_bytes([
            self.fixed[off],
            self.fixed[off + 1],
            self.fixed[off + 2],
            self.fixed[off + 3],
        ])
    }

    pub fn read_i32(&self, off: usize) -> i32 {
        i32::from_ne_bytes([
            self.fixed[off],
            self.fixed[off + 1],
            self.fixed[off + 2],
            self.fixed[off + 3],
        ])
    }

    pub fn write_u32(&mut self, off: usize, val: u32) {
        self.fixed[off..off + 4].copy_from_slice(&val.to_ne_bytes());
    }

    pub fn write_i32(&mut self, off: usize, val: i32) {
        self.fixed[off..off + 4].copy_from_slice(&val.to_ne_bytes());
    }
}

#[derive(Debug, Clone)]
pub struct OpcodeStats {
    pub counts: [u64; REQ_NB_REQUESTS],
    pub rust_handled: [u64; REQ_NB_REQUESTS],
    pub unknown: u64,
}

impl Default for OpcodeStats {
    fn default() -> Self {
        Self::new()
    }
}

impl OpcodeStats {
    pub fn new() -> Self {
        Self {
            counts: [0u64; REQ_NB_REQUESTS],
            rust_handled: [0u64; REQ_NB_REQUESTS],
            unknown: 0,
        }
    }

    pub fn record_proxied(&mut self, raw_req: i32) {
        if let Some(code) = RequestCode::from_i32(raw_req) {
            self.counts[code.as_usize()] += 1;
        } else {
            self.unknown += 1;
        }
    }

    pub fn record_rust(&mut self, code: RequestCode) {
        let idx = code.as_usize();
        self.counts[idx] += 1;
        self.rust_handled[idx] += 1;
    }

    pub fn total_requests(&self) -> u64 {
        self.counts.iter().copied().sum::<u64>() + self.unknown
    }

    pub fn total_rust_handled(&self) -> u64 {
        self.rust_handled.iter().copied().sum()
    }

    pub fn top_opcodes(&self, limit: usize) -> Vec<(usize, &'static str, u64, u64)> {
        let mut items: Vec<(usize, &'static str, u64, u64)> = self
            .counts
            .iter()
            .enumerate()
            .filter(|(_, count)| **count > 0)
            .map(|(idx, count)| (idx, REQUEST_NAMES[idx], *count, self.rust_handled[idx]))
            .collect();
        items.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
        items.truncate(limit);
        items
    }

    pub fn format_summary(&self, limit: usize) -> String {
        let mut out = format!(
            "total_requests={} rust_handled={} unknown={}\n",
            self.total_requests(),
            self.total_rust_handled(),
            self.unknown
        );
        for (idx, name, count, rust_cnt) in self.top_opcodes(limit) {
            out.push_str(&format!(
                "  {:3} {:34} total={:<8} rust={}\n",
                idx, name, count, rust_cnt
            ));
        }
        out
    }

    pub fn write_json(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let mut f = File::create(path)?;
        let ops = self.top_opcodes(REQ_NB_REQUESTS);
        writeln!(f, "{{")?;
        writeln!(f, "  \"protocol_version\": {},", SERVER_PROTOCOL_VERSION)?;
        writeln!(f, "  \"opcode_count\": {},", REQ_NB_REQUESTS)?;
        writeln!(f, "  \"total_requests\": {},", self.total_requests())?;
        writeln!(f, "  \"rust_handled_total\": {},", self.total_rust_handled())?;
        writeln!(f, "  \"unknown\": {},", self.unknown)?;
        writeln!(f, "  \"opcodes\": [")?;
        for (i, (idx, name, count, rust_cnt)) in ops.iter().enumerate() {
            let comma = if i + 1 == ops.len() { "" } else { "," };
            writeln!(
                f,
                "    {{\"id\": {}, \"name\": \"{}\", \"count\": {}, \"rust\": {}}}{}",
                idx, name, count, rust_cnt, comma
            )?;
        }
        writeln!(f, "  ]")?;
        writeln!(f, "}}")?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_constants_and_core_opcodes() {
        assert_eq!(SERVER_PROTOCOL_VERSION, 932);
        assert_eq!(REQ_NB_REQUESTS, 312);
        assert_eq!(RequestCode::NewProcess as i32, 0);
        assert_eq!(RequestCode::NewThread as i32, 2);
        assert_eq!(RequestCode::InitFirstThread as i32, 5);
        assert_eq!(RequestCode::InitThread as i32, 6);
        assert_eq!(RequestCode::AllocateLocallyUniqueId as i32, 254);
        assert_eq!(RequestCode::GetInprocSyncFd as i32, 301);
        assert_eq!(
            RequestCode::from_i32(254),
            Some(RequestCode::AllocateLocallyUniqueId)
        );
        assert_eq!(RequestCode::AllocateLocallyUniqueId.name(), "allocate_locally_unique_id");
        assert_eq!(RequestCode::from_i32(312), None);
    }

    #[test]
    fn opcode_stats_and_json_roundtrip() {
        let mut stats = OpcodeStats::new();
        stats.record_proxied(RequestCode::InitFirstThread as i32);
        stats.record_proxied(RequestCode::NewThread as i32);
        stats.record_proxied(RequestCode::NewThread as i32);
        stats.record_rust(RequestCode::AllocateLocallyUniqueId);
        stats.record_proxied(9999);

        assert_eq!(stats.total_requests(), 5);
        assert_eq!(stats.total_rust_handled(), 1);
        assert_eq!(stats.unknown, 1);

        let top = stats.top_opcodes(2);
        assert_eq!(top[0].1, "new_thread");
        assert_eq!(top[0].2, 2);

        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("stats.json");
        stats.write_json(&out).unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(text.contains("\"protocol_version\": 932"));
        assert!(text.contains("\"rust_handled_total\": 1"));
        assert!(text.contains("\"allocate_locally_unique_id\""));
    }
}
