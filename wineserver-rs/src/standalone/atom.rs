use std::cmp::Ordering;

use crate::protocol::{
    AddAtomReply, AddUserAtomReply, DeleteAtomReply, DeleteAtomRequest, FindAtomReply,
    GetAtomInformationReply, GetAtomInformationRequest, GetUserAtomNameReply,
    GetUserAtomNameRequest, RawReply, RawRequest, STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER,
    STATUS_NO_MEMORY, STATUS_OBJECT_NAME_INVALID, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_SUCCESS,
    decode_req, encode_reply,
};
use crate::registry::cmp_utf16_ci;

pub const MAX_ATOM_LEN: usize = 255;
pub const MIN_STR_ATOM: u16 = 0xC000;
pub const MAX_INT_ATOM: u16 = 0xC000;
pub const MAX_ATOMS: usize = 0x4000;

const DEFAULT_GLOBAL_ATOMS: &[&str] = &[
    "StdExit",
    "StdNewDocument",
    "StdOpenDocument",
    "StdEditDocument",
    "StdNewfromTemplate",
    "StdCloseDocument",
    "StdShowItem",
    "StdDoVerbItem",
    "System",
    "OLEsystem",
    "StdDocumentName",
    "Protocols",
    "Topics",
    "Formats",
    "Status",
    "EditEnvItems",
    "True",
    "False",
    "Change",
    "Save",
    "Close",
    "MSDraw",
    "CC32SubclassInfo",
];

const DEFAULT_USER_ATOMS: &[&str] = &[
    "USER32",
    "ObjectLink",
    "OwnerLink",
    "Native",
    "Binary",
    "FileName",
    "FileNameW",
    "NetworkName",
    "DataObject",
    "Embedded Object",
    "Embed Source",
    "Custom Link Source",
    "Link Source",
    "Object Descriptor",
    "Link Source Descriptor",
    "OleDraw",
    "PBrush",
    "MSDraw",
    "Ole Private Data",
    "Screen Picture",
    "OleClipboardPersistOnFlush",
    "MoreOlePrivateData",
    "Button",
    "Edit",
    "Static",
    "ListBox",
    "ScrollBar",
    "ComboBox",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AtomEntry {
    pub atom: u16,
    pub count: i32,
    pub name: Vec<u16>,
}

#[derive(Debug, Clone)]
pub struct AtomTable {
    entries: Vec<Option<AtomEntry>>,
}

impl Default for AtomTable {
    fn default() -> Self {
        Self::new()
    }
}

fn get_int_atom_value(name: &[u16]) -> Option<u16> {
    let (&first, rest) = name.split_first()?;
    if first != b'#' as u16 {
        return None;
    }
    let mut val: u32 = 0;
    for &ch in rest {
        if ch < b'0' as u16 || ch > b'9' as u16 {
            return None;
        }
        val = val * 10 + (ch - b'0' as u16) as u32;
        if val >= MAX_INT_ATOM as u32 {
            return None;
        }
    }
    if val == 0 { None } else { Some(val as u16) }
}

fn decode_atom_name(data: &[u8]) -> Result<Vec<u16>, u32> {
    if data.is_empty() {
        return Err(STATUS_OBJECT_NAME_INVALID);
    }
    if data.len() > MAX_ATOM_LEN * 2 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    if (data.len() & 1) != 0 {
        return Err(STATUS_OBJECT_NAME_INVALID);
    }
    let name: Vec<u16> = data
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .collect();
    Ok(name)
}

fn encode_utf16_truncated(name: &[u16], max_bytes: usize) -> (u32, Vec<u8>) {
    let total = (name.len() * 2) as u32;
    let copy_len = (total as usize).min(max_bytes);
    let mut out = Vec::with_capacity(copy_len);
    for &ch in name {
        if out.len() >= copy_len {
            break;
        }
        let bytes = ch.to_le_bytes();
        let take = (copy_len - out.len()).min(2);
        out.extend_from_slice(&bytes[..take]);
    }
    (total, out)
}

fn err_reply(status: u32) -> RawReply {
    let mut reply = RawReply::zeroed();
    reply.set_error(status);
    reply
}

impl AtomTable {
    pub fn new() -> Self {
        Self {
            // Slot 0 (atom 0xC000) is reserved, matching server/atom.c.
            entries: vec![None],
        }
    }

    pub fn new_global() -> Self {
        let mut table = Self::new();
        for name in DEFAULT_GLOBAL_ATOMS {
            let wide: Vec<u16> = name.encode_utf16().collect();
            table.add_atom(&wide).expect("default global atom must fit");
        }
        table
    }

    pub fn new_user() -> Self {
        let mut table = Self::new();
        for name in DEFAULT_USER_ATOMS {
            let wide: Vec<u16> = name.encode_utf16().collect();
            table.add_atom(&wide).expect("default user atom must fit");
        }
        table
    }

    fn find_slot_ci(&self, name: &[u16]) -> Option<usize> {
        self.entries
            .iter()
            .enumerate()
            .skip(1)
            .find_map(|(idx, slot)| {
                slot.as_ref()
                    .filter(|e| cmp_utf16_ci(&e.name, name) == Ordering::Equal)
                    .map(|_| idx)
            })
    }

    fn entry_idx(&self, atom: u16) -> Result<usize, u32> {
        if atom < MIN_STR_ATOM {
            return Err(STATUS_INVALID_HANDLE);
        }
        let idx = (atom - MIN_STR_ATOM) as usize;
        if idx == 0 {
            return Err(STATUS_INVALID_HANDLE);
        }
        match self.entries.get(idx) {
            Some(Some(_)) => Ok(idx),
            _ => Err(STATUS_INVALID_HANDLE),
        }
    }

    pub fn add_atom(&mut self, name: &[u16]) -> Result<u16, u32> {
        if name.is_empty() {
            return Err(STATUS_OBJECT_NAME_INVALID);
        }
        if name.len() > MAX_ATOM_LEN {
            return Err(STATUS_INVALID_PARAMETER);
        }
        if let Some(int_atom) = get_int_atom_value(name) {
            return Ok(int_atom);
        }

        if let Some(idx) = self.find_slot_ci(name) {
            let entry = self.entries[idx].as_mut().unwrap();
            entry.count = entry.count.saturating_add(1);
            return Ok(entry.atom);
        }

        let free_idx = (1..self.entries.len()).find(|&idx| self.entries[idx].is_none());
        let idx = match free_idx {
            Some(i) => i,
            None => {
                if self.entries.len() >= MAX_ATOMS {
                    return Err(STATUS_NO_MEMORY);
                }
                let i = self.entries.len();
                self.entries.push(None);
                i
            }
        };
        let atom = MIN_STR_ATOM + idx as u16;
        self.entries[idx] = Some(AtomEntry {
            atom,
            count: 1,
            name: name.to_vec(),
        });
        Ok(atom)
    }

    pub fn delete_atom(&mut self, atom: u16) -> Result<(), u32> {
        let idx = self.entry_idx(atom)?;
        let remove = {
            let entry = self.entries[idx].as_mut().unwrap();
            entry.count -= 1;
            entry.count <= 0
        };
        if remove {
            self.entries[idx] = None;
        }
        Ok(())
    }

    pub fn find_atom(&self, name: &[u16]) -> Result<u16, u32> {
        if name.is_empty() {
            return Err(STATUS_OBJECT_NAME_INVALID);
        }
        if name.len() > MAX_ATOM_LEN {
            return Err(STATUS_INVALID_PARAMETER);
        }
        if let Some(int_atom) = get_int_atom_value(name) {
            return Ok(int_atom);
        }
        let idx = self.find_slot_ci(name).ok_or(STATUS_OBJECT_NAME_NOT_FOUND)?;
        Ok(self.entries[idx].as_ref().unwrap().atom)
    }

    pub fn get_atom_info(&self, atom: u16) -> Result<(i32, i32, &[u16]), u32> {
        let idx = self.entry_idx(atom)?;
        let entry = self.entries[idx].as_ref().unwrap();
        Ok((entry.count, 0, &entry.name))
    }

    pub fn grab_atom(&mut self, atom: u16) -> Result<u16, u32> {
        if atom < MIN_STR_ATOM {
            return Ok(atom);
        }
        let idx = self.entry_idx(atom)?;
        let entry = self.entries[idx].as_mut().unwrap();
        entry.count = entry.count.saturating_add(1);
        Ok(atom)
    }

    pub fn release_atom(&mut self, atom: u16) -> Result<(), u32> {
        if atom < MIN_STR_ATOM {
            return Ok(());
        }
        self.delete_atom(atom)
    }
}

#[derive(Debug, Clone)]
pub struct AtomTables {
    pub global: AtomTable,
    pub user: AtomTable,
}

impl Default for AtomTables {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomTables {
    pub fn new() -> Self {
        Self {
            global: AtomTable::new_global(),
            user: AtomTable::new_user(),
        }
    }

    pub fn handle_add_atom(&mut self, req: &RawRequest) -> RawReply {
        let name = match decode_atom_name(&req.data) {
            Ok(n) => n,
            Err(status) => return err_reply(status),
        };
        match self.global.add_atom(&name) {
            Ok(atom) => encode_reply(
                &AddAtomReply {
                    atom: atom as u32,
                    ..Default::default()
                },
                Vec::new(),
            ),
            Err(status) => err_reply(status),
        }
    }

    pub fn handle_delete_atom(&mut self, req: &RawRequest) -> RawReply {
        let body: DeleteAtomRequest = decode_req(req);
        if body.atom > u16::MAX as u32 {
            return err_reply(STATUS_INVALID_HANDLE);
        }
        match self.global.delete_atom(body.atom as u16) {
            Ok(()) => encode_reply(&DeleteAtomReply::default(), Vec::new()),
            Err(status) => err_reply(status),
        }
    }

    pub fn handle_find_atom(&self, req: &RawRequest) -> RawReply {
        let name = match decode_atom_name(&req.data) {
            Ok(n) => n,
            Err(status) => return err_reply(status),
        };
        match self.global.find_atom(&name) {
            Ok(atom) => encode_reply(
                &FindAtomReply {
                    atom: atom as u32,
                    ..Default::default()
                },
                Vec::new(),
            ),
            Err(status) => err_reply(status),
        }
    }

    pub fn handle_get_atom_information(&self, req: &RawRequest) -> RawReply {
        let body: GetAtomInformationRequest = decode_req(req);
        let invalid = || {
            let mut reply = encode_reply(
                &GetAtomInformationReply {
                    count: -1,
                    ..Default::default()
                },
                Vec::new(),
            );
            reply.set_error(STATUS_INVALID_HANDLE);
            reply
        };
        if body.atom > u16::MAX as u32 {
            return invalid();
        }
        match self.global.get_atom_info(body.atom as u16) {
            Ok((count, pinned, name)) => {
                let (total, data) = encode_utf16_truncated(name, req.reply_max_size() as usize);
                let mut reply = encode_reply(
                    &GetAtomInformationReply {
                        count,
                        pinned,
                        total,
                        ..Default::default()
                    },
                    data,
                );
                reply.set_error(STATUS_SUCCESS);
                reply
            }
            Err(_) => invalid(),
        }
    }

    pub fn handle_add_user_atom(&mut self, req: &RawRequest) -> RawReply {
        let name = match decode_atom_name(&req.data) {
            Ok(n) => n,
            Err(status) => return err_reply(status),
        };
        match self.user.add_atom(&name) {
            Ok(atom) => encode_reply(
                &AddUserAtomReply {
                    atom: atom as u32,
                    ..Default::default()
                },
                Vec::new(),
            ),
            Err(status) => err_reply(status),
        }
    }

    pub fn handle_get_user_atom_name(&self, req: &RawRequest) -> RawReply {
        let body: GetUserAtomNameRequest = decode_req(req);
        if body.atom > u16::MAX as u32 {
            return err_reply(STATUS_INVALID_HANDLE);
        }
        match self.user.get_atom_info(body.atom as u16) {
            Ok((_count, _pinned, name)) => {
                let (total, data) = encode_utf16_truncated(name, req.reply_max_size() as usize);
                let mut reply = encode_reply(
                    &GetUserAtomNameReply {
                        total,
                        ..Default::default()
                    },
                    data,
                );
                reply.set_error(STATUS_SUCCESS);
                reply
            }
            Err(status) => err_reply(status),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{RequestCode, encode_reply};

    fn utf16_bytes(s: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(s.len() * 2);
        for u in s.encode_utf16() {
            out.extend_from_slice(&u.to_le_bytes());
        }
        out
    }

    fn make_req(code: RequestCode, data: Vec<u8>, max_reply: u32) -> RawRequest {
        let mut req = RawRequest::zeroed();
        req.write_i32(0, code as i32);
        req.write_u32(4, data.len() as u32);
        req.write_u32(8, max_reply);
        req.data = data;
        req
    }

    fn make_atom_req<T: Copy>(code: RequestCode, body: &T, max_reply: u32) -> RawRequest {
        let encoded = encode_reply(body, Vec::new());
        let mut req = RawRequest::zeroed();
        req.fixed = encoded.fixed;
        req.write_i32(0, code as i32);
        req.write_u32(4, 0);
        req.write_u32(8, max_reply);
        req
    }

    #[test]
    fn atom_tables_ci_refcount_integer_and_length_cap() {
        let mut tables = AtomTables::new();

        // Integer atom "#42" -> 42 (add and find)
        let add_int = tables.handle_add_atom(&make_req(RequestCode::AddAtom, utf16_bytes("#42"), 0));
        assert_eq!(add_int.error(), STATUS_SUCCESS);
        let add_int_reply: AddAtomReply = decode_req(&RawRequest {
            fixed: add_int.fixed,
            data: Vec::new(),
        });
        assert_eq!(add_int_reply.atom, 42);

        let find_int = tables.handle_find_atom(&make_req(RequestCode::FindAtom, utf16_bytes("#42"), 0));
        assert_eq!(find_int.error(), STATUS_SUCCESS);
        let find_int_reply: FindAtomReply = decode_req(&RawRequest {
            fixed: find_int.fixed,
            data: Vec::new(),
        });
        assert_eq!(find_int_reply.atom, 42);

        // Edge integer atoms: "#49151" (0xBFFF) is valid integer atom; "#49152" (0xC000) becomes string atom.
        let max_int_atom = tables
            .global
            .add_atom(&"#49151".encode_utf16().collect::<Vec<_>>())
            .unwrap();
        assert_eq!(max_int_atom, 0xBFFF);
        let overflow_int_atom = tables
            .global
            .add_atom(&"#49152".encode_utf16().collect::<Vec<_>>())
            .unwrap();
        assert!(overflow_int_atom >= MIN_STR_ATOM);
        assert_eq!(
            tables.global.find_atom(&"#0".encode_utf16().collect::<Vec<_>>()),
            Err(STATUS_OBJECT_NAME_NOT_FOUND)
        );

        // Case-insensitive add/find "Foo" / "FOO" returns same >= 0xC000 atom with refcount 2.
        let r1 = tables.handle_add_atom(&make_req(RequestCode::AddAtom, utf16_bytes("Foo"), 0));
        assert_eq!(r1.error(), STATUS_SUCCESS);
        let atom1 = decode_req::<AddAtomReply>(&RawRequest {
            fixed: r1.fixed,
            data: Vec::new(),
        })
        .atom;
        assert!(atom1 >= MIN_STR_ATOM as u32);

        let r2 = tables.handle_add_atom(&make_req(RequestCode::AddAtom, utf16_bytes("FOO"), 0));
        assert_eq!(r2.error(), STATUS_SUCCESS);
        let atom2 = decode_req::<AddAtomReply>(&RawRequest {
            fixed: r2.fixed,
            data: Vec::new(),
        })
        .atom;
        assert_eq!(atom2, atom1);

        let rf = tables.handle_find_atom(&make_req(RequestCode::FindAtom, utf16_bytes("fOo"), 0));
        assert_eq!(rf.error(), STATUS_SUCCESS);
        assert_eq!(
            decode_req::<FindAtomReply>(&RawRequest {
                fixed: rf.fixed,
                data: Vec::new(),
            })
            .atom,
            atom1
        );

        let info_req = GetAtomInformationRequest {
            atom: atom1,
            ..Default::default()
        };
        let info = tables.handle_get_atom_information(&make_atom_req(
            RequestCode::GetAtomInformation,
            &info_req,
            64,
        ));
        assert_eq!(info.error(), STATUS_SUCCESS);
        let info_reply: GetAtomInformationReply = decode_req(&RawRequest {
            fixed: info.fixed,
            data: Vec::new(),
        });
        assert_eq!(info_reply.count, 2);
        assert_eq!(info_reply.pinned, 0);
        assert_eq!(info_reply.total, 6);
        assert_eq!(info.data, utf16_bytes("Foo"));

        // Truncated get_atom_information still reports full `total`.
        let trunc = tables.handle_get_atom_information(&make_atom_req(
            RequestCode::GetAtomInformation,
            &info_req,
            4,
        ));
        assert_eq!(trunc.error(), STATUS_SUCCESS);
        let trunc_reply: GetAtomInformationReply = decode_req(&RawRequest {
            fixed: trunc.fixed,
            data: Vec::new(),
        });
        assert_eq!(trunc_reply.total, 6);
        assert_eq!(trunc.data.len(), 4);

        // Delete decrements refcount 2 -> 1, then removes entry.
        let del_req = DeleteAtomRequest {
            atom: atom1,
            ..Default::default()
        };
        assert_eq!(
            tables
                .handle_delete_atom(&make_atom_req(RequestCode::DeleteAtom, &del_req, 0))
                .error(),
            STATUS_SUCCESS
        );
        let info_after = tables.handle_get_atom_information(&make_atom_req(
            RequestCode::GetAtomInformation,
            &info_req,
            64,
        ));
        assert_eq!(
            decode_req::<GetAtomInformationReply>(&RawRequest {
                fixed: info_after.fixed,
                data: Vec::new(),
            })
            .count,
            1
        );

        assert_eq!(
            tables
                .handle_delete_atom(&make_atom_req(RequestCode::DeleteAtom, &del_req, 0))
                .error(),
            STATUS_SUCCESS
        );
        let info_gone = tables.handle_get_atom_information(&make_atom_req(
            RequestCode::GetAtomInformation,
            &info_req,
            64,
        ));
        assert_eq!(info_gone.error(), STATUS_INVALID_HANDLE);
        assert_eq!(
            decode_req::<GetAtomInformationReply>(&RawRequest {
                fixed: info_gone.fixed,
                data: Vec::new(),
            })
            .count,
            -1
        );
        assert_eq!(
            tables
                .handle_find_atom(&make_req(RequestCode::FindAtom, utf16_bytes("foo"), 0))
                .error(),
            STATUS_OBJECT_NAME_NOT_FOUND
        );

        // Empty name -> STATUS_OBJECT_NAME_INVALID; len > 255 -> STATUS_INVALID_PARAMETER; len == 255 succeeds.
        assert_eq!(
            tables
                .handle_add_atom(&make_req(RequestCode::AddAtom, Vec::new(), 0))
                .error(),
            STATUS_OBJECT_NAME_INVALID
        );
        let len_256 = "A".repeat(MAX_ATOM_LEN + 1);
        assert_eq!(
            tables
                .handle_add_atom(&make_req(RequestCode::AddAtom, utf16_bytes(&len_256), 0))
                .error(),
            STATUS_INVALID_PARAMETER
        );
        assert_eq!(
            tables
                .handle_find_atom(&make_req(RequestCode::FindAtom, utf16_bytes(&len_256), 0))
                .error(),
            STATUS_INVALID_PARAMETER
        );
        let len_255 = "B".repeat(MAX_ATOM_LEN);
        let len_255_rep = tables.handle_add_atom(&make_req(RequestCode::AddAtom, utf16_bytes(&len_255), 0));
        assert_eq!(len_255_rep.error(), STATUS_SUCCESS);
        // First new atom added after deleting `atom1` reuses `atom1`'s freed slot.
        let len_255_atom = decode_req::<AddAtomReply>(&RawRequest {
            fixed: len_255_rep.fixed,
            data: Vec::new(),
        })
        .atom;
        assert_eq!(len_255_atom, atom1);

        // Pre-populated global & user tables (matching server/atom.c).
        assert_eq!(
            tables
                .handle_find_atom(&make_req(RequestCode::FindAtom, utf16_bytes("StdExit"), 0))
                .error(),
            STATUS_SUCCESS
        );
        let ua_add = tables.handle_add_user_atom(&make_req(
            RequestCode::AddUserAtom,
            utf16_bytes("CustomClass"),
            0,
        ));
        assert_eq!(ua_add.error(), STATUS_SUCCESS);
        let uatom = decode_req::<AddUserAtomReply>(&RawRequest {
            fixed: ua_add.fixed,
            data: Vec::new(),
        })
        .atom;
        assert!(uatom > MIN_STR_ATOM as u32);
        let u_name = tables.handle_get_user_atom_name(&make_atom_req(
            RequestCode::GetUserAtomName,
            &GetUserAtomNameRequest {
                atom: uatom,
                ..Default::default()
            },
            64,
        ));
        assert_eq!(u_name.error(), STATUS_SUCCESS);
        assert_eq!(
            decode_req::<GetUserAtomNameReply>(&RawRequest {
                fixed: u_name.fixed,
                data: Vec::new(),
            })
            .total,
            ("CustomClass".len() * 2) as u32
        );
        assert_eq!(u_name.data, utf16_bytes("CustomClass"));

        let button_atom = tables
            .user
            .find_atom(&"BUTTON".encode_utf16().collect::<Vec<_>>())
            .unwrap();
        assert!(button_atom > MIN_STR_ATOM);
        assert_eq!(
            tables
                .handle_delete_atom(&make_atom_req(
                    RequestCode::DeleteAtom,
                    &DeleteAtomRequest {
                        atom: 42,
                        ..Default::default()
                    },
                    0
                ))
                .error(),
            STATUS_INVALID_HANDLE
        );

        // Reserved 0xC000 check.
        assert_eq!(
            tables.global.get_atom_info(MIN_STR_ATOM),
            Err(STATUS_INVALID_HANDLE)
        );
    }
}
