use std::fmt::Write as _;

use crate::protocol::{REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_SZ};
use crate::registry::{KEY_SYMLINK, KEY_VOLATILE, KeyId, PrefixType, Registry, TICKS_1601_TO_1970, utf16_to_bytes};

fn to_hex_digit(b: u8) -> Option<u16> {
    match b {
        b'0'..=b'9' => Some((b - b'0') as u16),
        b'a'..=b'f' => Some((b - b'a' + 10) as u16),
        b'A'..=b'F' => Some((b - b'A' + 10) as u16),
        _ => None,
    }
}

/// Parse a Wine `.reg` v2 escaped string matching `server/unicode.c:parse_strW`.
/// Returns UTF-16 code units (WITHOUT trailing NUL) and byte offset right after `end_char`.
pub fn parse_wine_escaped_str(input: &str, end_char: char) -> Option<(Vec<u16>, usize)> {
    let bytes = input.as_bytes();
    let end_byte = end_char as u8;
    let mut out: Vec<u16> = Vec::new();
    let mut i = 0;

    while i < bytes.len() && bytes[i] != end_byte {
        if bytes[i] == b'\\' {
            i += 1;
            if i >= bytes.len() {
                return None;
            }
            match bytes[i] {
                b'a' => {
                    out.push(0x07);
                    i += 1;
                }
                b'b' => {
                    out.push(0x08);
                    i += 1;
                }
                b'e' => {
                    out.push(0x1b);
                    i += 1;
                }
                b'f' => {
                    out.push(0x0c);
                    i += 1;
                }
                b'n' => {
                    out.push(0x0a);
                    i += 1;
                }
                b'r' => {
                    out.push(0x0d);
                    i += 1;
                }
                b't' => {
                    out.push(0x09);
                    i += 1;
                }
                b'v' => {
                    out.push(0x0b);
                    i += 1;
                }
                b'x' => {
                    i += 1;
                    if let Some(d0) = bytes.get(i).copied().and_then(to_hex_digit) {
                        let mut val = d0;
                        i += 1;
                        for _ in 0..3 {
                            if let Some(d) = bytes.get(i).copied().and_then(to_hex_digit) {
                                val = (val << 4) | d;
                                i += 1;
                            } else {
                                break;
                            }
                        }
                        out.push(val);
                    } else {
                        out.push(b'x' as u16);
                    }
                }
                b'0'..=b'7' => {
                    let mut val = (bytes[i] - b'0') as u16;
                    i += 1;
                    for _ in 0..2 {
                        if let Some(&b) = bytes.get(i)
                            && (b'0'..=b'7').contains(&b)
                        {
                            val = (val << 3) | (b - b'0') as u16;
                            i += 1;
                        } else {
                            break;
                        }
                    }
                    out.push(val);
                }
                other => {
                    out.push(other as u16);
                    i += 1;
                }
            }
            continue;
        }

        let b = bytes[i];
        if b < 0x80 {
            out.push(b as u16);
            i += 1;
        } else {
            // Decode UTF-8 scalar from `input[i..]` and encode as UTF-16 code units.
            let ch = input[i..].chars().next()?;
            let mut tmp = [0u16; 2];
            out.extend_from_slice(ch.encode_utf16(&mut tmp));
            i += ch.len_utf8();
        }
    }

    if i >= bytes.len() || bytes[i] != end_byte {
        return None;
    }
    Some((out, i + 1))
}

/// Write a Wine `.reg` v2 escaped string matching `server/unicode.c:dump_strW`.
pub fn write_wine_escaped_str(units: &[u16], escape: [u8; 2], out: &mut String) {
    const ESCAPES: [u8; 32] = *b".......abtnvfr.............e....";
    for (idx, &u) in units.iter().enumerate() {
        if u > 127 {
            let next_is_hex = units
                .get(idx + 1)
                .is_some_and(|&n| n < 128 && (n as u8).is_ascii_hexdigit());
            if next_is_hex {
                let _ = write!(out, "\\x{u:04x}");
            } else {
                let _ = write!(out, "\\x{u:x}");
            }
        } else if u < 32 {
            let esc = ESCAPES[u as usize];
            if esc != b'.' {
                out.push('\\');
                out.push(esc as char);
            } else if units
                .get(idx + 1)
                .is_some_and(|&n| (b'0' as u16..=b'7' as u16).contains(&n))
            {
                let _ = write!(out, "\\{u:03o}");
            } else {
                let _ = write!(out, "\\{u:o}");
            }
        } else {
            let b = u as u8;
            if b == b'\\' || b == escape[0] || b == escape[1] {
                out.push('\\');
            }
            out.push(b as char);
        }
    }
}

fn parse_data_type(s: &str) -> Option<(u32, u32, usize)> {
    const TAGS: [(&str, Option<u32>, u32); 6] = [
        ("\"", Some(REG_SZ), REG_SZ),
        ("str:\"", Some(REG_SZ), REG_SZ),
        ("str(2):\"", Some(REG_EXPAND_SZ), REG_SZ),
        ("str(7):\"", Some(REG_MULTI_SZ), REG_SZ),
        ("hex:", Some(REG_BINARY), REG_BINARY),
        ("dword:", Some(REG_DWORD), REG_DWORD),
    ];
    for (tag, ty, parse_ty) in TAGS {
        if s.starts_with(tag) {
            return Some((ty.unwrap(), parse_ty, tag.len()));
        }
    }
    if let Some(rest) = s.strip_prefix("hex(")
        && let Some(end) = rest.find("):")
    {
        let hex_str = &rest[..end];
        let ty = u32::from_str_radix(hex_str, 16).ok()?;
        return Some((ty, REG_BINARY, 4 + end + 2));
    }
    None
}

fn parse_hex_bytes(mut s: &str, out: &mut Vec<u8>) -> Result<bool, ()> {
    loop {
        s = s.trim_start();
        if s.is_empty() {
            return Ok(false);
        }
        if s.starts_with('\\') {
            return Ok(true);
        }
        let mut end = 0;
        let bytes = s.as_bytes();
        while end < bytes.len() && bytes[end].is_ascii_hexdigit() {
            end += 1;
        }
        if end == 0 {
            return Err(());
        }
        let val = u32::from_str_radix(&s[..end], 16).map_err(|_| ())?;
        if val > 0xff {
            return Err(());
        }
        out.push(val as u8);
        s = s[end..].trim_start();
        if let Some(rest) = s.strip_prefix(',') {
            s = rest;
        }
    }
}

fn trim_leading_prefix(units: &[u16], mut skip: usize) -> Option<&[u16]> {
    let mut pos = 0;
    while skip > 0 && pos < units.len() {
        if units[pos] == b'\\' as u16 {
            skip -= 1;
        }
        pos += 1;
    }
    if skip > 1 {
        return None;
    }
    Some(&units[pos..])
}

/// Load a Wine `.reg` v2 text file into `reg` under `base_key`.
pub fn load_reg_v2_into(
    reg: &mut Registry,
    base_key: KeyId,
    text: &str,
    mut prefix_skip: Option<usize>,
    default_time: i64,
) -> Result<(), u32> {
    let mut lines = text.lines();
    let Some(first) = lines.next() else {
        return Err(crate::protocol::STATUS_NOT_REGISTRY_FILE);
    };
    if first.trim_end_matches('\r') != "WINE REGISTRY Version 2" {
        return Err(crate::protocol::STATUS_NOT_REGISTRY_FILE);
    }

    let mut cur_key: Option<KeyId> = None;
    let mut cur_modif: i64 = default_time;

    while let Some(raw_line) = lines.next() {
        let line = raw_line.trim_end_matches('\r').trim_start();
        if line.is_empty() || line.starts_with(';') {
            continue;
        }
        if let Some(rest) = line.strip_prefix('[') {
            if let Some(prev) = cur_key {
                reg.update_key_time_if_zero(prev, cur_modif);
            }
            let Some((path_units, consumed)) = parse_wine_escaped_str(rest, ']') else {
                cur_key = None;
                continue;
            };
            let tail = rest[consumed..].trim();
            cur_modif = if let Some(sec_str) = tail.split_whitespace().next()
                && let Ok(secs) = sec_str.parse::<i64>()
            {
                secs.saturating_mul(10_000_000)
                    .saturating_add(TICKS_1601_TO_1970)
            } else {
                default_time
            };

            let skip = match prefix_skip {
                Some(s) => s,
                None => {
                    let first_elem_len = path_units
                        .iter()
                        .position(|&c| c == b'\\' as u16)
                        .unwrap_or(path_units.len());
                    let detected = reg.detect_prefix_skip(base_key, &path_units[..first_elem_len]);
                    prefix_skip = Some(detected);
                    detected
                }
            };
            let Some(rel_units) = trim_leading_prefix(&path_units, skip) else {
                cur_key = None;
                continue;
            };
            if rel_units.is_empty() {
                cur_key = Some(base_key);
            } else {
                cur_key = Some(reg.create_key_recursive_raw(base_key, rel_units, 0));
            }
        } else if let Some(opt) = line.strip_prefix('#') {
            if let Some(key) = cur_key {
                if let Some(hex_time) = opt.strip_prefix("time=") {
                    let mut modif = 0i64;
                    for b in hex_time.bytes() {
                        match b {
                            b'0'..=b'9' => modif = (modif << 4) | (b - b'0') as i64,
                            b'A'..=b'F' => modif = (modif << 4) | (b - b'A' + 10) as i64,
                            b'a'..=b'f' => modif = (modif << 4) | (b - b'a' + 10) as i64,
                            _ => break,
                        }
                    }
                    reg.update_key_time_if_zero(key, modif);
                } else if let Some(cls_rest) = opt.strip_prefix("class=\"")
                    && let Some((mut cls_units, _)) = parse_wine_escaped_str(cls_rest, '"')
                {
                    cls_units.push(0);
                    reg.set_key_class_raw(key, utf16_to_bytes(&cls_units));
                } else if opt.starts_with("link") {
                    reg.set_key_flag_raw(key, KEY_SYMLINK);
                }
            } else if let Some(arch) = opt.strip_prefix("arch=") {
                match arch.trim() {
                    "win32" => reg.set_prefix_type(PrefixType::Win32),
                    "win64" => reg.set_prefix_type(PrefixType::Win64),
                    _ => return Err(crate::protocol::STATUS_NOT_REGISTRY_FILE),
                }
            }
        } else if line.starts_with('@') || line.starts_with('"') {
            let Some(key) = cur_key else { continue };
            let (name_units, after_name) = if let Some(rest) = line.strip_prefix('@') {
                (Vec::new(), rest)
            } else {
                let rest = &line[1..];
                let Some((units, consumed)) = parse_wine_escaped_str(rest, '"') else {
                    continue;
                };
                (units, &rest[consumed..])
            };
            let after_eq = match after_name.trim_start().strip_prefix('=') {
                Some(r) => r.trim_start(),
                None => continue,
            };
            let Some((val_type, parse_type, tag_len)) = parse_data_type(after_eq) else {
                continue;
            };
            let val_rest = &after_eq[tag_len..];
            let data: Vec<u8> = match parse_type {
                REG_SZ => {
                    let Some((mut units, _)) = parse_wine_escaped_str(val_rest, '"') else {
                        continue;
                    };
                    units.push(0);
                    utf16_to_bytes(&units)
                }
                REG_DWORD => {
                    let hex_part = val_rest.trim();
                    let dw = u32::from_str_radix(hex_part, 16).unwrap_or(0);
                    dw.to_le_bytes().to_vec()
                }
                REG_BINARY => {
                    let mut buf = Vec::new();
                    let mut cur = val_rest;
                    let mut ok = true;
                    loop {
                        match parse_hex_bytes(cur, &mut buf) {
                            Ok(false) => break,
                            Ok(true) => {
                                if let Some(next_raw) = lines.next() {
                                    cur = next_raw.trim_end_matches('\r').trim_start();
                                } else {
                                    ok = false;
                                    break;
                                }
                            }
                            Err(()) => {
                                ok = false;
                                break;
                            }
                        }
                    }
                    if !ok {
                        continue;
                    }
                    buf
                }
                _ => continue,
            };
            reg.set_value_raw(key, name_units, val_type, data);
        }
    }

    if let Some(prev) = cur_key {
        reg.update_key_time_if_zero(prev, cur_modif);
    }
    Ok(())
}

/// Format a registry branch into Wine `.reg` v2 text format.
pub fn format_reg_v2(reg: &Registry, branch_key: KeyId) -> String {
    let mut out = String::new();
    out.push_str("WINE REGISTRY Version 2\n");
    out.push_str(";; All keys relative to ");
    let branch_path = reg.collect_path_from_root(branch_key);
    for (i, seg) in branch_path.iter().enumerate() {
        if i > 0 {
            out.push_str("\\\\");
        }
        write_wine_escaped_str(seg, *b"[]", &mut out);
    }
    out.push('\n');
    match reg.prefix_type() {
        PrefixType::Win32 => out.push_str("\n#arch=win32\n"),
        PrefixType::Win64 => out.push_str("\n#arch=win64\n"),
        PrefixType::Unknown => {}
    }
    dump_subkeys(reg, branch_key, branch_key, &mut out);
    out
}

fn dump_subkeys(reg: &Registry, key_id: KeyId, base_id: KeyId, out: &mut String) {
    let node = reg.node(key_id);
    if (node.flags & KEY_VOLATILE) != 0 {
        return;
    }

    if key_id != base_id {
        let secs = node
            .modif
            .saturating_sub(TICKS_1601_TO_1970)
            .checked_div(10_000_000)
            .unwrap_or(0)
            .max(0) as u64;
        out.push_str("\n[");
        let rel_path = reg.collect_path_relative_to(key_id, base_id);
        for (i, seg) in rel_path.iter().enumerate() {
            if i > 0 {
                out.push_str("\\\\");
            }
            write_wine_escaped_str(seg, *b"[]", out);
        }
        let _ = writeln!(out, "] {secs}");
        let _ = writeln!(out, "#time={:x}", node.modif as u64);
        if (node.flags & KEY_SYMLINK) != 0 {
            out.push_str("#link\n");
        }
        if !node.class.is_empty() {
            let cls_units = bytes_to_utf16_lossy(&node.class);
            let trim_len = cls_units.iter().position(|&c| c == 0).unwrap_or(cls_units.len());
            out.push_str("#class=\"");
            write_wine_escaped_str(&cls_units[..trim_len], *b"\"\"", out);
            out.push_str("\"\n");
        }
    }

    for val in &node.values {
        dump_value(val, out);
    }

    for &sub_id in &node.subkeys {
        dump_subkeys(reg, sub_id, base_id, out);
    }
}

fn bytes_to_utf16_lossy(data: &[u8]) -> Vec<u16> {
    data.as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .collect()
}

fn dump_value(val: &crate::registry::KeyValue, out: &mut String) {
    let mut line_len: usize;
    if !val.name.is_empty() {
        out.push('"');
        let before = out.len();
        write_wine_escaped_str(&val.name, *b"\"\"", out);
        line_len = 1 + (out.len() - before);
        out.push_str("\"=");
        line_len += 2;
    } else {
        out.push_str("@=");
        line_len = 2;
    }

    if matches!(val.val_type, REG_SZ | REG_EXPAND_SZ | REG_MULTI_SZ)
        && val.data.len() >= 2
        && val.data.len().is_multiple_of(2)
    {
        let units = bytes_to_utf16_lossy(&val.data);
        if units.last() == Some(&0) {
            if val.val_type != REG_SZ {
                let _ = write!(out, "str({:x}):", val.val_type);
            }
            out.push('"');
            write_wine_escaped_str(&units[..units.len() - 1], *b"\"\"", out);
            out.push_str("\"\n");
            return;
        }
    }

    if val.val_type == REG_DWORD && val.data.len() == 4 {
        let dw = u32::from_le_bytes([val.data[0], val.data[1], val.data[2], val.data[3]]);
        let _ = writeln!(out, "dword:{dw:08x}");
        return;
    }

    if val.val_type == REG_BINARY {
        out.push_str("hex:");
        line_len += 4;
    } else {
        let before = out.len();
        let _ = write!(out, "hex({:x}):", val.val_type);
        line_len += out.len() - before;
    }

    for (i, &b) in val.data.iter().enumerate() {
        let _ = write!(out, "{b:02x}");
        line_len += 2;
        if i + 1 < val.data.len() {
            out.push(',');
            line_len += 1;
            if line_len > 76 {
                out.push_str("\\\n  ");
                line_len = 2;
            }
        }
    }
    out.push('\n');
}

/// Binary serialization matching `server/registry.c:save_registry` (used by `flush_key` & `save_registry`).
pub fn serialize_registry_branch(reg: &Registry, key_id: KeyId) -> Vec<u8> {
    let mut out = Vec::new();
    let prefix_ty: i32 = match reg.prefix_type() {
        PrefixType::Unknown => 0,
        PrefixType::Win32 => 1,
        PrefixType::Win64 => 2,
    };
    out.extend_from_slice(&prefix_ty.to_ne_bytes());

    let parents = reg.collect_parent_names_leaf_to_root(key_id);
    out.extend_from_slice(&(parents.len() as i32).to_ne_bytes());
    for name in parents {
        let raw = utf16_to_bytes(&name);
        out.extend_from_slice(&(raw.len() as u32).to_ne_bytes());
        out.extend_from_slice(&raw);
    }

    serialize_key(reg, key_id, &mut out);
    out
}

fn serialize_key(reg: &Registry, key_id: KeyId, out: &mut Vec<u8>) {
    let node = reg.node(key_id);
    if (node.flags & KEY_VOLATILE) != 0 {
        return;
    }
    let name_bytes = utf16_to_bytes(&node.name);
    let non_volatile_subkeys: Vec<KeyId> = node
        .subkeys
        .iter()
        .copied()
        .filter(|&id| (reg.node(id).flags & KEY_VOLATILE) == 0)
        .collect();

    out.extend_from_slice(&(name_bytes.len() as u32).to_ne_bytes());
    out.extend_from_slice(&name_bytes);
    out.extend_from_slice(&(node.class.len() as u32).to_ne_bytes());
    out.extend_from_slice(&node.class);
    out.extend_from_slice(&(node.values.len() as i32).to_ne_bytes());
    out.extend_from_slice(&(non_volatile_subkeys.len() as i32).to_ne_bytes());
    out.extend_from_slice(&(node.flags & KEY_SYMLINK).to_ne_bytes());
    out.extend_from_slice(&node.modif.to_ne_bytes());

    for val in &node.values {
        let vname = utf16_to_bytes(&val.name);
        out.extend_from_slice(&(vname.len() as u32).to_ne_bytes());
        out.extend_from_slice(&vname);
        out.extend_from_slice(&val.val_type.to_ne_bytes());
        out.extend_from_slice(&(val.data.len() as u32).to_ne_bytes());
        out.extend_from_slice(&val.data);
    }

    for sub_id in non_volatile_subkeys {
        serialize_key(reg, sub_id, out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wine_escape_roundtrip() {
        let original: Vec<u16> = "Hello\\World\t\"Quote\"\né\u{3042}a"
            .encode_utf16()
            .collect();
        let mut encoded = String::new();
        write_wine_escaped_str(&original, *b"\"\"", &mut encoded);
        encoded.push('"');
        let (decoded, consumed) = parse_wine_escaped_str(&encoded, '"').unwrap();
        assert_eq!(decoded, original);
        assert_eq!(consumed, encoded.len());
    }

    #[test]
    fn reg_v2_parse_and_format_roundtrip() {
        let sample = "\
WINE REGISTRY Version 2
;; All keys relative to \\\\REGISTRY\\\\Machine

#arch=win64

[Software\\\\TestKey] 1700000000
#time=1da000000000000
@=\"default_val\"
\"SzVal\"=\"hello\"
\"ExpVal\"=str(2):\"%PATH%\"
\"MultiVal\"=str(7):\"a\\0b\\0\"
\"DwordVal\"=dword:0000002a
\"BinVal\"=hex:01,02,03,\\
  04,05,06
";
        let mut reg = Registry::new_empty();
        let hklm = reg.hklm_id();
        load_reg_v2_into(&mut reg, hklm, sample, Some(0), 1).unwrap();
        let formatted = format_reg_v2(&reg, hklm);
        assert!(formatted.contains("#arch=win64"));
        assert!(formatted.contains("[Software\\\\TestKey]"));
        assert!(formatted.contains("\"DwordVal\"=dword:0000002a"));
        assert!(formatted.contains("\"ExpVal\"=str(2):\"%PATH%\""));
        assert!(formatted.contains("\"BinVal\"=hex:01,02,03,04,05,06"));

        let bin = serialize_registry_branch(&reg, hklm);
        assert!(bin.len() > 24);
    }
}
