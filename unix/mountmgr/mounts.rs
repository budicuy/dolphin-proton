//! Pure `#![no_std]` `/proc/mounts`, UUID, `/sys/block`, and volume-size helpers.

pub const DEVICE_UNKNOWN: u32 = 0;
pub const DEVICE_HARDDISK_VOL: u32 = 2;
pub const DEVICE_CDROM: u32 = 4;
pub const DEVICE_DVD: u32 = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RawMountLine<'a> {
    pub device: &'a [u8],
    pub mount_point: &'a [u8],
    pub fs_type: &'a [u8],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParsedGuid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

#[inline]
fn is_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

#[inline]
fn octal_digit(b: u8) -> Option<u16> {
    if (b'0'..=b'7').contains(&b) {
        Some((b - b'0') as u16)
    } else {
        None
    }
}

#[inline]
fn hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_hex_u32(bytes: &[u8]) -> Option<u32> {
    let mut val = 0u32;
    for &b in bytes {
        val = (val << 4) | (hex_digit(b)? as u32);
    }
    Some(val)
}

fn parse_hex_u16(bytes: &[u8]) -> Option<u16> {
    let mut val = 0u16;
    for &b in bytes {
        val = (val << 4) | (hex_digit(b)? as u16);
    }
    Some(val)
}

fn parse_hex_u8(hi: u8, lo: u8) -> Option<u8> {
    Some((hex_digit(hi)? << 4) | hex_digit(lo)?)
}

/// Unescape Linux `/proc/mounts` octal escape sequences (`\040`, `\011`, `\012`, `\134`).
/// Returns `None` if `dst` is too small or an octal escape exceeds `0xFF`.
pub fn unescape_mount_field(src: &[u8], dst: &mut [u8]) -> Option<usize> {
    let mut si = 0usize;
    let mut di = 0usize;
    while si < src.len() {
        let out = if src[si] == b'\\' && si + 3 < src.len() {
            if let (Some(d0), Some(d1), Some(d2)) = (
                octal_digit(src[si + 1]),
                octal_digit(src[si + 2]),
                octal_digit(src[si + 3]),
            ) {
                let val = (d0 << 6) | (d1 << 3) | d2;
                if val > 0xFF {
                    return None;
                }
                si += 4;
                val as u8
            } else {
                si += 1;
                b'\\'
            }
        } else {
            let b = src[si];
            si += 1;
            b
        };
        if di >= dst.len() {
            return None;
        }
        dst[di] = out;
        di += 1;
    }
    Some(di)
}

fn next_field(input: &[u8], pos: &mut usize) -> Option<(usize, usize)> {
    while *pos < input.len() && is_ws(input[*pos]) {
        *pos += 1;
    }
    if *pos >= input.len() {
        return None;
    }
    let start = *pos;
    while *pos < input.len() && !is_ws(input[*pos]) {
        *pos += 1;
    }
    Some((start, *pos))
}

/// Parse one line from `/proc/mounts`, skipping empty, comment, or malformed lines (< 3 fields).
pub fn parse_mount_line(line: &[u8]) -> Option<RawMountLine<'_>> {
    let mut pos = 0usize;
    while pos < line.len() && is_ws(line[pos]) {
        pos += 1;
    }
    if pos >= line.len() || line[pos] == b'#' {
        return None;
    }
    let (ds, de) = next_field(line, &mut pos)?;
    let (ms, me) = next_field(line, &mut pos)?;
    let (fs, fe) = next_field(line, &mut pos)?;
    Some(RawMountLine {
        device: &line[ds..de],
        mount_point: &line[ms..me],
        fs_type: &line[fs..fe],
    })
}

/// Look up the first `/proc/mounts` line matching an unescaped mount point.
#[cfg_attr(not(test), allow(dead_code))]
pub fn find_mount_by_point<'a>(
    mounts: &'a [u8],
    target_point: &[u8],
    scratch: &mut [u8],
) -> Option<RawMountLine<'a>> {
    for line in mounts.split(|&b| b == b'\n') {
        let Some(entry) = parse_mount_line(line) else {
            continue;
        };
        let Some(n) = unescape_mount_field(entry.mount_point, scratch) else {
            continue;
        };
        if &scratch[..n] == target_point {
            return Some(entry);
        }
    }
    None
}

/// Parse a standard 36-char UUID or 9-char FAT serial (`xxxx-xxxx`) matching Wine `dbus.c`.
pub fn parse_uuid(s: &[u8]) -> Option<ParsedGuid> {
    if s.len() == 36 && s[8] == b'-' && s[13] == b'-' && s[18] == b'-' && s[23] == b'-' {
        let data1 = parse_hex_u32(&s[0..8])?;
        let data2 = parse_hex_u16(&s[9..13])?;
        let data3 = parse_hex_u16(&s[14..18])?;
        let data4 = [
            parse_hex_u8(s[19], s[20])?,
            parse_hex_u8(s[21], s[22])?,
            parse_hex_u8(s[24], s[25])?,
            parse_hex_u8(s[26], s[27])?,
            parse_hex_u8(s[28], s[29])?,
            parse_hex_u8(s[30], s[31])?,
            parse_hex_u8(s[32], s[33])?,
            parse_hex_u8(s[34], s[35])?,
        ];
        return Some(ParsedGuid {
            data1,
            data2,
            data3,
            data4,
        });
    }
    if s.len() == 9 && s[4] == b'-' {
        let data2 = parse_hex_u16(&s[0..4])?;
        let data3 = parse_hex_u16(&s[5..9])?;
        return Some(ParsedGuid {
            data1: 0,
            data2,
            data3,
            data4: [0; 8],
        });
    }
    None
}

/// Return `true` for pseudo-filesystems that do not reference `/dev/...`.
#[inline]
pub fn is_virtual_device(device: &[u8]) -> bool {
    !device.starts_with(b"/dev/")
}

/// Return the single path component under `/dev/` if `device_path` is a direct `/dev/<name>`.
pub fn block_device_name(device_path: &[u8]) -> Option<&[u8]> {
    let rest = device_path.strip_prefix(b"/dev/")?;
    if rest.is_empty() || rest == b"." || rest == b".." || rest.contains(&b'/') {
        return None;
    }
    Some(rest)
}

/// Derive the likely parent disk name in `/sys/block/` for a partition device name.
pub fn sysfs_parent_block(dev_name: &[u8]) -> &[u8] {
    if dev_name.starts_with(b"sr") || dev_name.starts_with(b"dm-") {
        return dev_name;
    }
    let mut end = dev_name.len();
    while end > 0 && dev_name[end - 1].is_ascii_digit() {
        end -= 1;
    }
    if end == 0 || end == dev_name.len() {
        return dev_name;
    }
    // Partitions like nvme0n1p2, mmcblk0p1, loop0p1 use a 'p' separator after a digit.
    if end >= 2 && dev_name[end - 1] == b'p' && dev_name[end - 2].is_ascii_digit() {
        return &dev_name[..end - 1];
    }
    // Keep bare names such as loop0 intact; callers probe dev_name before parent.
    if dev_name.starts_with(b"loop") || dev_name.starts_with(b"ram") {
        return dev_name;
    }
    &dev_name[..end]
}

/// Parse `/sys/block/<dev>/removable` content (`"1\n"` => `true`).
#[inline]
pub fn parse_removable_flag(content: &[u8]) -> bool {
    let mut i = 0usize;
    while i < content.len() && is_ws(content[i]) {
        i += 1;
    }
    i < content.len() && content[i] == b'1'
}

/// Match Wine's `dbus.c` filesystem/removable device classification.
#[inline]
pub fn classify_fs_device(fs_type: &[u8], removable: bool) -> (bool, u32) {
    if fs_type == b"iso9660" {
        (true, DEVICE_CDROM)
    } else if fs_type == b"udf" {
        (true, DEVICE_DVD)
    } else if removable {
        (true, DEVICE_UNKNOWN)
    } else {
        (false, DEVICE_HARDDISK_VOL)
    }
}

/// Compute Wine `struct size_info` fields using overflow-safe 128-bit integer arithmetic.
pub fn compute_size_info(
    bsize: u64,
    blocks: u64,
    bavail: u64,
    bfree: u64,
) -> (i64, i64, i64, u32, u32) {
    let (sectors_per_unit, bytes_per_sector) = if bsize == 2048 {
        (1u32, 2048u32)
    } else {
        (8u32, 512u32)
    };
    let cluster = (sectors_per_unit as u128) * (bytes_per_sector as u128);
    let bs = bsize as u128;
    let clamp = |v: u64| -> i64 {
        let units = (bs * (v as u128)) / cluster;
        if units > i64::MAX as u128 {
            i64::MAX
        } else {
            units as i64
        }
    };
    (
        clamp(blocks),
        clamp(bavail),
        clamp(bfree),
        sectors_per_unit,
        bytes_per_sector,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unescapes_octal_spaces_tabs_newlines_and_backslashes() {
        let mut out = [0u8; 64];
        let n = unescape_mount_field(br"/mnt/My\040Disk\011Vol\012Line\\1\134End", &mut out)
            .expect("unescape");
        assert_eq!(&out[..n], b"/mnt/My Disk\tVol\nLine\\\\1\\End");

        // Reject buffer too small
        let mut tiny = [0u8; 4];
        assert!(unescape_mount_field(br"/mnt/a\040b", &mut tiny).is_none());

        // Reject invalid octal > 0xFF (\400 = 256)
        assert!(unescape_mount_field(br"\400", &mut out).is_none());
    }

    #[test]
    fn parses_valid_and_skips_empty_or_malformed_mount_lines() {
        assert!(parse_mount_line(b"").is_none());
        assert!(parse_mount_line(b"   \t\r\n").is_none());
        assert!(parse_mount_line(b"# comment line").is_none());
        assert!(parse_mount_line(b"/dev/sda1 /onlytwo").is_none());

        let m = parse_mount_line(br"/dev/nvme0n1p2 /mnt/Game\040Drive\011A ext4 rw,relatime 0 0")
            .expect("mount line");
        assert_eq!(m.device, b"/dev/nvme0n1p2");
        assert_eq!(m.mount_point, br"/mnt/Game\040Drive\011A");
        assert_eq!(m.fs_type, b"ext4");

        let crlf = parse_mount_line(b"/dev/sda1 / ext4 rw 0 0\r\n").expect("crlf line");
        assert_eq!(crlf.fs_type, b"ext4");
    }

    #[test]
    fn finds_mount_by_unescaped_mount_point() {
        let table = b"\n# header\nproc /proc proc rw 0 0\nmalformed\n/dev/sdb1 /media/USB\\040Stick\\0111 vfat rw 0 0\n/dev/sda2 / ext4 rw 0 0\n";
        let mut scratch = [0u8; 256];
        let found = find_mount_by_point(table, b"/media/USB Stick\t1", &mut scratch)
            .expect("find escaped mount");
        assert_eq!(found.device, b"/dev/sdb1");
        assert_eq!(found.fs_type, b"vfat");

        assert!(find_mount_by_point(table, b"/nonexistent", &mut scratch).is_none());
    }

    #[test]
    fn parses_standard_and_fat_uuids() {
        let g = parse_uuid(b"12345678-9abc-DEF0-1234-56789abcdef0").expect("uuid");
        assert_eq!(g.data1, 0x1234_5678);
        assert_eq!(g.data2, 0x9abc);
        assert_eq!(g.data3, 0xdef0);
        assert_eq!(g.data4, [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0]);

        let fat = parse_uuid(b"1A2B-3C4D").expect("fat uuid");
        assert_eq!(fat.data1, 0);
        assert_eq!(fat.data2, 0x1a2b);
        assert_eq!(fat.data3, 0x3c4d);
        assert_eq!(fat.data4, [0; 8]);

        assert!(parse_uuid(b"not-a-uuid").is_none());
        assert!(parse_uuid(b"12345678-9abc-def0-1234-56789abcdefg").is_none());
        assert!(parse_uuid(b"1234-567Z").is_none());
    }

    #[test]
    fn extracts_block_device_and_parent_names() {
        assert!(is_virtual_device(b"tmpfs"));
        assert!(is_virtual_device(b"overlay"));
        assert!(!is_virtual_device(b"/dev/sda1"));

        assert_eq!(block_device_name(b"/dev/sda1"), Some(&b"sda1"[..]));
        assert_eq!(block_device_name(b"/dev/nvme0n1p2"), Some(&b"nvme0n1p2"[..]));
        assert!(block_device_name(b"/dev/mapper/vg-root").is_none());
        assert!(block_device_name(b"sda1").is_none());

        assert_eq!(sysfs_parent_block(b"sda1"), b"sda");
        assert_eq!(sysfs_parent_block(b"vda12"), b"vda");
        assert_eq!(sysfs_parent_block(b"nvme0n1p2"), b"nvme0n1");
        assert_eq!(sysfs_parent_block(b"mmcblk0p1"), b"mmcblk0");
        assert_eq!(sysfs_parent_block(b"loop0p1"), b"loop0");
        assert_eq!(sysfs_parent_block(b"sr0"), b"sr0");
    }

    #[test]
    fn classifies_filesystems_removable_and_size_info() {
        assert_eq!(classify_fs_device(b"iso9660", false), (true, DEVICE_CDROM));
        assert_eq!(classify_fs_device(b"udf", false), (true, DEVICE_DVD));
        assert_eq!(classify_fs_device(b"vfat", true), (true, DEVICE_UNKNOWN));
        assert_eq!(classify_fs_device(b"ext4", false), (false, DEVICE_HARDDISK_VOL));

        assert!(parse_removable_flag(b"1\n"));
        assert!(!parse_removable_flag(b"0\n"));
        assert!(!parse_removable_flag(b""));

        // Standard 4096-byte cluster (8 * 512)
        assert_eq!(
            compute_size_info(4096, 1000, 400, 500),
            (1000, 400, 500, 8, 512)
        );
        // CD-ROM 2048-byte sector (1 * 2048)
        assert_eq!(
            compute_size_info(2048, 300, 0, 0),
            (300, 0, 0, 1, 2048)
        );
        // Large filesystem (16 TiB in 4K blocks) must not overflow
        let blocks = 4_294_967_296u64;
        assert_eq!(
            compute_size_info(4096, blocks, blocks / 2, blocks / 2),
            (blocks as i64, (blocks / 2) as i64, (blocks / 2) as i64, 8, 512)
        );
    }
}
