#[path = "../win32/common/cmdline.rs"]
mod cmdline;

use cmdline::{WideBuf, Win32CmdParser, parent_dir_slice, parse_wide_u32, wide_eq_ascii};

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn from_wide(slice: &[u16]) -> String {
    String::from_utf16(slice).expect("valid utf-16")
}

#[test]
fn parser_handles_spaces_quotes_empty_and_backslashes() {
    let raw = to_wide(r#""C:\Program Files\steam.exe" "" "a\"b" c\\d "trail\\""#);
    let mut parser = Win32CmdParser::new(&raw);
    let mut buf: WideBuf<256> = WideBuf::new();
    let mut args = Vec::new();

    while parser.next_arg(&mut buf).expect("parse ok") {
        args.push(from_wide(buf.as_slice()));
    }

    assert_eq!(
        args,
        vec![
            r"C:\Program Files\steam.exe",
            "",
            r#"a"b"#,
            r"c\\d",
            r"trail\",
        ]
    );
}

#[test]
fn push_quoted_arg_round_trips_edge_cases() {
    let samples = [
        "",
        "simple",
        "two words",
        r#"quote"inside"#,
        r"trailing\\",
        r#"mix \"slashes\" here\"#,
    ];

    let mut line: WideBuf<512> = WideBuf::new();
    for (idx, sample) in samples.iter().enumerate() {
        if idx > 0 {
            line.push(u16::from(b' ')).unwrap();
        }
        let w: Vec<u16> = sample.encode_utf16().collect();
        line.push_quoted_arg(&w).unwrap();
    }

    let mut parser = Win32CmdParser::new(line.as_slice());
    let mut out: WideBuf<256> = WideBuf::new();
    let mut decoded = Vec::new();
    while parser.next_arg(&mut out).unwrap() {
        decoded.push(from_wide(out.as_slice()));
    }
    assert_eq!(decoded, samples);
}

#[test]
fn helpers_match_expected_win32_semantics() {
    let p: Vec<u16> = r"C:\Games\Game.exe".encode_utf16().collect();
    assert_eq!(from_wide(parent_dir_slice(&p)), r"C:\Games");
    let root: Vec<u16> = r"C:\Game.exe".encode_utf16().collect();
    assert_eq!(from_wide(parent_dir_slice(&root)), r"C:\");
    let ok: Vec<u16> = "steam.exe".encode_utf16().collect();
    assert!(wide_eq_ascii(&ok, "steam.exe"));
    assert!(!wide_eq_ascii(&ok, "Steam.exe"));
    let num: Vec<u16> = "42".encode_utf16().collect();
    assert_eq!(parse_wide_u32(&num), Some(42));
}
