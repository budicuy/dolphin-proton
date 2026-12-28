#!/usr/bin/env python3
"""Generate wineserver-rs/src/protocol_gen.rs from Wine's protocol.def and server_protocol.h."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from pathlib import Path
import re
import sys

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT = REPO_ROOT / "wineserver-rs/src/protocol_gen.rs"
DEFAULT_VERSION = 932

_REQ_RE = re.compile(r"^@REQ\(([a-zA-Z0-9_]+)\)", re.MULTILINE)
_ENUM_RE = re.compile(r"enum\s+request\s*\{(.*?)\};", re.DOTALL)
_ENUM_ITEM_RE = re.compile(r"\bREQ_([a-zA-Z0-9_]+)\b")
_VER_RE = re.compile(r"#define\s+SERVER_PROTOCOL_VERSION\s+(\d+)")
_DEFINE_INT_RE = re.compile(r"^#define\s+([A-Z0-9_]+)\s+(0x[0-9a-fA-F]+|\d+)\s*$", re.MULTILINE)
_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)

_RUST_RAW_KEYWORDS = {
    "as", "break", "const", "continue", "else", "enum", "extern", "false",
    "fn", "for", "if", "impl", "in", "let", "loop", "match", "mod", "move",
    "mut", "pub", "ref", "return", "static", "struct", "trait", "true", "type",
    "unsafe", "use", "where", "while", "async", "await", "dyn", "abstract",
    "become", "box", "do", "final", "macro", "override", "priv", "typeof",
    "unsized", "virtual", "yield", "try", "gen",
}
_RUST_NON_RAW_KEYWORDS = {
    "self": "self_",
    "super": "super_",
    "crate": "crate_",
    "Self": "Self_",
}

_SCALAR_TYPE_MAP: dict[str, str] = {
    "obj_handle_t": "u32",
    "user_handle_t": "u32",
    "d3dkmt_handle_t": "u32",
    "process_id_t": "u32",
    "thread_id_t": "u32",
    "data_size_t": "u32",
    "atom_t": "u32",
    "ioctl_code_t": "u32",
    "unsigned int": "u32",
    "int": "i32",
    "client_ptr_t": "u64",
    "mem_size_t": "u64",
    "file_pos_t": "u64",
    "lparam_t": "u64",
    "apc_param_t": "u64",
    "affinity_t": "u64",
    "object_id_t": "u64",
    "mod_handle_t": "u64",
    "unsigned __int64": "u64",
    "timeout_t": "i64",
    "abstime_t": "i64",
    "unsigned short": "u16",
    "WCHAR": "u16",
    "short": "i16",
    "short int": "i16",
    "unsigned char": "u8",
    "char": "u8",
}

_HELPER_ENUMS: list[tuple[str, str, str]] = [
    ("select_opcode", "SelectOpcode", "SELECT_"),
    ("apc_type", "ApcType", "APC_"),
    ("inproc_sync_type", "InprocSyncType", "INPROC_SYNC_"),
    ("fsync_type", "FsyncType", "FSYNC_"),
    ("irp_type", "IrpType", "IRP_CALL_"),
]

_HELPER_STRUCTS: list[str] = [
    "request_header",
    "reply_header",
    "wake_up_reply",
    "luid",
    "luid_attr",
    "object_attributes",
    "async_data",
    "generic_map",
    "obj_locator",
    "rectangle",
    "startup_info_data",
    "cpu_topology_override",
    "user_apc",
    "hw_msg_source",
    "rawinput",
    "hardware_msg_data",
    "callback_msg_data",
    "winevent_msg_data",
    "monitor_info",
]

_HELPER_UNIONS: list[str] = [
    "select_op",
    "apc_call",
    "apc_result",
    "irp_params",
    "hw_input",
]

_EXACT_SIZE_ASSERTS: dict[str, str] = {
    "RequestHeader": "REQUEST_HEADER_SIZE",
    "ReplyHeader": "REPLY_HEADER_SIZE",
    "WakeUpReply": "16",
    "Luid": "8",
    "ObjectAttributes": "16",
    "HidInput": "16",
}

_NTUSER_SCALAR_TYPE_MAP: dict[str, str] = {
    **_SCALAR_TYPE_MAP,
    "UINT": "u32",
    "ULONG": "u32",
    "DWORD": "u32",
    "BYTE": "u8",
}

_KNOWN_CONST_ARRAYS: dict[str, int] = {
    "MAXIMUM_WAIT_OBJECTS": 64,
}


@dataclass(frozen=True)
class FieldDef:
    name: str
    rust_type: str
    array_len: int | None
    array_expr: str | None


@dataclass(frozen=True)
class StructDef:
    c_name: str
    rust_name: str
    fields: list[FieldDef]
    is_union: bool = False
    has_union_field: bool = False
    is_req_rep: bool = False


@dataclass(frozen=True)
class EnumDef:
    rust_name: str
    variants: list[tuple[str, int]]


def _discover_wine_src(repo_root: Path) -> Path | None:
    candidates = [
        repo_root / "build/src/wine-cachyos",
        repo_root.parent.parent / "build/src/wine-cachyos",
    ]
    for cand in candidates:
        if (cand / "server/protocol.def").is_file():
            return cand
    return None


def _snake_to_pascal(name: str) -> str:
    parts = [p for p in name.split("_") if p]
    return "".join(p[0].upper() + p[1:] for p in parts)


def _escape_field_name(name: str) -> str:
    if name in _RUST_NON_RAW_KEYWORDS:
        return _RUST_NON_RAW_KEYWORDS[name]
    if name in _RUST_RAW_KEYWORDS:
        return f"r#{name}"
    return name


def _normalize_c_type(raw: str) -> str:
    return re.sub(r"\s+", " ", raw.strip())


def _map_c_type(raw_type: str, known_types: dict[str, bool]) -> tuple[str, bool] | None:
    c_type = _normalize_c_type(raw_type)
    if c_type in _SCALAR_TYPE_MAP:
        return _SCALAR_TYPE_MAP[c_type], False
    if c_type.startswith("enum "):
        # Wire enum fields stay i32 so invalid bytes from untrusted clients never cause UB.
        return "i32", False
    if c_type.startswith("struct "):
        sname = c_type[len("struct "):]
        rust_name = _snake_to_pascal(sname)
        if rust_name in known_types:
            return rust_name, known_types[rust_name]
        return None
    if c_type.startswith("union "):
        uname = c_type[len("union "):]
        rust_name = _snake_to_pascal(uname)
        if rust_name in known_types:
            return rust_name, True
        return None
    return None


def _extract_brace_block(text: str, start_brace_idx: int) -> tuple[str, int]:
    depth = 0
    for i in range(start_brace_idx, len(text)):
        ch = text[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start_brace_idx + 1 : i], i
    raise ValueError(f"Unclosed brace starting at offset {start_brace_idx}")


def _parse_field_decl(
    stmt: str, known_types: dict[str, bool]
) -> FieldDef | None:
    stmt = _COMMENT_RE.sub("", stmt).strip()
    if not stmt:
        return None
    m = re.match(r"^(.*?)\s+([a-zA-Z_][a-zA-Z0-9_]*)(?:\s*\[\s*([a-zA-Z0-9_]+)\s*\])?$", stmt)
    if not m:
        return None
    raw_type, field_name, arr_token = m.group(1), m.group(2), m.group(3)
    mapped = _map_c_type(raw_type, known_types)
    if mapped is None:
        return None
    base_ty, _ = mapped
    arr_len: int | None = None
    arr_expr: str | None = None
    if arr_token is not None:
        if arr_token in _KNOWN_CONST_ARRAYS:
            arr_len = _KNOWN_CONST_ARRAYS[arr_token]
            arr_expr = arr_token
        elif arr_token.isdigit():
            arr_len = int(arr_token)
            arr_expr = arr_token
        else:
            return None
        rust_ty = f"[{base_ty}; {arr_expr}]"
    else:
        rust_ty = base_ty
    return FieldDef(
        name=_escape_field_name(field_name),
        rust_type=rust_ty,
        array_len=arr_len,
        array_expr=arr_expr,
    )


def _parse_struct_def(
    text: str,
    c_name: str,
    known_types: dict[str, bool],
    is_req_rep: bool = False,
) -> StructDef | None:
    m = re.search(rf"^struct\s+{re.escape(c_name)}\s*\{{", text, re.MULTILINE)
    if not m:
        return None
    body, _ = _extract_brace_block(text, m.end() - 1)
    body = _COMMENT_RE.sub("", body)
    fields: list[FieldDef] = []
    has_union = False
    for raw_stmt in body.split(";"):
        stmt = raw_stmt.strip()
        if not stmt:
            continue
        fd = _parse_field_decl(stmt, known_types)
        if fd is None:
            return None
        # Track if any field references a union type.
        type_match = re.match(r"^(.*?)\s+[a-zA-Z_][a-zA-Z0-9_]*(?:\s*\[[^\]]+\])?$", stmt)
        if type_match:
            mapped = _map_c_type(type_match.group(1), known_types)
            if mapped is not None and mapped[1]:
                has_union = True
        fields.append(fd)
    return StructDef(
        c_name=c_name,
        rust_name=_snake_to_pascal(c_name),
        fields=fields,
        is_union=False,
        has_union_field=has_union,
        is_req_rep=is_req_rep,
    )


def _parse_union_def(
    text: str, c_name: str, known_types: dict[str, bool]
) -> tuple[list[StructDef], StructDef] | None:
    m = re.search(rf"^union\s+{re.escape(c_name)}\s*\{{", text, re.MULTILINE)
    if not m:
        return None
    body, _ = _extract_brace_block(text, m.end() - 1)
    body = _COMMENT_RE.sub("", body)
    union_rust_name = _snake_to_pascal(c_name)
    nested_structs: list[StructDef] = []
    union_fields: list[FieldDef] = []

    pos = 0
    while pos < len(body):
        while pos < len(body) and body[pos].isspace():
            pos += 1
        if pos >= len(body):
            break
        if body.startswith("struct", pos) and (
            pos + 6 < len(body) and (body[pos + 6].isspace() or body[pos + 6] == "{")
        ):
            # Look ahead to distinguish `struct { ... } field;` from `struct named field;`.
            after = pos + 6
            while after < len(body) and body[after].isspace():
                after += 1
            if after < len(body) and body[after] == "{":
                sub_body, close_idx = _extract_brace_block(body, after)
                semi_idx = body.find(";", close_idx + 1)
                if semi_idx == -1:
                    raise ValueError(f"Missing ';' after anonymous struct in union {c_name}")
                member_name = body[close_idx + 1 : semi_idx].strip()
                sub_rust_name = f"{union_rust_name}{_snake_to_pascal(member_name)}"
                sub_fields: list[FieldDef] = []
                sub_has_union = False
                for raw_stmt in sub_body.split(";"):
                    stmt = raw_stmt.strip()
                    if not stmt:
                        continue
                    fd = _parse_field_decl(stmt, known_types)
                    if fd is None:
                        return None
                    type_match = re.match(
                        r"^(.*?)\s+[a-zA-Z_][a-zA-Z0-9_]*(?:\s*\[[^\]]+\])?$", stmt
                    )
                    if type_match:
                        mapped = _map_c_type(type_match.group(1), known_types)
                        if mapped is not None and mapped[1]:
                            sub_has_union = True
                    sub_fields.append(fd)
                nested_structs.append(
                    StructDef(
                        c_name=f"{c_name}_{member_name}",
                        rust_name=sub_rust_name,
                        fields=sub_fields,
                        is_union=False,
                        has_union_field=sub_has_union,
                    )
                )
                union_fields.append(
                    FieldDef(
                        name=_escape_field_name(member_name),
                        rust_type=sub_rust_name,
                        array_len=None,
                        array_expr=None,
                    )
                )
                pos = semi_idx + 1
                continue

        semi_idx = body.find(";", pos)
        if semi_idx == -1:
            break
        stmt = body[pos:semi_idx].strip()
        pos = semi_idx + 1
        if not stmt:
            continue
        fd = _parse_field_decl(stmt, known_types)
        if fd is None:
            return None
        union_fields.append(fd)

    return nested_structs, StructDef(
        c_name=c_name,
        rust_name=union_rust_name,
        fields=union_fields,
        is_union=True,
        has_union_field=True,
    )


def _parse_enum_def(
    text: str, c_name: str, rust_name: str, prefix: str
) -> EnumDef:
    m = re.search(rf"^enum\s+{re.escape(c_name)}\s*\{{(.*?)\}};", text, re.MULTILINE | re.DOTALL)
    if not m:
        raise ValueError(f"enum {c_name} not found in server_protocol.h")
    body = _COMMENT_RE.sub("", m.group(1))
    variants: list[tuple[str, int]] = []
    next_val = 0
    for raw_item in body.split(","):
        item = raw_item.strip()
        if not item:
            continue
        if "=" in item:
            k, v = item.split("=", 1)
            name = k.strip()
            val = int(v.strip(), 0)
        else:
            name = item
            val = next_val
        next_val = val + 1
        if name.startswith(prefix):
            short = name[len(prefix) :]
        else:
            short = name
        variants.append((_snake_to_pascal(short.lower()), val))
    return EnumDef(rust_name=rust_name, variants=variants)


def parse_protocol_def(text: str) -> list[str]:
    opcodes = _REQ_RE.findall(text)
    if not opcodes:
        raise ValueError("No @REQ(...) entries found in protocol.def")
    if len(set(opcodes)) != len(opcodes):
        seen: set[str] = set()
        dups = [op for op in opcodes if op in seen or seen.add(op)]
        raise ValueError(f"Duplicate @REQ entries in protocol.def: {dups}")
    return opcodes


def parse_header(text: str) -> tuple[int, list[str]]:
    ver_match = _VER_RE.search(text)
    if not ver_match:
        raise ValueError("SERVER_PROTOCOL_VERSION not found in server_protocol.h")
    version = int(ver_match.group(1))

    enum_match = _ENUM_RE.search(text)
    if not enum_match:
        raise ValueError("enum request not found in server_protocol.h")
    items = [m for m in _ENUM_ITEM_RE.findall(enum_match.group(1)) if m != "NB_REQUESTS"]
    return version, items


def _parse_hid_input_def(ntuser_path: Path | None) -> StructDef:
    expected = StructDef(
        c_name="hid_input",
        rust_name="HidInput",
        fields=[
            FieldDef(name="device", rust_type="u32", array_len=None, array_expr=None),
            FieldDef(name="usage", rust_type="u32", array_len=None, array_expr=None),
            FieldDef(name="count", rust_type="u32", array_len=None, array_expr=None),
            FieldDef(name="length", rust_type="u32", array_len=None, array_expr=None),
        ],
        is_union=False,
        has_union_field=False,
        is_req_rep=False,
    )
    if ntuser_path is None or not ntuser_path.is_file():
        return expected
    text = ntuser_path.read_text(encoding="utf-8")
    m = re.search(r"^struct\s+hid_input\s*\{", text, re.MULTILINE)
    if not m:
        raise ValueError(f"struct hid_input not found in {ntuser_path}")
    body, _ = _extract_brace_block(text, m.end() - 1)
    body = _COMMENT_RE.sub("", body)
    fields: list[FieldDef] = []
    for raw_stmt in body.split(";"):
        stmt = raw_stmt.strip()
        if not stmt:
            continue
        fm = re.match(r"^(.*?)\s+([a-zA-Z_][a-zA-Z0-9_]*)$", stmt)
        if not fm:
            raise ValueError(f"Unexpected field in struct hid_input: {stmt!r}")
        raw_ty = _normalize_c_type(fm.group(1))
        if raw_ty not in _NTUSER_SCALAR_TYPE_MAP:
            raise ValueError(f"Unknown type {raw_ty!r} in struct hid_input")
        fields.append(
            FieldDef(
                name=_escape_field_name(fm.group(2)),
                rust_type=_NTUSER_SCALAR_TYPE_MAP[raw_ty],
                array_len=None,
                array_expr=None,
            )
        )
    return StructDef(
        c_name="hid_input",
        rust_name="HidInput",
        fields=fields,
        is_union=False,
        has_union_field=False,
        is_req_rep=False,
    )


def parse_header_defs(
    text: str, opcodes: list[str], ntuser_path: Path | None = None
) -> tuple[dict[str, int], list[EnumDef], list[StructDef], list[str]]:
    defines = {m.group(1): int(m.group(2), 0) for m in _DEFINE_INT_RE.finditer(text)}
    constants = {
        "FSYNC_SHM_PAGE_SIZE": defines.get("FSYNC_SHM_PAGE_SIZE", 0x10000),
        "FSYNC_USED_BY_SERVER": defines.get("FSYNC_USED_BY_SERVER", 0x7EADFEEF),
        "FIRST_USER_HANDLE": defines.get("FIRST_USER_HANDLE", 0x0020),
        "LAST_USER_HANDLE": defines.get("LAST_USER_HANDLE", 0xFFEF),
        "MAX_ATOM_LEN": defines.get("MAX_ATOM_LEN", 255),
        "MAXIMUM_WAIT_OBJECTS": _KNOWN_CONST_ARRAYS["MAXIMUM_WAIT_OBJECTS"],
        "SERVER_USER_APC_SPECIAL": defines.get("SERVER_USER_APC_SPECIAL", 0x01),
        "SERVER_USER_APC_CALLBACK_DATA_CONTEXT": defines.get(
            "SERVER_USER_APC_CALLBACK_DATA_CONTEXT", 0x02
        ),
    }

    enums = [
        _parse_enum_def(text, c_name, rust_name, prefix)
        for c_name, rust_name, prefix in _HELPER_ENUMS
    ]

    known_types: dict[str, bool] = {}
    defs: list[StructDef] = []
    skipped: list[str] = []

    hid_input = _parse_hid_input_def(ntuser_path)
    known_types[hid_input.rust_name] = False
    defs.append(hid_input)

    for c_name in _HELPER_STRUCTS:
        sd = _parse_struct_def(text, c_name, known_types, is_req_rep=False)
        if sd is None:
            raise ValueError(f"Failed to parse helper struct {c_name}")
        known_types[sd.rust_name] = sd.has_union_field
        defs.append(sd)

    for c_name in _HELPER_UNIONS:
        parsed = _parse_union_def(text, c_name, known_types)
        if parsed is None:
            raise ValueError(f"Failed to parse helper union {c_name}")
        nested, ud = parsed
        for ns in nested:
            known_types[ns.rust_name] = ns.has_union_field
            defs.append(ns)
        known_types[ud.rust_name] = True
        defs.append(ud)

    for op in opcodes:
        for kind in ("request", "reply"):
            c_name = f"{op}_{kind}"
            sd = _parse_struct_def(text, c_name, known_types, is_req_rep=True)
            if sd is None:
                skipped.append(c_name)
            else:
                defs.append(sd)

    return constants, enums, defs, skipped


def _emit_struct_or_union(lines: list[str], sd: StructDef) -> None:
    has_large_array = any(
        f.array_len is not None and f.array_len > 32 for f in sd.fields
    )
    lines.append("#[repr(C)]")
    if sd.is_union or sd.has_union_field:
        lines.append("#[derive(Copy, Clone)]")
    elif has_large_array:
        lines.append("#[derive(Debug, Copy, Clone, PartialEq, Eq)]")
    else:
        lines.append("#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]")

    kw = "union" if sd.is_union else "struct"
    lines.append(f"pub {kw} {sd.rust_name} {{")
    for f in sd.fields:
        lines.append(f"    pub {f.name}: {f.rust_type},")
    lines.append("}")

    if sd.is_union or sd.has_union_field or has_large_array:
        lines.extend(
            [
                f"impl Default for {sd.rust_name} {{",
                "    fn default() -> Self {",
                "        // Safety: all protocol structs/unions are plain-old-data where zero is valid.",
                "        unsafe { core::mem::zeroed() }",
                "    }",
                "}",
            ]
        )

    if sd.rust_name in _EXACT_SIZE_ASSERTS:
        expected = _EXACT_SIZE_ASSERTS[sd.rust_name]
        lines.append(
            f"const _: () = assert!(core::mem::size_of::<{sd.rust_name}>() == {expected});"
        )
    elif sd.is_req_rep:
        lines.append(
            f"const _: () = assert!(core::mem::size_of::<{sd.rust_name}>() <= MAX_REQUEST_SIZE);"
        )
    lines.append("")


def generate_rust(
    opcodes: list[str],
    version: int,
    constants: dict[str, int] | None = None,
    enums: list[EnumDef] | None = None,
    defs: list[StructDef] | None = None,
    skipped: list[str] | None = None,
) -> str:
    lines: list[str] = [
        "// @generated by scripts/gen-wineserver-protocol.py — do not edit manually.",
        "#![allow(dead_code, non_camel_case_types)]",
        "",
        f"pub const SERVER_PROTOCOL_VERSION: u32 = {version};",
        f"pub const REQ_NB_REQUESTS: usize = {len(opcodes)};",
        "pub const MAX_REQUEST_SIZE: usize = 64;",
        "pub const REQUEST_HEADER_SIZE: usize = 12;",
        "pub const REPLY_HEADER_SIZE: usize = 8;",
    ]
    if constants is not None:
        lines.extend(
            [
                f"pub const FSYNC_SHM_PAGE_SIZE: usize = {constants['FSYNC_SHM_PAGE_SIZE']:#x};",
                f"pub const FSYNC_USED_BY_SERVER: u32 = {constants['FSYNC_USED_BY_SERVER']:#x};",
                "pub const TIMEOUT_INFINITE: i64 = i64::MAX;",
                f"pub const FIRST_USER_HANDLE: u32 = {constants['FIRST_USER_HANDLE']:#06x};",
                f"pub const LAST_USER_HANDLE: u32 = {constants['LAST_USER_HANDLE']:#06x};",
                f"pub const MAX_ATOM_LEN: usize = {constants['MAX_ATOM_LEN']};",
                f"pub const MAXIMUM_WAIT_OBJECTS: usize = {constants['MAXIMUM_WAIT_OBJECTS']};",
                f"pub const SERVER_USER_APC_SPECIAL: u32 = {constants['SERVER_USER_APC_SPECIAL']:#04x};",
                f"pub const SERVER_USER_APC_CALLBACK_DATA_CONTEXT: u32 = {constants['SERVER_USER_APC_CALLBACK_DATA_CONTEXT']:#04x};",
            ]
        )
    lines.extend(
        [
            "",
            "#[repr(i32)]",
            "#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]",
            "pub enum RequestCode {",
        ]
    )
    for idx, name in enumerate(opcodes):
        lines.append(f"    {_snake_to_pascal(name)} = {idx},")
    lines.extend(
        [
            "}",
            "",
            "impl RequestCode {",
            "    pub fn from_i32(value: i32) -> Option<Self> {",
            "        match value {",
        ]
    )
    for idx, name in enumerate(opcodes):
        lines.append(f"            {idx} => Some(Self::{_snake_to_pascal(name)}),")
    lines.extend(
        [
            "            _ => None,",
            "        }",
            "    }",
            "",
            "    pub const fn as_usize(self) -> usize {",
            "        self as usize",
            "    }",
            "",
            "    pub const fn name(self) -> &'static str {",
            "        REQUEST_NAMES[self as usize]",
            "    }",
            "}",
            "",
            "pub const REQUEST_NAMES: [&str; REQ_NB_REQUESTS] = [",
        ]
    )
    for name in opcodes:
        lines.append(f'    "{name}",')
    lines.extend(["];", ""])

    if enums:
        for ed in enums:
            lines.extend(
                [
                    "#[repr(i32)]",
                    "#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]",
                    f"pub enum {ed.rust_name} {{",
                ]
            )
            for vname, vval in ed.variants:
                lines.append(f"    {vname} = {vval},")
            lines.extend(
                [
                    "}",
                    "",
                    f"impl {ed.rust_name} {{",
                    "    pub fn from_i32(value: i32) -> Option<Self> {",
                    "        match value {",
                ]
            )
            for vname, vval in ed.variants:
                lines.append(f"            {vval} => Some(Self::{vname}),")
            lines.extend(["            _ => None,", "        }", "    }", "}", ""])

    if defs:
        if skipped:
            lines.append(
                "// Skipped structs with external header dependencies: "
                + ", ".join(skipped)
            )
            lines.append("")
        for sd in defs:
            _emit_struct_or_union(lines, sd)

    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--protocol-def", type=Path, default=None)
    parser.add_argument("--header", type=Path, default=None)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--version", type=int, default=None)
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify existing output matches generated code without writing",
    )
    args = parser.parse_args(argv)

    protocol_def = args.protocol_def
    header_path = args.header
    if protocol_def is None:
        wine_src = _discover_wine_src(REPO_ROOT)
        if wine_src is None:
            raise FileNotFoundError(
                "Could not locate build/src/wine-cachyos/server/protocol.def; pass --protocol-def"
            )
        protocol_def = wine_src / "server/protocol.def"
        if header_path is None:
            cand_hdr = wine_src / "include/wine/server_protocol.h"
            if cand_hdr.is_file():
                header_path = cand_hdr

    opcodes = parse_protocol_def(protocol_def.read_text(encoding="utf-8"))
    version = args.version if args.version is not None else DEFAULT_VERSION
    constants = None
    enums = None
    defs = None
    skipped = None

    if header_path is not None:
        hdr_text = header_path.read_text(encoding="utf-8")
        hdr_version, hdr_opcodes = parse_header(hdr_text)
        if hdr_opcodes != opcodes:
            raise ValueError(
                f"Mismatch between {protocol_def} ({len(opcodes)} ops) "
                f"and {header_path} ({len(hdr_opcodes)} ops)"
            )
        if args.version is not None and args.version != hdr_version:
            raise ValueError(
                f"Explicit --version {args.version} != header SERVER_PROTOCOL_VERSION {hdr_version}"
            )
        version = hdr_version
        ntuser_path = header_path.parent.parent / "ntuser.h"
        constants, enums, defs, skipped = parse_header_defs(
            hdr_text, opcodes, ntuser_path=ntuser_path
        )

    rendered = generate_rust(opcodes, version, constants, enums, defs, skipped)

    if args.check:
        if not args.out.is_file():
            print(f"[protocol-gen] ERROR: missing {args.out}", file=sys.stderr)
            return 1
        existing = args.out.read_text(encoding="utf-8")
        if existing != rendered:
            print(
                f"[protocol-gen] ERROR: {args.out} is out of date; re-run scripts/gen-wineserver-protocol.py",
                file=sys.stderr,
            )
            return 1
        struct_count = len(defs) if defs is not None else 0
        skip_count = len(skipped) if skipped is not None else 0
        print(
            f"[protocol-gen] OK: {args.out} matches {protocol_def} "
            f"(version={version}, opcodes={len(opcodes)}, structs={struct_count}, skipped={skip_count})"
        )
        return 0

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(rendered, encoding="utf-8")
    struct_count = len(defs) if defs is not None else 0
    skip_note = f", skipped={len(skipped)}" if skipped is not None else ""
    print(
        f"[protocol-gen] wrote {args.out} "
        f"(version={version}, opcodes={len(opcodes)}, structs={struct_count}{skip_note})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
