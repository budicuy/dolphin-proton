#!/usr/bin/env python3
"""Unit and ABI verification tests for `#![no_std]` Rust Linux ELF Unixlib modules."""

from __future__ import annotations

import ctypes
import importlib.util
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
BUILD_SCRIPT = REPO_ROOT / "scripts" / "build-rust-unix.py"


def load_driver():
    spec = importlib.util.spec_from_file_location("build_rust_unix", BUILD_SCRIPT)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["build_rust_unix"] = mod
    spec.loader.exec_module(mod)
    return mod


def _c_env() -> dict[str, str]:
    env = os.environ.copy()
    env["LC_ALL"] = "C"
    return env


def read_elf_needed(so_path: Path) -> set[str]:
    out = subprocess.check_output(["readelf", "-d", str(so_path)], text=True, env=_c_env())
    return set(re.findall(r"\(NEEDED\)\s+Shared library:\s+\[([^\]]+)\]", out))


def read_dynsym_sizes(so_path: Path) -> dict[str, int]:
    out = subprocess.check_output(
        ["nm", "-D", "-S", "--defined-only", str(so_path)], text=True, env=_c_env()
    )
    syms: dict[str, int] = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 4:
            _addr, size_hex, _kind, name = parts
            syms[name] = int(size_hex, 16)
    return syms


def is_elf64_dyn(so_path: Path) -> bool:
    out = subprocess.check_output(["readelf", "-h", str(so_path)], text=True, env=_c_env())
    return "ELF64" in out and re.search(r"Type:\s+DYN\b", out) is not None


def read_max_glibc_version(so_path: Path) -> tuple[int, int] | None:
    out = subprocess.check_output(["readelf", "--version-info", str(so_path)], text=True, env=_c_env())
    versions = [(int(maj), int(min_)) for maj, min_ in re.findall(r"GLIBC_(\d+)\.(\d+)", out)]
    return max(versions) if versions else None


class _EnumRootCertsParams(ctypes.Structure):
    _fields_ = [
        ("buffer", ctypes.c_void_p),
        ("size", ctypes.c_uint32),
        ("needed", ctypes.POINTER(ctypes.c_uint32)),
    ]


class _Wow64EnumRootCertsParams(ctypes.Structure):
    _fields_ = [
        ("buffer", ctypes.c_uint32),
        ("size", ctypes.c_uint32),
        ("needed", ctypes.c_uint32),
    ]


class _GetSearchlistParams(ctypes.Structure):
    _fields_ = [
        ("list", ctypes.c_void_p),
        ("len", ctypes.POINTER(ctypes.c_uint32)),
    ]


class _GetServerlistParams(ctypes.Structure):
    _fields_ = [
        ("family", ctypes.c_uint16),
        ("addrs", ctypes.c_void_p),
        ("len", ctypes.POINTER(ctypes.c_uint32)),
    ]


class _Ip4Array(ctypes.Structure):
    _fields_ = [
        ("addr_count", ctypes.c_uint32),
        ("addr_array", ctypes.c_uint32 * 4),
    ]


class _QueryParams(ctypes.Structure):
    _fields_ = [
        ("name", ctypes.c_char_p),
        ("qtype", ctypes.c_uint16),
        ("options", ctypes.c_uint32),
        ("buf", ctypes.c_void_p),
        ("len", ctypes.POINTER(ctypes.c_uint32)),
    ]


class _WsGetAddrInfoParams(ctypes.Structure):
    _fields_ = [
        ("node", ctypes.c_char_p),
        ("service", ctypes.c_char_p),
        ("hints", ctypes.c_void_p),
        ("info", ctypes.c_void_p),
        ("size", ctypes.POINTER(ctypes.c_uint32)),
    ]


class _WsGetHostByAddrParams(ctypes.Structure):
    _fields_ = [
        ("addr", ctypes.c_void_p),
        ("len", ctypes.c_int32),
        ("family", ctypes.c_int32),
        ("host", ctypes.c_void_p),
        ("size", ctypes.POINTER(ctypes.c_uint32)),
    ]


class _WsGetHostByNameParams(ctypes.Structure):
    _fields_ = [
        ("name", ctypes.c_char_p),
        ("host", ctypes.c_void_p),
        ("size", ctypes.POINTER(ctypes.c_uint32)),
    ]


class _WsGetHostNameParams(ctypes.Structure):
    _fields_ = [
        ("name", ctypes.c_void_p),
        ("size", ctypes.c_uint32),
    ]


class _WsGetNameInfoParams(ctypes.Structure):
    _fields_ = [
        ("addr", ctypes.c_void_p),
        ("addr_len", ctypes.c_int32),
        ("host", ctypes.c_void_p),
        ("host_len", ctypes.c_uint32),
        ("serv", ctypes.c_void_p),
        ("serv_len", ctypes.c_uint32),
        ("flags", ctypes.c_int32),
    ]


class _Wow64GetAddrInfoParams(ctypes.Structure):
    _fields_ = [
        ("node", ctypes.c_uint32),
        ("service", ctypes.c_uint32),
        ("hints", ctypes.c_uint32),
        ("info", ctypes.c_uint32),
        ("size", ctypes.c_uint32),
    ]


UNIX_ENTRY = ctypes.CFUNCTYPE(ctypes.c_uint32, ctypes.c_void_p)


def load_entry_table(lib: ctypes.CDLL, sym: str, count: int) -> list[UNIX_ENTRY]:
    arr_type = ctypes.c_void_p * count
    table = arr_type.in_dll(lib, sym)
    return [UNIX_ENTRY(table[i]) for i in range(count)]


class TestRustUnixBuildAndAbi(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.driver = load_driver()
        cls.tmpdir = tempfile.TemporaryDirectory()
        cls.stage_dir = Path(cls.tmpdir.name) / "stage"
        cls.built: dict[str, Path] = {}
        for name, target in cls.driver.TARGETS.items():
            out_path = cls.stage_dir / target.default_stage_subdir / target.output_name
            cls.driver.build_target(REPO_ROOT, target, out_path, march="x86-64-v3")
            cls.built[name] = out_path

    @classmethod
    def tearDownClass(cls) -> None:
        cls.tmpdir.cleanup()

    def test_elf64_dyn_size_needed_and_table_counts(self) -> None:
        for name, target in self.driver.TARGETS.items():
            so_path = self.built[name]
            with self.subTest(target=name):
                self.assertTrue(so_path.is_file())
                self.assertTrue(is_elf64_dyn(so_path), f"{so_path} is not ELF64 ET_DYN")
                self.assertLess(
                    so_path.stat().st_size,
                    32 * 1024,
                    f"{name}.so unexpectedly large: {so_path.stat().st_size} bytes",
                )
                needed = read_elf_needed(so_path)
                # Pure `#![no_std]` modules with zero libc calls (e.g. winspool.so)
                # have empty DT_NEEDED because `-Wl,--as-needed` drops libc.so.6.
                self.assertLessEqual(
                    needed,
                    {"libc.so.6"},
                    f"unexpected DT_NEEDED for {name}: {needed}",
                )

                syms = read_dynsym_sizes(so_path)
                self.assertIn("__wine_unix_call_funcs", syms)
                self.assertEqual(
                    syms["__wine_unix_call_funcs"],
                    target.expected_funcs * 8,
                )
                if target.expected_wow64_funcs > 0:
                    self.assertIn("__wine_unix_call_wow64_funcs", syms)
                    self.assertEqual(
                        syms["__wine_unix_call_wow64_funcs"],
                        target.expected_wow64_funcs * 8,
                    )
                else:
                    self.assertNotIn("__wine_unix_call_wow64_funcs", syms)

    def test_crypt32_live_unixlib_abi(self) -> None:
        lib = ctypes.CDLL(str(self.built["crypt32"]))
        funcs = load_entry_table(lib, "__wine_unix_call_funcs", 7)
        wow_funcs = load_entry_table(lib, "__wine_unix_call_wow64_funcs", 7)

        # process_attach returns TRUE (1)
        self.assertEqual(funcs[0](None), 1)
        # gnutls-backed PKCS#12 ops return STATUS_DLL_NOT_FOUND
        for idx in (2, 3, 4, 5):
            self.assertEqual(funcs[idx](None), 0xC000_0135)
            self.assertEqual(wow_funcs[idx](None), 0xC000_0135)

        # Run enum_root_certs against host root certs (at least 1 cert)
        needed = ctypes.c_uint32(0)
        p_probe = _EnumRootCertsParams(None, 0, ctypes.pointer(needed))
        status = funcs[6](ctypes.byref(p_probe))
        self.assertEqual(status, 0)
        self.assertGreater(needed.value, 100)

        cert_buf = ctypes.create_string_buffer(needed.value)
        p_read = _EnumRootCertsParams(ctypes.cast(cert_buf, ctypes.c_void_p), needed.value, ctypes.pointer(needed))
        self.assertEqual(funcs[6](ctypes.byref(p_read)), 0)
        # DER X.509 certificate starts with ASN.1 SEQUENCE (0x30 0x82 ...)
        self.assertEqual(cert_buf.raw[0], 0x30)

        # process_detach cleans up remaining queue cleanly
        self.assertEqual(funcs[1](None), 0)

        # Verify WoW64 entry handles null args cleanly
        self.assertEqual(wow_funcs[6](None), 0xC000_000D)

        # Verify WINE_ADDITIONAL_CERTS_DIR is honored on reload
        cert_dir = Path(self.tmpdir.name) / "extra_certs"
        cert_dir.mkdir(exist_ok=True)
        # Valid base64 for bytes b"\x30\x03\x02\x01\x05"
        (cert_dir / "test.pem").write_text(
            "-----BEGIN CERTIFICATE-----\nMAMCAQU=\n-----END CERTIFICATE-----\n",
            encoding="utf-8",
        )
        old_env = os.environ.get("WINE_ADDITIONAL_CERTS_DIR")
        os.environ["WINE_ADDITIONAL_CERTS_DIR"] = str(cert_dir)
        try:
            # Drain until our synthetic 5-byte cert appears or list ends
            found_synthetic = False
            for _ in range(2000):
                n = ctypes.c_uint32(0)
                st = funcs[6](ctypes.byref(_EnumRootCertsParams(None, 0, ctypes.pointer(n))))
                if st == 0x8000_001A:
                    break
                self.assertEqual(st, 0)
                b = ctypes.create_string_buffer(n.value)
                st2 = funcs[6](ctypes.byref(_EnumRootCertsParams(ctypes.cast(b, ctypes.c_void_p), n.value, ctypes.pointer(n))))
                self.assertEqual(st2, 0)
                if b.raw == b"\x30\x03\x02\x01\x05":
                    found_synthetic = True
                    break
            self.assertTrue(found_synthetic, "WINE_ADDITIONAL_CERTS_DIR cert was not enumerated")
        finally:
            if old_env is None:
                os.environ.pop("WINE_ADDITIONAL_CERTS_DIR", None)
            else:
                os.environ["WINE_ADDITIONAL_CERTS_DIR"] = old_env
            funcs[1](None)

    def test_dnsapi_live_unixlib_abi(self) -> None:
        lib = ctypes.CDLL(str(self.built["dnsapi"]))
        funcs = load_entry_table(lib, "__wine_unix_call_funcs", 4)
        wow_funcs = load_entry_table(lib, "__wine_unix_call_wow64_funcs", 4)

        # Probe searchlist (must at least return room for multi-sz terminator)
        search_len = ctypes.c_uint32(0)
        p_search = _GetSearchlistParams(None, ctypes.pointer(search_len))
        self.assertEqual(funcs[0](ctypes.byref(p_search)), 0)
        self.assertGreaterEqual(search_len.value, 2)
        sbuf = ctypes.create_string_buffer(search_len.value)
        p_search2 = _GetSearchlistParams(ctypes.cast(sbuf, ctypes.c_void_p), ctypes.pointer(search_len))
        self.assertEqual(funcs[0](ctypes.byref(p_search2)), 0)
        self.assertTrue(sbuf.raw.endswith(b"\x00\x00"))

        # Probe serverlist override via resolv_set_serverlist (1.1.1.1 and 8.8.8.8)
        ip_arr = _Ip4Array()
        ip_arr.addr_count = 2
        ip_arr.addr_array[0] = int.from_bytes(bytes([1, 1, 1, 1]), sys.byteorder)
        ip_arr.addr_array[1] = int.from_bytes(bytes([8, 8, 8, 8]), sys.byteorder)
        self.assertEqual(funcs[2](ctypes.byref(ip_arr)), 0)

        # Verify IPv6 filter reports DNS_ERROR_NO_DNS_SERVERS (9852)
        srv_len = ctypes.c_uint32(0)
        self.assertEqual(
            funcs[1](ctypes.byref(_GetServerlistParams(23, None, ctypes.pointer(srv_len)))),
            9852,
        )

        # Verify IPv4 packed DNS_ADDR_ARRAY layout (32 + 2 * 64 = 160 bytes)
        self.assertEqual(
            funcs[1](ctypes.byref(_GetServerlistParams(2, None, ctypes.pointer(srv_len)))),
            0,
        )
        self.assertEqual(srv_len.value, 32 + 2 * 64)
        abuf = ctypes.create_string_buffer(srv_len.value)
        self.assertEqual(
            funcs[1](ctypes.byref(_GetServerlistParams(2, ctypes.cast(abuf, ctypes.c_void_p), ctypes.pointer(srv_len)))),
            0,
        )
        raw = abuf.raw
        max_count = int.from_bytes(raw[0:4], "little")
        addr_count = int.from_bytes(raw[4:8], "little")
        self.assertEqual((max_count, addr_count), (2, 2))
        entry0 = raw[32:96]
        entry1 = raw[96:160]
        self.assertEqual(int.from_bytes(entry0[0:2], "little"), 2)  # WS_AF_INET
        self.assertEqual(entry0[4:8], bytes([1, 1, 1, 1]))
        self.assertEqual(int.from_bytes(entry0[32:36], "little"), 16)
        self.assertEqual(entry1[4:8], bytes([8, 8, 8, 8]))
        self.assertEqual(int.from_bytes(entry1[32:36], "little"), 16)

        # Too-small buffer returns ERROR_MORE_DATA (234)
        tiny_len = ctypes.c_uint32(8)
        self.assertEqual(
            funcs[1](ctypes.byref(_GetServerlistParams(2, ctypes.cast(abuf, ctypes.c_void_p), ctypes.pointer(tiny_len)))),
            234,
        )
        self.assertEqual(tiny_len.value, 160)

        # Reset custom serverlist back to /etc/resolv.conf
        self.assertEqual(funcs[2](None), 0)

        # Query invalid local domain returns a mapped DNS_ERROR_* (never crashes)
        qlen = ctypes.c_uint32(512)
        qbuf = ctypes.create_string_buffer(512)
        qp = _QueryParams(b"nonexistent.invalid", 1, 0, ctypes.cast(qbuf, ctypes.c_void_p), ctypes.pointer(qlen))
        q_status = funcs[3](ctypes.byref(qp))
        self.assertIn(q_status, (0, 9002, 9003, 9004, 9005, 9504))

        # Verify WoW64 entry handles null args cleanly
        self.assertEqual(wow_funcs[0](None), 0)
        self.assertEqual(wow_funcs[1](None), 9852)
        self.assertEqual(wow_funcs[3](None), 9004)

    def test_ws2_32_live_unixlib_abi(self) -> None:
        lib = ctypes.CDLL(str(self.built["ws2_32"]))
        funcs = load_entry_table(lib, "__wine_unix_call_funcs", 5)
        wow_funcs = load_entry_table(lib, "__wine_unix_call_wow64_funcs", 5)

        # gethostname
        hbuf = ctypes.create_string_buffer(256)
        self.assertEqual(funcs[3](ctypes.byref(_WsGetHostNameParams(ctypes.cast(hbuf, ctypes.c_void_p), 256))), 0)
        self.assertGreater(len(hbuf.value), 0)

        # getaddrinfo probe + fill for 127.0.0.1:80
        sz = ctypes.c_uint32(0)
        self.assertEqual(
            funcs[0](ctypes.byref(_WsGetAddrInfoParams(b"127.0.0.1", b"80", None, None, ctypes.pointer(sz)))),
            122,  # ERROR_INSUFFICIENT_BUFFER
        )
        self.assertGreaterEqual(sz.value, 48 + 16)
        aibuf = ctypes.create_string_buffer(sz.value)
        self.assertEqual(
            funcs[0](ctypes.byref(_WsGetAddrInfoParams(b"127.0.0.1", b"80", None, ctypes.cast(aibuf, ctypes.c_void_p), ctypes.pointer(sz)))),
            0,
        )
        ai_raw = aibuf.raw
        self.assertEqual(int.from_bytes(ai_raw[4:8], "little"), 2)  # WS_AF_INET
        addr_ptr = int.from_bytes(ai_raw[32:40], "little")
        self.assertNotEqual(addr_ptr, 0)
        sa = ctypes.string_at(addr_ptr, 16)
        self.assertEqual(int.from_bytes(sa[0:2], "little"), 2)
        self.assertEqual(int.from_bytes(sa[2:4], "big"), 80)
        self.assertEqual(sa[4:8], bytes([127, 0, 0, 1]))

        # getnameinfo numeric host + numeric serv (WS_NI_NUMERICHOST=0x02 | WS_NI_NUMERICSERV=0x08)
        ni_host = ctypes.create_string_buffer(64)
        ni_serv = ctypes.create_string_buffer(16)
        sa_buf = ctypes.create_string_buffer(sa, 16)
        self.assertEqual(
            funcs[4](ctypes.byref(_WsGetNameInfoParams(
                ctypes.cast(sa_buf, ctypes.c_void_p), 16,
                ctypes.cast(ni_host, ctypes.c_void_p), 64,
                ctypes.cast(ni_serv, ctypes.c_void_p), 16,
                0x0A,
            ))),
            0,
        )
        self.assertEqual(ni_host.value, b"127.0.0.1")
        self.assertEqual(ni_serv.value, b"80")

        # gethostbyname localhost
        hsz = ctypes.c_uint32(0)
        st = funcs[2](ctypes.byref(_WsGetHostByNameParams(b"localhost", None, ctypes.pointer(hsz))))
        self.assertEqual(st, 122)
        self.assertGreater(hsz.value, 32)
        hebuf = ctypes.create_string_buffer(hsz.value)
        self.assertEqual(
            funcs[2](ctypes.byref(_WsGetHostByNameParams(b"localhost", ctypes.cast(hebuf, ctypes.c_void_p), ctypes.pointer(hsz)))),
            0,
        )
        self.assertEqual(int.from_bytes(hebuf.raw[16:18], "little"), 2)  # WS_AF_INET

        # gethostbyaddr with magic loopback [127, 12, 34, 56]
        magic = ctypes.create_string_buffer(bytes([127, 12, 34, 56]), 4)
        msz = ctypes.c_uint32(0)
        mst = funcs[1](ctypes.byref(_WsGetHostByAddrParams(ctypes.cast(magic, ctypes.c_void_p), 4, 2, None, ctypes.pointer(msz))))
        self.assertIn(mst, (122, 11001, 11004))

        # WoW64 null safety
        self.assertEqual(wow_funcs[0](None), 11003)
        self.assertEqual(wow_funcs[1](None), 10014)
        self.assertEqual(wow_funcs[2](None), 10014)
        self.assertEqual(wow_funcs[3](None), 10014)
        self.assertEqual(wow_funcs[4](None), 11003)

    def test_existing_rust_unix_glibc_floor_le_235(self) -> None:
        for name in self.driver.TARGETS:
            so_path = self.built[name]
            with self.subTest(target=name):
                max_ver = read_max_glibc_version(so_path)
                self.assertTrue(
                    max_ver is None or max_ver <= (2, 35),
                    f"{name}.so requires GLIBC_{max_ver}, exceeding (2, 35)",
                )

    def test_common_dlopen_ntdll_bridge_and_zeroize(self) -> None:
        ntdll_bridge_rs = REPO_ROOT / "unix" / "common" / "ntdll_bridge.rs"
        self.assertTrue(ntdll_bridge_rs.is_file(), f"Missing {ntdll_bridge_rs}")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            test_bin = tmp_path / "test_ntdll_bridge"
            subprocess.run(
                [
                    self.driver.resolve_rustc(),
                    "--edition",
                    "2024",
                    "--test",
                    "--crate-type",
                    "lib",
                    "-D",
                    "warnings",
                    str(ntdll_bridge_rs),
                    "-o",
                    str(test_bin),
                ],
                check=True,
            )
            subprocess.run([str(test_bin)], check=True)

            # Verify `#![no_std]` cdylib inclusion works with 0 warnings and GLIBC <= 2.35
            probe_rs = tmp_path / "probe_common.rs"
            probe_so = tmp_path / "libprobe_common.so"
            runtime_rs = REPO_ROOT / "unix" / "common" / "runtime.rs"
            dlopen_rs = REPO_ROOT / "unix" / "common" / "dlopen.rs"
            probe_rs.write_text(
                f"""#![no_std]
#[path = "{runtime_rs}"]
mod runtime;
#[path = "{dlopen_rs}"]
mod dlopen;
#[path = "{ntdll_bridge_rs}"]
mod ntdll_bridge;

#[unsafe(no_mangle)]
pub unsafe extern "C" fn probe_zeroize(ptr: *mut u8, len: usize) {{
    let buf = unsafe {{ core::slice::from_raw_parts_mut(ptr, len) }};
    runtime::zeroize_bytes(buf);
}}

#[unsafe(no_mangle)]
pub extern "C" fn probe_nt_fns_present() -> usize {{
    let fns = ntdll_bridge::NtFns::resolve();
    fns.nt_queue_apc_thread.is_some() as usize + core::mem::size_of::<ntdll_bridge::NtFns>()
}}
""",
                encoding="utf-8",
            )
            subprocess.run(
                [
                    self.driver.resolve_rustc(),
                    "--edition",
                    "2024",
                    "--crate-type",
                    "cdylib",
                    "--target",
                    self.driver.TARGET_TRIPLE,
                    "-C",
                    "opt-level=z",
                    "-C",
                    "lto=fat",
                    "-C",
                    "panic=abort",
                    "-C",
                    "strip=symbols",
                    "-C",
                    "link-arg=-Wl,--as-needed",
                    "-C",
                    "link-arg=-Wl,--gc-sections",
                    "-C",
                    "link-arg=-nodefaultlibs",
                    "-C",
                    "link-arg=-lc",
                    "-D",
                    "warnings",
                    str(probe_rs),
                    "-o",
                    str(probe_so),
                ],
                check=True,
            )
            self.assertEqual(read_elf_needed(probe_so), {"libc.so.6"})
            max_ver = read_max_glibc_version(probe_so)
            self.assertTrue(
                max_ver is None or max_ver <= (2, 35),
                f"probe_common.so requires GLIBC_{max_ver}, exceeding (2, 35)",
            )
            lib = ctypes.CDLL(str(probe_so))
            buf = (ctypes.c_ubyte * 8)(1, 2, 3, 4, 5, 6, 7, 8)
            lib.probe_zeroize(buf, 8)
            self.assertEqual(list(buf), [0] * 8)
            self.assertGreater(lib.probe_nt_fns_present(), 0)

    def test_batch_2a_tiny_abi_and_behavior(self) -> None:
        expected = {
            "winspool": (4, 4),
            "amd_ags_x64": (2, 0),
            "msv1_0": (3, 3),
            "mmdevapi": (6, 6),
            "wineusb": (6, 0),
        }
        for name, (n_funcs, n_wow64) in expected.items():
            with self.subTest(target=name):
                self.assertIn(name, self.built, f"target {name!r} not registered in build-rust-unix.py")
                so_path = self.built[name]
                self.assertTrue(is_elf64_dyn(so_path), f"{so_path} is not ELF64 ET_DYN")
                self.assertLessEqual(read_elf_needed(so_path), {"libc.so.6"})
                max_ver = read_max_glibc_version(so_path)
                self.assertTrue(
                    max_ver is None or max_ver <= (2, 35),
                    f"{name}.so requires GLIBC_{max_ver}, exceeding (2, 35)",
                )
                syms = read_dynsym_sizes(so_path)
                self.assertEqual(syms.get("__wine_unix_call_funcs"), n_funcs * 8)
                if n_wow64 > 0:
                    self.assertEqual(syms.get("__wine_unix_call_wow64_funcs"), n_wow64 * 8)
                else:
                    self.assertNotIn("__wine_unix_call_wow64_funcs", syms)

        # 1. winspool.so (4/4): no-CUPS parity
        ws_lib = ctypes.CDLL(str(self.built["winspool"]))
        ws_funcs = load_entry_table(ws_lib, "__wine_unix_call_funcs", 4)
        ws_wow = load_entry_table(ws_lib, "__wine_unix_call_wow64_funcs", 4)

        class _EnumPrintersParams(ctypes.Structure):
            _fields_ = [
                ("printers", ctypes.c_void_p),
                ("size", ctypes.POINTER(ctypes.c_uint32)),
                ("num", ctypes.POINTER(ctypes.c_uint32)),
            ]

        self.assertEqual(ws_funcs[0](None), 0xC000_00BB)  # STATUS_NOT_SUPPORTED
        self.assertEqual(ws_wow[0](None), 0xC000_00BB)
        self.assertEqual(ws_funcs[1](None), 0xC000_000D)  # STATUS_INVALID_PARAMETER
        self.assertEqual(ws_wow[1](None), 0xC000_000D)
        p_size = ctypes.c_uint32(128)
        p_num = ctypes.c_uint32(7)
        self.assertEqual(
            ws_funcs[1](ctypes.byref(_EnumPrintersParams(None, ctypes.pointer(p_size), ctypes.pointer(p_num)))),
            0xC000_00BB,
        )
        self.assertEqual(p_num.value, 0)
        self.assertEqual(ws_funcs[2](None), 0xC000_0002)  # STATUS_NOT_IMPLEMENTED
        self.assertEqual(ws_wow[2](None), 0xC000_0002)
        self.assertEqual(ws_funcs[3](None), 0xC000_00BB)  # STATUS_NOT_SUPPORTED
        self.assertEqual(ws_wow[3](None), 0xC000_00BB)

        # 2. msv1_0.so (3/3): non-Samba failure parity
        ms_lib = ctypes.CDLL(str(self.built["msv1_0"]))
        ms_funcs = load_entry_table(ms_lib, "__wine_unix_call_funcs", 3)
        ms_wow = load_entry_table(ms_lib, "__wine_unix_call_wow64_funcs", 3)

        class _NtlmForkParams(ctypes.Structure):
            _fields_ = [("ctx", ctypes.c_void_p), ("argv", ctypes.c_void_p)]

        ctx_buf = ctypes.create_string_buffer(904)
        self.assertEqual(ms_funcs[2](ctypes.byref(_NtlmForkParams(ctypes.cast(ctx_buf, ctypes.c_void_p), None))), 0xC000_0001)
        pid_val = int.from_bytes(ctx_buf.raw[4:8], "little", signed=True)
        pipe_in_val = int.from_bytes(ctx_buf.raw[12:16], "little", signed=True)
        pipe_out_val = int.from_bytes(ctx_buf.raw[16:20], "little", signed=True)
        self.assertEqual((pid_val, pipe_in_val, pipe_out_val), (-1, -1, -1))
        self.assertEqual(ms_funcs[0](None), 0x8009_0304)  # SEC_E_INTERNAL_ERROR
        self.assertEqual(ms_wow[0](None), 0x8009_0304)
        self.assertEqual(ms_funcs[1](None), 0xC000_0008)  # STATUS_INVALID_HANDLE
        self.assertEqual(ms_funcs[1](ctypes.cast(ctx_buf, ctypes.c_void_p)), 0xC000_0008)
        # Mark MODE_CLIENT (1) and confirm cleanup transitions back to MODE_INVALID (0)
        ctypes.memmove(ctx_buf, (1).to_bytes(4, "little"), 4)
        self.assertEqual(ms_funcs[1](ctypes.cast(ctx_buf, ctypes.c_void_p)), 0)
        self.assertEqual(int.from_bytes(ctx_buf.raw[0:4], "little"), 0)
        self.assertEqual(ms_wow[2](None), 0xC000_000D)

        # 3. mmdevapi.so (6/6): spatial.c pure-Rust lifecycle & panning without libm
        mm_lib = ctypes.CDLL(str(self.built["mmdevapi"]))
        mm_funcs = load_entry_table(mm_lib, "__wine_unix_call_funcs", 6)
        mm_wow = load_entry_table(mm_lib, "__wine_unix_call_wow64_funcs", 6)
        mm_raw = (ctypes.c_void_p * 6).in_dll(mm_lib, "__wine_unix_call_funcs")
        mm_wow_raw = (ctypes.c_void_p * 6).in_dll(mm_lib, "__wine_unix_call_wow64_funcs")
        self.assertEqual(list(mm_raw), list(mm_wow_raw))

        class _SpatialInitParams(ctypes.Structure):
            _fields_ = [("rate", ctypes.c_uint32), ("frames", ctypes.c_uint32), ("handle", ctypes.c_uint64)]

        class _SpatialReleaseParams(ctypes.Structure):
            _fields_ = [("handle", ctypes.c_uint64)]

        class _SpatialObjParams(ctypes.Structure):
            _fields_ = [("handle", ctypes.c_uint64), ("slot", ctypes.c_uint32)]

        class _SpatialMixObj(ctypes.Structure):
            _fields_ = [
                ("buffer", ctypes.c_uint64),
                ("slot", ctypes.c_uint32),
                ("pos", ctypes.c_float * 3),
                ("volume", ctypes.c_float),
            ]

        class _SpatialMixParams(ctypes.Structure):
            _fields_ = [
                ("handle", ctypes.c_uint64),
                ("frames", ctypes.c_uint32),
                ("count", ctypes.c_uint32),
                ("objects", ctypes.c_uint64),
                ("out_l", ctypes.c_uint64),
                ("out_r", ctypes.c_uint64),
            ]

        self.assertEqual(mm_funcs[5](None), 0)  # spatial_available -> STATUS_SUCCESS
        self.assertEqual(mm_wow[0](None), 0xC000_000D)
        bad_init = _SpatialInitParams(48000, 0, 0)
        self.assertEqual(mm_funcs[0](ctypes.byref(bad_init)), 0xC000_000D)

        old_bass = os.environ.get("WINE_SPATIAL_BASS")
        os.environ["WINE_SPATIAL_BASS"] = "0"
        try:
            init_p = _SpatialInitParams(48000, 16, 0)
            self.assertEqual(mm_funcs[0](ctypes.byref(init_p)), 0)
            self.assertNotEqual(init_p.handle, 0)

            obj_p = _SpatialObjParams(init_p.handle, 0xFFFF)
            self.assertEqual(mm_funcs[2](ctypes.byref(obj_p)), 0)
            self.assertEqual(obj_p.slot, 0)

            in_mono = (ctypes.c_float * 16)(*([0.5] * 16))
            out_l = (ctypes.c_float * 16)()
            out_r = (ctypes.c_float * 16)()
            mix_obj = _SpatialMixObj(
                ctypes.addressof(in_mono),
                0,
                (ctypes.c_float * 3)(0.0, 0.0, -1.0),
                1.0,
            )
            mix_p = _SpatialMixParams(
                init_p.handle,
                16,
                1,
                ctypes.addressof(mix_obj),
                ctypes.addressof(out_l),
                ctypes.addressof(out_r),
            )
            self.assertEqual(mm_funcs[4](ctypes.byref(mix_p)), 0)
            self.assertAlmostEqual(out_l[0], 0.5 * (0.5 ** 0.5), places=5)
            self.assertAlmostEqual(out_r[0], 0.5 * (0.5 ** 0.5), places=5)

            # Hard right (+x) pans entirely to right channel.
            out_l_r = (ctypes.c_float * 16)()
            out_r_r = (ctypes.c_float * 16)()
            mix_right = _SpatialMixObj(
                ctypes.addressof(in_mono),
                0,
                (ctypes.c_float * 3)(1.0, 0.0, 0.0),
                1.0,
            )
            mix_p_r = _SpatialMixParams(
                init_p.handle,
                16,
                1,
                ctypes.addressof(mix_right),
                ctypes.addressof(out_l_r),
                ctypes.addressof(out_r_r),
            )
            self.assertEqual(mm_funcs[4](ctypes.byref(mix_p_r)), 0)
            self.assertAlmostEqual(out_l_r[0], 0.0, places=5)
            self.assertAlmostEqual(out_r_r[0], 0.5, places=5)

            # count == 0 && !bass_on with null output buffers must return STATUS_SUCCESS without UB.
            empty_mix = _SpatialMixParams(init_p.handle, 16, 0, 0, 0, 0)
            self.assertEqual(mm_funcs[4](ctypes.byref(empty_mix)), 0)

            bad_rem = _SpatialObjParams(init_p.handle, 999)
            self.assertEqual(mm_funcs[3](ctypes.byref(bad_rem)), 0xC000_000D)
            self.assertEqual(mm_funcs[3](ctypes.byref(obj_p)), 0)
            self.assertEqual(mm_funcs[1](ctypes.byref(_SpatialReleaseParams(init_p.handle))), 0)

            # Empty WINE_SPATIAL_BASS="" must not read past NUL terminator.
            os.environ["WINE_SPATIAL_BASS"] = ""
            init_empty_bass = _SpatialInitParams(48000, 16, 0)
            self.assertEqual(mm_funcs[0](ctypes.byref(init_empty_bass)), 0)
            self.assertEqual(mm_funcs[1](ctypes.byref(_SpatialReleaseParams(init_empty_bass.handle))), 0)

            # Verify bass shelf env parsing runs cleanly without strtod.
            os.environ["WINE_SPATIAL_BASS"] = "1"
            os.environ["WINE_SPATIAL_BASS_GAIN"] = "0.5"
            os.environ["WINE_SPATIAL_BASS_HZ"] = "400"
            init_bass = _SpatialInitParams(48000, 16, 0)
            self.assertEqual(mm_funcs[0](ctypes.byref(init_bass)), 0)
            self.assertEqual(mm_funcs[1](ctypes.byref(_SpatialReleaseParams(init_bass.handle))), 0)
        finally:
            os.environ.pop("WINE_SPATIAL_BASS_GAIN", None)
            os.environ.pop("WINE_SPATIAL_BASS_HZ", None)
            if old_bass is None:
                os.environ.pop("WINE_SPATIAL_BASS", None)
            else:
                os.environ["WINE_SPATIAL_BASS"] = old_bass

        # 4. amd_ags_x64.so (2/0): lazy libdrm/libdrm_amdgpu fallback
        ags_lib = ctypes.CDLL(str(self.built["amd_ags_x64"]))
        ags_funcs = load_entry_table(ags_lib, "__wine_unix_call_funcs", 2)
        self.assertIn(ags_funcs[0](None), (0, 0xC000_0001))
        self.assertEqual(ags_funcs[1](None), 0xC000_000D)

        class _AmdDeviceInfo(ctypes.Structure):
            _fields_ = [
                ("device_id", ctypes.c_uint32),
                ("_pad", ctypes.c_uint32),
                ("asic_family", ctypes.c_uint32),
                ("num_cu", ctypes.c_uint32),
                ("num_wgp", ctypes.c_uint32),
                ("num_rops", ctypes.c_uint32),
                ("core_clock", ctypes.c_uint32),
                ("memory_clock", ctypes.c_uint32),
                ("memory_bandwidth", ctypes.c_uint32),
                ("teraflops", ctypes.c_float),
            ]

        self.assertEqual(ags_funcs[1](ctypes.byref(_AmdDeviceInfo(device_id=0xFFFF))), 0xC000_0225)

        # 5. wineusb.so (6/0): lazy libusb fallback and clean teardown
        usb_lib = ctypes.CDLL(str(self.built["wineusb"]))
        usb_funcs = load_entry_table(usb_lib, "__wine_unix_call_funcs", 6)
        self.assertEqual(usb_funcs[0](None), 0xC000_000D)
        self.assertEqual(usb_funcs[3](None), 0xC000_000D)
        self.assertEqual(usb_funcs[4](None), 0xC000_000D)
        self.assertEqual(usb_funcs[5](None), 0xC000_000D)
        usb_init_st = usb_funcs[1](None)
        self.assertIn(usb_init_st, (0, 0xC000_0001))
        self.assertEqual(usb_funcs[2](None), 0)
        if usb_init_st == 0:
            usb_event_buf = ctypes.create_string_buffer(32)

            class _UsbMainLoopParams(ctypes.Structure):
                _fields_ = [("event", ctypes.c_void_p)]

            self.assertEqual(
                usb_funcs[0](ctypes.byref(_UsbMainLoopParams(ctypes.cast(usb_event_buf, ctypes.c_void_p)))),
                0,
            )


if __name__ == "__main__":
    unittest.main()
