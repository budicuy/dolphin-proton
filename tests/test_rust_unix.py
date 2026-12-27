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
                self.assertEqual(needed, {"libc.so.6"}, f"unexpected DT_NEEDED for {name}: {needed}")

                syms = read_dynsym_sizes(so_path)
                self.assertIn("__wine_unix_call_funcs", syms)
                self.assertIn("__wine_unix_call_wow64_funcs", syms)
                self.assertEqual(
                    syms["__wine_unix_call_funcs"],
                    target.expected_funcs * 8,
                )
                self.assertEqual(
                    syms["__wine_unix_call_wow64_funcs"],
                    target.expected_wow64_funcs * 8,
                )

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


if __name__ == "__main__":
    unittest.main()
