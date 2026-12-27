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
                # Baseline Wine C bcrypt.so is 58 KiB; Rust bcrypt.so bundles pure-Rust
                # AES-NI/SW/GCM/CCM/3DES-CBC plus GnuTLS/GMP/gcrypt in <58 KiB.
                # Baseline Wine C nsiproxy.so is 63,048 B; Rust nsiproxy.so implements
                # NETLINK_ROUTE, /proc/net, server-call TCP/UDP, and ICMPv4/v6 in <60 KiB.
                if name == "bcrypt":
                    size_limit = 58 * 1024
                elif name == "nsiproxy":
                    size_limit = 60 * 1024
                elif name == "winebus":
                    # Baseline Wine C winebus.so is 88,152 B; keep Rust winebus.so strictly smaller.
                    size_limit = 88 * 1024
                elif name == "winepipewire":
                    # Replaces winepipewire.so (124,624 B) + winepulse.so (86,640 B) +
                    # winealsa.so (66,576 B) = 277,840 B; stay strictly below winepipewire alone.
                    size_limit = 120 * 1024
                else:
                    size_limit = 32 * 1024
                self.assertLess(
                    so_path.stat().st_size,
                    size_limit,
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

    def test_dwrite_live_unixlib_abi_and_freetype(self) -> None:
        self.assertIn("dwrite", self.built, "target 'dwrite' not registered in build-rust-unix.py")
        so_path = self.built["dwrite"]
        self.assertTrue(is_elf64_dyn(so_path), f"{so_path} is not ELF64 ET_DYN")
        self.assertLess(so_path.stat().st_size, 32 * 1024)
        self.assertEqual(read_elf_needed(so_path), {"libc.so.6"})
        max_ver = read_max_glibc_version(so_path)
        self.assertTrue(
            max_ver is None or max_ver <= (2, 35),
            f"dwrite.so requires GLIBC_{max_ver}, exceeding (2, 35)",
        )
        syms = read_dynsym_sizes(so_path)
        self.assertEqual(syms.get("__wine_unix_call_funcs"), 10 * 8)
        self.assertEqual(syms.get("__wine_unix_call_wow64_funcs"), 10 * 8)

        class _Rect(ctypes.Structure):
            _fields_ = [
                ("left", ctypes.c_int32),
                ("top", ctypes.c_int32),
                ("right", ctypes.c_int32),
                ("bottom", ctypes.c_int32),
            ]

        class _Matrix2x2(ctypes.Structure):
            _fields_ = [
                ("m11", ctypes.c_float),
                ("m12", ctypes.c_float),
                ("m21", ctypes.c_float),
                ("m22", ctypes.c_float),
            ]

        class _Point2F(ctypes.Structure):
            _fields_ = [("x", ctypes.c_float), ("y", ctypes.c_float)]

        class _GlyphMetrics(ctypes.Structure):
            _fields_ = [
                ("leftSideBearing", ctypes.c_int32),
                ("advanceWidth", ctypes.c_uint32),
                ("rightSideBearing", ctypes.c_int32),
                ("topSideBearing", ctypes.c_int32),
                ("advanceHeight", ctypes.c_uint32),
                ("bottomSideBearing", ctypes.c_int32),
                ("verticalOriginY", ctypes.c_int32),
            ]

        class _OutlineTags(ctypes.Structure):
            _fields_ = [
                ("values", ctypes.c_void_p),
                ("count", ctypes.c_size_t),
                ("size", ctypes.c_size_t),
            ]

        class _OutlinePoints(ctypes.Structure):
            _fields_ = [
                ("values", ctypes.c_void_p),
                ("count", ctypes.c_size_t),
                ("size", ctypes.c_size_t),
            ]

        class _Outline(ctypes.Structure):
            _fields_ = [("tags", _OutlineTags), ("points", _OutlinePoints)]

        class _CreateFontObjectParams(ctypes.Structure):
            _fields_ = [
                ("data", ctypes.c_void_p),
                ("size", ctypes.c_uint64),
                ("index", ctypes.c_uint32),
                ("object", ctypes.POINTER(ctypes.c_uint64)),
            ]

        class _ReleaseFontObjectParams(ctypes.Structure):
            _fields_ = [("object", ctypes.c_uint64)]

        class _GetGlyphOutlineParams(ctypes.Structure):
            _fields_ = [
                ("object", ctypes.c_uint64),
                ("simulations", ctypes.c_uint32),
                ("glyph", ctypes.c_uint32),
                ("emsize", ctypes.c_float),
                ("outline", ctypes.POINTER(_Outline)),
            ]

        class _GetGlyphCountParams(ctypes.Structure):
            _fields_ = [
                ("object", ctypes.c_uint64),
                ("count", ctypes.POINTER(ctypes.c_uint32)),
            ]

        class _GetGlyphAdvanceParams(ctypes.Structure):
            _fields_ = [
                ("object", ctypes.c_uint64),
                ("glyph", ctypes.c_uint32),
                ("mode", ctypes.c_uint32),
                ("emsize", ctypes.c_float),
                ("advance", ctypes.POINTER(ctypes.c_int32)),
                ("has_contours", ctypes.POINTER(ctypes.c_uint32)),
            ]

        class _GetGlyphBboxParams(ctypes.Structure):
            _fields_ = [
                ("object", ctypes.c_uint64),
                ("simulations", ctypes.c_uint32),
                ("glyph", ctypes.c_uint32),
                ("emsize", ctypes.c_float),
                ("m", _Matrix2x2),
                ("bbox", ctypes.POINTER(_Rect)),
            ]

        class _GetGlyphBitmapParams(ctypes.Structure):
            _fields_ = [
                ("object", ctypes.c_uint64),
                ("simulations", ctypes.c_uint32),
                ("glyph", ctypes.c_uint32),
                ("mode", ctypes.c_uint32),
                ("emsize", ctypes.c_float),
                ("m", _Matrix2x2),
                ("bbox", _Rect),
                ("pitch", ctypes.c_int32),
                ("bitmap", ctypes.c_void_p),
                ("is_1bpp", ctypes.POINTER(ctypes.c_uint32)),
            ]

        class _GetDesignGlyphMetricsParams(ctypes.Structure):
            _fields_ = [
                ("object", ctypes.c_uint64),
                ("simulations", ctypes.c_uint32),
                ("glyph", ctypes.c_uint32),
                ("upem", ctypes.c_uint32),
                ("ascent", ctypes.c_uint32),
                ("metrics", ctypes.POINTER(_GlyphMetrics)),
            ]

        lib = ctypes.CDLL(str(so_path))
        funcs = load_entry_table(lib, "__wine_unix_call_funcs", 10)
        wow = load_entry_table(lib, "__wine_unix_call_wow64_funcs", 10)

        # Calling before process_attach fails cleanly without crashing.
        obj_pre = ctypes.c_uint64(0x1234)
        bad_pre = _CreateFontObjectParams(None, 0, 0, ctypes.pointer(obj_pre))
        self.assertNotEqual(funcs[2](ctypes.byref(bad_pre)), 0)
        self.assertEqual(obj_pre.value, 0)

        # Lazy dlopen("libfreetype.so.6") via process_attach (idempotent).
        self.assertEqual(funcs[0](None), 0)
        self.assertEqual(funcs[0](None), 0)

        try:
            # Null args return STATUS_INVALID_PARAMETER on all param-taking slots.
            for idx in range(2, 10):
                self.assertEqual(funcs[idx](None), 0xC000_000D, f"x64 slot {idx} null args")
                self.assertEqual(wow[idx](None), 0xC000_000D, f"wow64 slot {idx} null args")

            # Invalid font data / zero size / null data return clean errors without crashing.
            invalid_data = ctypes.create_string_buffer(b"not a valid font file", 21)
            out_obj = ctypes.c_uint64(99)
            self.assertEqual(
                funcs[2](ctypes.byref(_CreateFontObjectParams(
                    ctypes.cast(invalid_data, ctypes.c_void_p), 21, 0, ctypes.pointer(out_obj)
                ))),
                0xC000_0001,
            )
            self.assertEqual(out_obj.value, 0)
            self.assertEqual(
                funcs[2](ctypes.byref(_CreateFontObjectParams(None, 0, 0, ctypes.pointer(out_obj)))),
                0xC000_000D,
            )
            self.assertEqual(funcs[3](ctypes.byref(_ReleaseFontObjectParams(0))), 0xC000_000D)

            # Exercise all 10 slots against a real system TrueType font.
            ttf_candidates = sorted(Path("/usr/share/fonts").rglob("*.ttf"))
            self.assertTrue(ttf_candidates, "No system .ttf font available for dwrite test")
            font_bytes = ttf_candidates[0].read_bytes()
            font_buf = ctypes.create_string_buffer(font_bytes, len(font_bytes))

            face_obj = ctypes.c_uint64(0)
            self.assertEqual(
                funcs[2](ctypes.byref(_CreateFontObjectParams(
                    ctypes.cast(font_buf, ctypes.c_void_p), len(font_bytes), 0, ctypes.pointer(face_obj)
                ))),
                0,
            )
            self.assertNotEqual(face_obj.value, 0)

            try:
                glyph_count = ctypes.c_uint32(0)
                self.assertEqual(
                    funcs[5](ctypes.byref(_GetGlyphCountParams(face_obj.value, ctypes.pointer(glyph_count)))),
                    0,
                )
                self.assertGreater(glyph_count.value, 10)

                # Find a glyph with outline contours and non-empty bbox.
                identity = _Matrix2x2(1.0, 0.0, 0.0, 1.0)
                target_glyph = None
                target_bbox = _Rect(0, 0, 0, 0)
                for gid in range(1, min(glyph_count.value, 256)):
                    adv = ctypes.c_int32(0)
                    has_c = ctypes.c_uint32(0)
                    st = funcs[6](ctypes.byref(_GetGlyphAdvanceParams(
                        face_obj.value, gid, 0, 24.0, ctypes.pointer(adv), ctypes.pointer(has_c)
                    )))
                    if st == 0 and has_c.value:
                        bb = _Rect(0, 0, 0, 0)
                        st_bb = funcs[7](ctypes.byref(_GetGlyphBboxParams(
                            face_obj.value, 0, gid, 24.0, identity, ctypes.pointer(bb)
                        )))
                        if st_bb == 0 and bb.right > bb.left and bb.bottom > bb.top:
                            target_glyph = gid
                            target_bbox = bb
                            break
                self.assertIsNotNone(target_glyph, "Could not find a contoured glyph in test font")

                # Design glyph metrics (normal + bold simulation).
                gm = _GlyphMetrics()
                self.assertEqual(
                    funcs[9](ctypes.byref(_GetDesignGlyphMetricsParams(
                        face_obj.value, 0, target_glyph, 2048, 1600, ctypes.pointer(gm)
                    ))),
                    0,
                )
                self.assertGreater(gm.advanceWidth, 0)
                gm_bold = _GlyphMetrics()
                self.assertEqual(
                    funcs[9](ctypes.byref(_GetDesignGlyphMetricsParams(
                        face_obj.value, 1, target_glyph, 2048, 1600, ctypes.pointer(gm_bold)
                    ))),
                    0,
                )
                self.assertGreater(gm_bold.advanceWidth, gm.advanceWidth)

                # Glyph outline probe + decompose.
                outline_probe = _Outline()
                self.assertEqual(
                    funcs[4](ctypes.byref(_GetGlyphOutlineParams(
                        face_obj.value, 0, target_glyph, 24.0, ctypes.pointer(outline_probe)
                    ))),
                    0,
                )
                self.assertGreater(outline_probe.tags.count, 0)
                self.assertGreater(outline_probe.points.count, 0)
                tags_buf = (ctypes.c_ubyte * outline_probe.tags.count)()
                pts_buf = (_Point2F * outline_probe.points.count)()
                outline_fill = _Outline(
                    _OutlineTags(ctypes.addressof(tags_buf), 0, outline_probe.tags.count),
                    _OutlinePoints(ctypes.addressof(pts_buf), 0, outline_probe.points.count),
                )
                self.assertEqual(
                    funcs[4](ctypes.byref(_GetGlyphOutlineParams(
                        face_obj.value, 0, target_glyph, 24.0, ctypes.pointer(outline_fill)
                    ))),
                    0,
                )
                self.assertGreater(outline_fill.tags.count, 0)
                self.assertEqual(tags_buf[0], 0)  # OUTLINE_BEGIN_FIGURE
                self.assertEqual(tags_buf[outline_fill.tags.count - 1], 1)  # OUTLINE_END_FIGURE

                # Glyph bitmap rendering (AA and aliased).
                width = target_bbox.right - target_bbox.left
                height = target_bbox.bottom - target_bbox.top
                pitch_aa = ((width + 3) // 4) * 4
                bmp_aa = ctypes.create_string_buffer(pitch_aa * height)
                is_1bpp = ctypes.c_uint32(99)
                self.assertEqual(
                    funcs[8](ctypes.byref(_GetGlyphBitmapParams(
                        face_obj.value, 0, target_glyph, 4, 24.0, identity,
                        target_bbox, pitch_aa, ctypes.cast(bmp_aa, ctypes.c_void_p), ctypes.pointer(is_1bpp),
                    ))),
                    0,
                )
                self.assertEqual(is_1bpp.value, 0)
                self.assertTrue(any(bmp_aa.raw), "AA glyph bitmap is all zeros")

                pitch_mono = ((width + 31) >> 5) << 2
                bmp_mono = ctypes.create_string_buffer(pitch_mono * height)
                self.assertEqual(
                    funcs[8](ctypes.byref(_GetGlyphBitmapParams(
                        face_obj.value, 0, target_glyph, 1, 24.0, identity,
                        target_bbox, pitch_mono, ctypes.cast(bmp_mono, ctypes.c_void_p), ctypes.pointer(is_1bpp),
                    ))),
                    0,
                )
                self.assertEqual(is_1bpp.value, 1)
                self.assertTrue(any(bmp_mono.raw), "Aliased glyph bitmap is all zeros")

                # Empty bbox bitmap with null buffer returns STATUS_SUCCESS safely.
                empty_rect = _Rect(0, 0, 0, 0)
                self.assertEqual(
                    funcs[8](ctypes.byref(_GetGlyphBitmapParams(
                        face_obj.value, 0, target_glyph, 4, 24.0, identity,
                        empty_rect, 0, None, ctypes.pointer(is_1bpp),
                    ))),
                    0,
                )

                # Missing glyph returns clean error without crashing across glyph ops.
                missing = 0xFFFF_FFFF
                adv_m = ctypes.c_int32(7)
                has_m = ctypes.c_uint32(7)
                self.assertEqual(
                    funcs[6](ctypes.byref(_GetGlyphAdvanceParams(
                        face_obj.value, missing, 0, 24.0, ctypes.pointer(adv_m), ctypes.pointer(has_m)
                    ))),
                    0xC000_0001,
                )
                self.assertEqual((adv_m.value, has_m.value), (0, 0))
                bb_m = _Rect(1, 2, 3, 4)
                self.assertEqual(
                    funcs[7](ctypes.byref(_GetGlyphBboxParams(
                        face_obj.value, 0, missing, 24.0, identity, ctypes.pointer(bb_m)
                    ))),
                    0xC000_0001,
                )
                self.assertEqual((bb_m.left, bb_m.top, bb_m.right, bb_m.bottom), (0, 0, 0, 0))
                self.assertEqual(
                    funcs[4](ctypes.byref(_GetGlyphOutlineParams(
                        face_obj.value, 0, missing, 24.0, ctypes.pointer(outline_probe)
                    ))),
                    0xC000_0001,
                )
                self.assertEqual(
                    funcs[8](ctypes.byref(_GetGlyphBitmapParams(
                        face_obj.value, 0, missing, 4, 24.0, identity,
                        target_bbox, pitch_aa, ctypes.cast(bmp_aa, ctypes.c_void_p), ctypes.pointer(is_1bpp),
                    ))),
                    0xC000_0001,
                )
                self.assertEqual(
                    funcs[9](ctypes.byref(_GetDesignGlyphMetricsParams(
                        face_obj.value, 0, missing, 2048, 1600, ctypes.pointer(gm)
                    ))),
                    0xC000_0001,
                )

                # Exercise WoW64 wrappers with real 32-bit pointers via MAP_32BIT if available.
                libc = ctypes.CDLL("libc.so.6")
                libc.mmap.restype = ctypes.c_void_p
                libc.mmap.argtypes = [
                    ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int,
                    ctypes.c_int, ctypes.c_int, ctypes.c_long,
                ]
                libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
                map_len = max(65536, ((len(font_bytes) + 4095) // 4096) * 4096 + 8192)
                # PROT_READ|PROT_WRITE=3, MAP_PRIVATE|MAP_ANONYMOUS|MAP_32BIT=0x62
                arena = libc.mmap(None, map_len, 3, 0x62, -1, 0)
                if arena and arena != ctypes.c_void_p(-1).value and arena + map_len <= 0x1_0000_0000:
                    try:
                        ctypes.memmove(arena, font_bytes, len(font_bytes))
                        scratch = arena + ((len(font_bytes) + 4095) // 4096) * 4096

                        class _Wow64Create(ctypes.Structure):
                            _fields_ = [
                                ("data", ctypes.c_uint32),
                                ("size", ctypes.c_uint64),
                                ("index", ctypes.c_uint32),
                                ("object", ctypes.c_uint32),
                            ]

                        class _Wow64Count(ctypes.Structure):
                            _fields_ = [("object", ctypes.c_uint64), ("count", ctypes.c_uint32)]

                        class _Wow64OutlinePart(ctypes.Structure):
                            _fields_ = [
                                ("values", ctypes.c_uint32),
                                ("count", ctypes.c_uint32),
                                ("size", ctypes.c_uint32),
                            ]

                        class _Wow64Outline32(ctypes.Structure):
                            _fields_ = [("tags", _Wow64OutlinePart), ("points", _Wow64OutlinePart)]

                        class _Wow64GetOutline(ctypes.Structure):
                            _fields_ = [
                                ("object", ctypes.c_uint64),
                                ("simulations", ctypes.c_uint32),
                                ("glyph", ctypes.c_uint32),
                                ("emsize", ctypes.c_float),
                                ("outline", ctypes.c_uint32),
                            ]

                        out_obj_ptr = scratch
                        w_create = _Wow64Create(arena, len(font_bytes), 0, out_obj_ptr)
                        self.assertEqual(wow[2](ctypes.byref(w_create)), 0)
                        w_face = ctypes.c_uint64.from_address(out_obj_ptr).value
                        self.assertNotEqual(w_face, 0)

                        w_cnt_ptr = scratch + 16
                        self.assertEqual(wow[5](ctypes.byref(_Wow64Count(w_face, w_cnt_ptr))), 0)
                        self.assertEqual(ctypes.c_uint32.from_address(w_cnt_ptr).value, glyph_count.value)

                        w_ol_ptr = scratch + 32
                        w_ol = _Wow64Outline32.from_address(w_ol_ptr)
                        w_ol.tags = _Wow64OutlinePart(0, 0, 0)
                        w_ol.points = _Wow64OutlinePart(0, 0, 0)
                        self.assertEqual(wow[4](ctypes.byref(_Wow64GetOutline(w_face, 0, target_glyph, 24.0, w_ol_ptr))), 0)
                        self.assertEqual(w_ol.tags.count, outline_probe.tags.count)
                        self.assertEqual(w_ol.points.count, outline_probe.points.count)

                        self.assertEqual(wow[3](ctypes.byref(_ReleaseFontObjectParams(w_face))), 0)
                    finally:
                        libc.munmap(arena, map_len)
            finally:
                self.assertEqual(funcs[3](ctypes.byref(_ReleaseFontObjectParams(face_obj.value))), 0)
        finally:
            # Detach twice to verify clean idempotent shutdown (no double-free/UAF).
            self.assertEqual(funcs[1](None), 0)
            self.assertEqual(funcs[1](None), 0)

        # Re-attach and detach cleanly.
        self.assertEqual(funcs[0](None), 0)
        self.assertEqual(funcs[1](None), 0)

    def test_mountmgr_live_unixlib_abi_and_mounts(self) -> None:
        self.assertIn("mountmgr", self.built, "target 'mountmgr' not registered in build-rust-unix.py")
        so_path = self.built["mountmgr"]
        self.assertTrue(is_elf64_dyn(so_path), f"{so_path} is not ELF64 ET_DYN")
        self.assertLess(so_path.stat().st_size, 32 * 1024)
        self.assertEqual(read_elf_needed(so_path), {"libc.so.6"})
        max_ver = read_max_glibc_version(so_path)
        self.assertTrue(
            max_ver is None or max_ver <= (2, 35),
            f"mountmgr.so requires GLIBC_{max_ver}, exceeding (2, 35)",
        )
        syms = read_dynsym_sizes(so_path)
        self.assertEqual(syms.get("__wine_unix_call_funcs"), 20 * 8)
        self.assertNotIn("__wine_unix_call_wow64_funcs", syms)

        class _Guid(ctypes.Structure):
            _fields_ = [
                ("Data1", ctypes.c_uint32),
                ("Data2", ctypes.c_uint16),
                ("Data3", ctypes.c_uint16),
                ("Data4", ctypes.c_ubyte * 8),
            ]

        class _ScsiAddress(ctypes.Structure):
            _fields_ = [
                ("Length", ctypes.c_uint32),
                ("PortNumber", ctypes.c_ubyte),
                ("PathId", ctypes.c_ubyte),
                ("TargetId", ctypes.c_ubyte),
                ("Lun", ctypes.c_ubyte),
            ]

        class _ScsiInfo(ctypes.Structure):
            _fields_ = [
                ("type", ctypes.c_uint32),
                ("addr", _ScsiAddress),
                ("init_id", ctypes.c_uint32),
                ("driver", ctypes.c_char * 64),
                ("model", ctypes.c_char * 64),
            ]

        class _DeviceInfo(ctypes.Structure):
            _fields_ = [
                ("op", ctypes.c_uint32),
                ("type", ctypes.c_uint32),
                ("udi", ctypes.c_char_p),
                ("device", ctypes.c_char_p),
                ("mount_point", ctypes.c_char_p),
                ("serial", ctypes.c_char_p),
                ("label", ctypes.c_char_p),
                ("guid", ctypes.POINTER(_Guid)),
                ("scsi_info", ctypes.POINTER(_ScsiInfo)),
                ("guid_buffer", _Guid),
                ("scsi_buffer", _ScsiInfo),
                ("str_buffer", ctypes.c_char * 1024),
            ]

        class _RunLoopParams(ctypes.Structure):
            _fields_ = [("op_thread", ctypes.c_void_p), ("op_apc", ctypes.c_void_p)]

        class _DequeueParams(ctypes.Structure):
            _fields_ = [("arg", ctypes.c_uint64), ("info", ctypes.POINTER(_DeviceInfo))]

        class _AddDriveParams(ctypes.Structure):
            _fields_ = [
                ("device", ctypes.c_char_p),
                ("type", ctypes.c_uint32),
                ("letter", ctypes.POINTER(ctypes.c_int32)),
            ]

        class _SizeInfo(ctypes.Structure):
            _fields_ = [
                ("total_allocation_units", ctypes.c_int64),
                ("caller_available_allocation_units", ctypes.c_int64),
                ("actual_available_allocation_units", ctypes.c_int64),
                ("sectors_per_allocation_unit", ctypes.c_uint32),
                ("bytes_per_sector", ctypes.c_uint32),
            ]

        class _GetVolumeSizeInfoParams(ctypes.Structure):
            _fields_ = [("unix_mount", ctypes.c_char_p), ("info", ctypes.POINTER(_SizeInfo))]

        class _GetDosdevSymlinkParams(ctypes.Structure):
            _fields_ = [("dev", ctypes.c_char_p), ("dest", ctypes.c_void_p), ("size", ctypes.c_uint32)]

        class _SetDosdevSymlinkParams(ctypes.Structure):
            _fields_ = [("dev", ctypes.c_char_p), ("dest", ctypes.c_char_p)]

        class _GetVolumeDosDevicesParams(ctypes.Structure):
            _fields_ = [("mount_point", ctypes.c_char_p), ("dosdev", ctypes.POINTER(ctypes.c_uint32))]

        class _ReadVolumeFileParams(ctypes.Structure):
            _fields_ = [
                ("volume", ctypes.c_char_p),
                ("file", ctypes.c_char_p),
                ("buffer", ctypes.c_void_p),
                ("size", ctypes.POINTER(ctypes.c_uint32)),
            ]

        class _MatchUnixdevParams(ctypes.Structure):
            _fields_ = [("device", ctypes.c_char_p), ("unix_dev", ctypes.c_uint64)]

        class _DetectPortsParams(ctypes.Structure):
            _fields_ = [("names", ctypes.c_void_p), ("size", ctypes.c_uint32)]

        class _DhcpReqParam(ctypes.Structure):
            _fields_ = [("id", ctypes.c_uint32), ("offset", ctypes.c_uint32), ("size", ctypes.c_uint32)]

        class _DhcpRequestParams(ctypes.Structure):
            _fields_ = [
                ("unix_name", ctypes.c_char_p),
                ("req", ctypes.POINTER(_DhcpReqParam)),
                ("buffer", ctypes.c_void_p),
                ("offset", ctypes.c_uint32),
                ("size", ctypes.c_uint32),
                ("ret_size", ctypes.POINTER(ctypes.c_uint32)),
            ]

        class _IoctlParams(ctypes.Structure):
            _fields_ = [
                ("buff", ctypes.c_void_p),
                ("insize", ctypes.c_uint32),
                ("outsize", ctypes.c_uint32),
                ("info", ctypes.POINTER(ctypes.c_uint32)),
            ]

        self.assertEqual(ctypes.sizeof(_DeviceInfo), 1248)
        self.assertEqual(ctypes.sizeof(_SizeInfo), 32)
        self.assertEqual(ctypes.sizeof(_DhcpRequestParams), 40)
        self.assertEqual(ctypes.sizeof(_IoctlParams), 24)

        lib = ctypes.CDLL(str(so_path))
        funcs = load_entry_table(lib, "__wine_unix_call_funcs", 20)

        # Safe STATUS_NOT_SUPPORTED (0xC00000BB) stubs for D-Bus DHCP, macOS symbol/cred ops.
        req = _DhcpReqParam(1, 99, 88)
        ret_size = ctypes.c_uint32(77)
        dhcp_p = _DhcpRequestParams(b"eth0", ctypes.pointer(req), None, 0, 0, ctypes.pointer(ret_size))
        self.assertEqual(funcs[14](ctypes.byref(dhcp_p)), 0xC000_00BB)
        self.assertEqual((req.offset, req.size, ret_size.value), (0, 0, 0))
        self.assertEqual(funcs[14](None), 0xC000_00BB)
        for idx in (15, 16, 17, 18, 19):
            info = ctypes.c_uint32(55)
            ip = _IoctlParams(None, 0, 0, ctypes.pointer(info))
            self.assertEqual(funcs[idx](ctypes.byref(ip)), 0xC000_00BB)
            self.assertEqual(info.value, 0)
            self.assertEqual(funcs[idx](None), 0xC000_00BB)

        # Null safety across parameter-taking entries.
        for idx in (0, 1, 2, 3, 4, 5, 6, 7, 10, 11, 12, 13):
            self.assertEqual(funcs[idx](None), 0xC000_000D, f"slot {idx} null args")
        self.assertEqual(funcs[8](None), 0)  # match_unixdev returns BOOL 0
        self.assertEqual(funcs[9](None), 0)  # check_device_access returns STATUS_SUCCESS on Linux

        # get_volume_size_info on root filesystem "/".
        sz_info = _SizeInfo()
        self.assertEqual(
            funcs[5](ctypes.byref(_GetVolumeSizeInfoParams(b"/", ctypes.pointer(sz_info)))),
            0,
        )
        self.assertGreater(sz_info.total_allocation_units, 0)
        self.assertIn(sz_info.bytes_per_sector, (512, 2048))
        self.assertIn(sz_info.sectors_per_allocation_unit, (1, 8))

        # dosdevices symlink roundtrip, get_volume_dos_devices, read_volume_file, add_drive.
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            dosdevices = tmp_path / "dosdevices"
            dosdevices.mkdir()
            vol_dir = tmp_path / "vol"
            vol_dir.mkdir()
            (vol_dir / "autorun.inf").write_bytes(b"[autorun]\n")

            old_prefix = os.environ.get("WINEPREFIX")
            os.environ["WINEPREFIX"] = str(tmp_path)
            try:
                set_p = _SetDosdevSymlinkParams(b"z:", str(vol_dir).encode())
                self.assertEqual(funcs[4](ctypes.byref(set_p)), 0)

                dest_buf = ctypes.create_string_buffer(256)
                get_p = _GetDosdevSymlinkParams(b"z:", ctypes.cast(dest_buf, ctypes.c_void_p), 256)
                self.assertEqual(funcs[3](ctypes.byref(get_p)), 0)
                self.assertEqual(dest_buf.value, str(vol_dir).encode())

                tiny_buf = ctypes.create_string_buffer(2)
                self.assertEqual(
                    funcs[3](ctypes.byref(_GetDosdevSymlinkParams(b"z:", ctypes.cast(tiny_buf, ctypes.c_void_p), 2))),
                    0xC000_0023,  # STATUS_BUFFER_TOO_SMALL
                )

                dosdev_mask = ctypes.c_uint32(0)
                self.assertEqual(
                    funcs[6](ctypes.byref(_GetVolumeDosDevicesParams(str(vol_dir).encode(), ctypes.pointer(dosdev_mask)))),
                    0,
                )
                self.assertTrue(dosdev_mask.value & (1 << 25))

                rf_buf = ctypes.create_string_buffer(64)
                rf_sz = ctypes.c_uint32(64)
                self.assertEqual(
                    funcs[7](ctypes.byref(_ReadVolumeFileParams(
                        str(vol_dir).encode(), b"autorun.inf", ctypes.cast(rf_buf, ctypes.c_void_p), ctypes.pointer(rf_sz)
                    ))),
                    0,
                )
                self.assertEqual(rf_buf.raw[:rf_sz.value], b"[autorun]\n")

                # Remove symlink by passing null dest.
                self.assertEqual(funcs[4](ctypes.byref(_SetDosdevSymlinkParams(b"z:", None))), 0)
                self.assertEqual(funcs[3](ctypes.byref(get_p)), 0xC000_000E)  # STATUS_NO_SUCH_DEVICE

                # add_drive on a regular directory must fail with STATUS_NO_SUCH_DEVICE.
                letter = ctypes.c_int32(-1)
                self.assertEqual(
                    funcs[2](ctypes.byref(_AddDriveParams(str(vol_dir).encode(), 1, ctypes.pointer(letter)))),
                    0xC000_000E,
                )

                # detect_serial_ports / detect_parallel_ports must produce NUL-terminated multi-sz.
                port_buf = ctypes.create_string_buffer(1024)
                self.assertEqual(funcs[10](ctypes.byref(_DetectPortsParams(ctypes.cast(port_buf, ctypes.c_void_p), 1024))), 0)
                self.assertEqual(funcs[11](ctypes.byref(_DetectPortsParams(ctypes.cast(port_buf, ctypes.c_void_p), 1024))), 0)

                # match_unixdev with bogus device returns 0.
                self.assertEqual(funcs[8](ctypes.byref(_MatchUnixdevParams(b"/nonexistent_dev_xyz", 123))), 0)

                # Volume enumeration via local-scope fake ntdll.so exporting NtQueueApcThread.
                fake_c = tmp_path / "fake_ntdll.c"
                fake_so = tmp_path / "ntdll.so"
                fake_c.write_text(
                    "#include <stdint.h>\n"
                    "#include <stddef.h>\n"
                    "static uintptr_t g_items[64];\n"
                    "static size_t g_count = 0;\n"
                    "void reset_queue(void) { g_count = 0; }\n"
                    "size_t get_queue_count(void) { return g_count; }\n"
                    "uintptr_t get_queue_item(size_t i) { return i < g_count ? g_items[i] : 0; }\n"
                    "uint32_t NtQueueApcThread(void *t, const void *a, uintptr_t arg1, uintptr_t arg2, uintptr_t arg3) {\n"
                    "    (void)t; (void)a; (void)arg2; (void)arg3;\n"
                    "    if (g_count < 64) { g_items[g_count++] = arg1; return 0; }\n"
                    "    return 0xC0000017u;\n"
                    "}\n",
                    encoding="utf-8",
                )
                subprocess.run(
                    ["cc", "-shared", "-fPIC", "-Wl,-soname,ntdll.so", str(fake_c), "-o", str(fake_so)],
                    check=True,
                )
                # Load with RTLD_LOCAL (default in ctypes.CDLL) to verify ntdll_bridge avoids RTLD_DEFAULT.
                nt_lib = ctypes.CDLL(str(fake_so))
                nt_lib.get_queue_count.restype = ctypes.c_size_t
                nt_lib.get_queue_item.argtypes = [ctypes.c_size_t]
                nt_lib.get_queue_item.restype = ctypes.c_uint64
                nt_lib.reset_queue()

                sentinel = ctypes.c_void_p(0x1234)
                self.assertEqual(funcs[0](ctypes.byref(_RunLoopParams(sentinel, sentinel))), 0)

                count = nt_lib.get_queue_count()
                # Check if host /proc/mounts contains at least one /dev/ block mount with a UUID.
                seen_devices: list[bytes] = []
                for i in range(count):
                    arg = nt_lib.get_queue_item(i)
                    self.assertNotEqual(arg, 0)
                    di = _DeviceInfo()
                    self.assertEqual(funcs[1](ctypes.byref(_DequeueParams(arg, ctypes.pointer(di)))), 0)
                    self.assertIn(di.op, (0, 1))
                    self.assertTrue(di.device and di.device.startswith(b"/dev/"))
                    self.assertTrue(di.mount_point and di.mount_point.startswith(b"/"))
                    self.assertTrue(di.udi)
                    if di.op == 1:
                        self.assertTrue(bool(di.guid))
                    seen_devices.append(di.device)

                has_by_uuid = Path("/dev/disk/by-uuid").is_dir() and any(Path("/dev/disk/by-uuid").iterdir())
                proc_mounts = Path("/proc/mounts").read_text(encoding="utf-8", errors="replace")
                has_dev_mount = any(line.startswith("/dev/") for line in proc_mounts.splitlines())
                if has_by_uuid and has_dev_mount:
                    self.assertGreater(len(seen_devices), 0, "Expected at least one enumerated /dev/ volume")

                # Shell folder stubs without ntdll_get_unix_file_name must return STATUS_NOT_SUPPORTED.
                class _SetShellFolderParams(ctypes.Structure):
                    _fields_ = [
                        ("folder", ctypes.c_void_p),
                        ("link", ctypes.c_char_p),
                        ("create_backup", ctypes.c_int32),
                    ]

                class _GetShellFolderParams(ctypes.Structure):
                    _fields_ = [
                        ("folder", ctypes.c_void_p),
                        ("buffer", ctypes.c_void_p),
                        ("size", ctypes.c_uint32),
                    ]

                dummy_w = (ctypes.c_uint16 * 2)(ord("C"), 0)
                sf_buf = ctypes.create_string_buffer(64)
                self.assertEqual(
                    funcs[12](ctypes.byref(_SetShellFolderParams(ctypes.addressof(dummy_w), None, 0))),
                    0xC000_00BB,
                )
                self.assertEqual(
                    funcs[13](ctypes.byref(_GetShellFolderParams(ctypes.addressof(dummy_w), ctypes.cast(sf_buf, ctypes.c_void_p), 64))),
                    0xC000_00BB,
                )
            finally:
                if old_prefix is None:
                    os.environ.pop("WINEPREFIX", None)
                else:
                    os.environ["WINEPREFIX"] = old_prefix

    def test_secur32_live_unixlib_abi_and_gnutls(self) -> None:
        self.assertIn("secur32", self.built, "target 'secur32' not registered in build-rust-unix.py")
        so_path = self.built["secur32"]
        self.assertTrue(is_elf64_dyn(so_path), f"{so_path} is not ELF64 ET_DYN")
        self.assertLess(so_path.stat().st_size, 32 * 1024)
        self.assertEqual(read_elf_needed(so_path), {"libc.so.6"})
        max_ver = read_max_glibc_version(so_path)
        self.assertTrue(
            max_ver is None or max_ver <= (2, 35),
            f"secur32.so requires GLIBC_{max_ver}, exceeding (2, 35)",
        )
        syms = read_dynsym_sizes(so_path)
        self.assertEqual(syms.get("__wine_unix_call_funcs"), 22 * 8)
        self.assertEqual(syms.get("__wine_unix_call_wow64_funcs"), 22 * 8)

        class _SchanCredentials(ctypes.Structure):
            _fields_ = [
                ("credential_use", ctypes.c_uint32),
                ("enabled_protocols", ctypes.c_uint32),
                ("credentials", ctypes.c_uint64),
            ]

        class _SessionParams(ctypes.Structure):
            _fields_ = [("session", ctypes.c_uint64)]

        class _AllocCertCredsParams(ctypes.Structure):
            _fields_ = [
                ("c", ctypes.POINTER(_SchanCredentials)),
                ("cert_encoding", ctypes.c_uint32),
                ("cert_size", ctypes.c_uint32),
                ("cert_blob", ctypes.c_void_p),
                ("key_size", ctypes.c_uint32),
                ("key_blob", ctypes.c_void_p),
            ]

        class _CreateSessionParams(ctypes.Structure):
            _fields_ = [
                ("cred", ctypes.POINTER(_SchanCredentials)),
                ("session", ctypes.POINTER(ctypes.c_uint64)),
            ]

        class _FreeCertCredsParams(ctypes.Structure):
            _fields_ = [("c", ctypes.POINTER(_SchanCredentials))]

        class _AppProtocol(ctypes.Structure):
            _fields_ = [
                ("ProtoNegoStatus", ctypes.c_uint32),
                ("ProtoNegoExt", ctypes.c_uint32),
                ("ProtocolIdSize", ctypes.c_uint8),
                ("ProtocolId", ctypes.c_uint8 * 255),
            ]

        class _GetAppProtocolParams(ctypes.Structure):
            _fields_ = [
                ("session", ctypes.c_uint64),
                ("protocol", ctypes.POINTER(_AppProtocol)),
            ]

        class _ConnectionInfo(ctypes.Structure):
            _fields_ = [
                ("dwProtocol", ctypes.c_uint32),
                ("aiCipher", ctypes.c_uint32),
                ("dwCipherStrength", ctypes.c_uint32),
                ("aiHash", ctypes.c_uint32),
                ("dwHashStrength", ctypes.c_uint32),
                ("aiExch", ctypes.c_uint32),
                ("dwExchStrength", ctypes.c_uint32),
            ]

        class _GetConnectionInfoParams(ctypes.Structure):
            _fields_ = [
                ("session", ctypes.c_uint64),
                ("info", ctypes.POINTER(_ConnectionInfo)),
            ]

        class _CipherInfo(ctypes.Structure):
            _fields_ = [
                ("dwVersion", ctypes.c_uint32),
                ("dwProtocol", ctypes.c_uint32),
                ("dwCipherSuite", ctypes.c_uint32),
                ("dwBaseCipherSuite", ctypes.c_uint32),
                ("szCipherSuite", ctypes.c_uint16 * 64),
                ("szCipher", ctypes.c_uint16 * 64),
                ("dwCipherLen", ctypes.c_uint32),
                ("dwCipherBlockLen", ctypes.c_uint32),
                ("szHash", ctypes.c_uint16 * 64),
                ("dwHashLen", ctypes.c_uint32),
                ("szExchange", ctypes.c_uint16 * 64),
                ("dwMinExchangeLen", ctypes.c_uint32),
                ("dwMaxExchangeLen", ctypes.c_uint32),
                ("szCertificate", ctypes.c_uint16 * 64),
                ("dwKeyType", ctypes.c_uint32),
            ]

        class _GetCipherInfoParams(ctypes.Structure):
            _fields_ = [
                ("session", ctypes.c_uint64),
                ("info", ctypes.POINTER(_CipherInfo)),
            ]

        class _GetPeerCertParams(ctypes.Structure):
            _fields_ = [
                ("session", ctypes.c_uint64),
                ("buffer", ctypes.c_void_p),
                ("bufsize", ctypes.POINTER(ctypes.c_uint32)),
                ("retcount", ctypes.POINTER(ctypes.c_uint32)),
            ]

        class _GetChannelBindingParams(ctypes.Structure):
            _fields_ = [
                ("session", ctypes.c_uint64),
                ("buffer", ctypes.c_void_p),
                ("bufsize", ctypes.POINTER(ctypes.c_uint32)),
            ]

        class _SecBuffer(ctypes.Structure):
            _fields_ = [
                ("cbBuffer", ctypes.c_uint32),
                ("BufferType", ctypes.c_uint32),
                ("pvBuffer", ctypes.c_void_p),
            ]

        class _SecBufferDesc(ctypes.Structure):
            _fields_ = [
                ("ulVersion", ctypes.c_uint32),
                ("cBuffers", ctypes.c_uint32),
                ("pBuffers", ctypes.POINTER(_SecBuffer)),
            ]

        class _HandshakeParams(ctypes.Structure):
            _fields_ = [
                ("session", ctypes.c_uint64),
                ("input", ctypes.POINTER(_SecBufferDesc)),
                ("input_size", ctypes.c_uint32),
                ("output", ctypes.POINTER(_SecBufferDesc)),
                ("input_offset", ctypes.POINTER(ctypes.c_uint32)),
                ("output_buffer_idx", ctypes.POINTER(ctypes.c_int32)),
                ("output_offset", ctypes.POINTER(ctypes.c_uint32)),
                ("control_token", ctypes.c_uint32),
                ("alert_type", ctypes.c_uint32),
                ("alert_number", ctypes.c_uint32),
            ]

        class _RecvParams(ctypes.Structure):
            _fields_ = [
                ("session", ctypes.c_uint64),
                ("input", ctypes.POINTER(_SecBufferDesc)),
                ("input_size", ctypes.c_uint32),
                ("buffer", ctypes.c_void_p),
                ("length", ctypes.POINTER(ctypes.c_uint32)),
            ]

        class _SendParams(ctypes.Structure):
            _fields_ = [
                ("session", ctypes.c_uint64),
                ("output", ctypes.POINTER(_SecBufferDesc)),
                ("buffer", ctypes.c_void_p),
                ("length", ctypes.c_uint32),
                ("output_buffer_idx", ctypes.POINTER(ctypes.c_int32)),
                ("output_offset", ctypes.POINTER(ctypes.c_uint32)),
            ]

        class _SetAppProtocolsParams(ctypes.Structure):
            _fields_ = [
                ("session", ctypes.c_uint64),
                ("buffer", ctypes.c_void_p),
                ("buflen", ctypes.c_uint32),
            ]

        class _SetDtlsMtuParams(ctypes.Structure):
            _fields_ = [("session", ctypes.c_uint64), ("mtu", ctypes.c_uint32)]

        class _SetSessionTargetParams(ctypes.Structure):
            _fields_ = [("session", ctypes.c_uint64), ("target", ctypes.c_char_p)]

        class _SetDtlsTimeoutsParams(ctypes.Structure):
            _fields_ = [
                ("session", ctypes.c_uint64),
                ("retrans_timeout", ctypes.c_uint32),
                ("total_timeout", ctypes.c_uint32),
            ]

        self.assertEqual(ctypes.sizeof(_SchanCredentials), 16)
        self.assertEqual(ctypes.sizeof(_AppProtocol), 264)
        self.assertEqual(ctypes.sizeof(_ConnectionInfo), 28)
        self.assertEqual(ctypes.sizeof(_CipherInfo), 680)
        self.assertEqual(ctypes.sizeof(_HandshakeParams), 72)
        self.assertEqual(ctypes.sizeof(_RecvParams), 40)
        self.assertEqual(ctypes.sizeof(_SendParams), 48)
        self.assertEqual(ctypes.sizeof(_SetAppProtocolsParams), 24)
        self.assertEqual(ctypes.sizeof(_SetDtlsTimeoutsParams), 16)

        lib = ctypes.CDLL(str(so_path))
        funcs = load_entry_table(lib, "__wine_unix_call_funcs", 22)
        wow = load_entry_table(lib, "__wine_unix_call_wow64_funcs", 22)

        old_prio = os.environ.get("GNUTLS_SYSTEM_PRIORITY_FILE")
        try:
            # Before attach, enabled_protocols is 0 and param calls fail cleanly.
            self.assertEqual(funcs[9](None), 0)

            # Lazy dlopen("libgnutls.so.30") via process_attach (idempotent).
            self.assertEqual(funcs[0](None), 0)
            self.assertEqual(funcs[0](None), 0)

            # Null safety on all parameter-taking slots (x64 and WoW64).
            param_slots = (2, 3, 4, 5, 6, 7, 8, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21)
            for idx in param_slots:
                self.assertEqual(funcs[idx](None), 0xC000_000D, f"x64 slot {idx} null args")
                self.assertEqual(wow[idx](None), 0xC000_000D, f"wow64 slot {idx} null args")

            enabled = funcs[9](None)
            self.assertTrue(enabled & 0x0800, f"TLS 1.2 client missing from enabled=0x{enabled:x}")
            self.assertTrue(enabled & 0x0400, f"TLS 1.2 server missing from enabled=0x{enabled:x}")

            # Allocate client credentials (no client cert).
            cred = _SchanCredentials(0x2, 0x0800 | 0x2000, 0)  # SECPKG_CRED_OUTBOUND, TLS1.2 | TLS1.3
            self.assertEqual(
                funcs[2](ctypes.byref(_AllocCertCredsParams(ctypes.pointer(cred), 0, 0, None, 0, None))),
                0,
            )
            self.assertNotEqual(cred.credentials, 0)

            try:
                sess = ctypes.c_uint64(0)
                self.assertEqual(
                    funcs[3](ctypes.byref(_CreateSessionParams(ctypes.pointer(cred), ctypes.pointer(sess)))),
                    0,
                )
                self.assertNotEqual(sess.value, 0)

                try:
                    # Max message size and cipher block size queries.
                    max_msg = funcs[11](ctypes.byref(_SessionParams(sess.value)))
                    self.assertGreater(max_msg, 0)
                    blk_sz = funcs[12](ctypes.byref(_SessionParams(sess.value)))
                    self.assertGreaterEqual(blk_sz, 1)
                    self.assertEqual(funcs[10](ctypes.byref(_SessionParams(sess.value))), 0)

                    # SNI target.
                    self.assertEqual(
                        funcs[20](ctypes.byref(_SetSessionTargetParams(sess.value, b"example.com"))),
                        0,
                    )

                    # ALPN: truncated -> STATUS_INVALID_PARAMETER, unsupported ext -> STATUS_NOT_SUPPORTED.
                    bad_alpn = ctypes.create_string_buffer(b"\x01\x02", 2)
                    self.assertEqual(
                        funcs[18](ctypes.byref(_SetAppProtocolsParams(sess.value, ctypes.cast(bad_alpn, ctypes.c_void_p), 2))),
                        0xC000_000D,
                    )
                    npn_alpn = ctypes.create_string_buffer(
                        (8).to_bytes(4, "little") + (1).to_bytes(4, "little") + (2).to_bytes(2, "little") + b"\x01a",
                        12,
                    )
                    self.assertEqual(
                        funcs[18](ctypes.byref(_SetAppProtocolsParams(sess.value, ctypes.cast(npn_alpn, ctypes.c_void_p), 12))),
                        0xC000_00BB,
                    )
                    proto_list = b"\x02h2"
                    alpn_wire = (
                        (6 + len(proto_list)).to_bytes(4, "little")
                        + (2).to_bytes(4, "little")  # SecApplicationProtocolNegotiationExt_ALPN
                        + len(proto_list).to_bytes(2, "little")
                        + proto_list
                    )
                    alpn_buf = ctypes.create_string_buffer(alpn_wire, len(alpn_wire))
                    self.assertEqual(
                        funcs[18](ctypes.byref(_SetAppProtocolsParams(sess.value, ctypes.cast(alpn_buf, ctypes.c_void_p), len(alpn_wire)))),
                        0,
                    )

                    # Pre-handshake ALPN query returns zeroed status with SEC_E_OK.
                    app_proto = _AppProtocol()
                    app_proto.ProtoNegoStatus = 99
                    self.assertEqual(
                        funcs[6](ctypes.byref(_GetAppProtocolParams(sess.value, ctypes.pointer(app_proto)))),
                        0,
                    )
                    self.assertEqual(app_proto.ProtoNegoStatus, 0)
                    self.assertEqual(app_proto.ProtocolIdSize, 0)

                    # Connection info & cipher info queries.
                    conn_info = _ConnectionInfo()
                    self.assertEqual(
                        funcs[8](ctypes.byref(_GetConnectionInfoParams(sess.value, ctypes.pointer(conn_info)))),
                        0,
                    )
                    ciph_info = _CipherInfo()
                    ciph_info.dwVersion = 1
                    self.assertEqual(
                        funcs[7](ctypes.byref(_GetCipherInfoParams(sess.value, ctypes.pointer(ciph_info)))),
                        0,
                    )
                    self.assertEqual(ciph_info.dwVersion, 1)

                    # No peer cert before handshake -> SEC_E_INTERNAL_ERROR.
                    bsz = ctypes.c_uint32(0)
                    rcnt = ctypes.c_uint32(0)
                    self.assertEqual(
                        funcs[13](ctypes.byref(_GetPeerCertParams(sess.value, None, ctypes.pointer(bsz), ctypes.pointer(rcnt)))),
                        0x8009_0304,
                    )

                    # Handshake emits a TLS ClientHello containing SNI "example.com" and ALPN "h2".
                    out_raw = ctypes.create_string_buffer(4096)
                    out_sb = _SecBuffer(4096, 2, ctypes.cast(out_raw, ctypes.c_void_p))
                    out_desc = _SecBufferDesc(0, 1, ctypes.pointer(out_sb))
                    in_off = ctypes.c_uint32(0)
                    out_idx = ctypes.c_int32(-1)
                    out_off = ctypes.c_uint32(0)
                    hs_st = funcs[15](ctypes.byref(_HandshakeParams(
                        sess.value, None, 0, ctypes.pointer(out_desc),
                        ctypes.pointer(in_off), ctypes.pointer(out_idx), ctypes.pointer(out_off),
                        0, 0, 0,
                    )))
                    self.assertEqual(hs_st, 0x0009_0312)  # SEC_I_CONTINUE_NEEDED
                    self.assertEqual(out_idx.value, 0)
                    self.assertGreater(out_off.value, 40)
                    hello = out_raw.raw[:out_off.value]
                    self.assertEqual(hello[0:2], b"\x16\x03")
                    self.assertIn(b"example.com", hello)
                    self.assertIn(b"\x02h2", hello)

                    # Alert control token writes a TLS alert record.
                    alert_raw = ctypes.create_string_buffer(512)
                    alert_sb = _SecBuffer(512, 2, ctypes.cast(alert_raw, ctypes.c_void_p))
                    alert_desc = _SecBufferDesc(0, 1, ctypes.pointer(alert_sb))
                    out_idx_a = ctypes.c_int32(-1)
                    out_off_a = ctypes.c_uint32(0)
                    al_st = funcs[15](ctypes.byref(_HandshakeParams(
                        sess.value, None, 0, ctypes.pointer(alert_desc),
                        ctypes.pointer(in_off), ctypes.pointer(out_idx_a), ctypes.pointer(out_off_a),
                        2, 1, 0,  # CONTROL_TOKEN_ALERT, TLS1_ALERT_WARNING, TLS1_ALERT_CLOSE_NOTIFY
                    )))
                    self.assertEqual(al_st, 0)
                    self.assertGreater(out_off_a.value, 0)

                    # Pre-handshake recv fails cleanly with SEC_E_INTERNAL_ERROR.
                    rx_buf = ctypes.create_string_buffer(64)
                    rx_len = ctypes.c_uint32(64)
                    self.assertEqual(
                        funcs[16](ctypes.byref(_RecvParams(sess.value, None, 0, ctypes.cast(rx_buf, ctypes.c_void_p), ctypes.pointer(rx_len)))),
                        0x8009_0304,
                    )

                    # Full TLS 1.2 loopback handshake with ephemeral RSA-2048 cert/PRIVATEKEYBLOB.
                    with tempfile.TemporaryDirectory() as cert_tmp:
                        cert_der_path = Path(cert_tmp) / "cert.der"
                        key_der_path = Path(cert_tmp) / "key.der"
                        subprocess.run(
                            [
                                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                                "-keyout", str(Path(cert_tmp) / "key.pem"),
                                "-out", str(cert_der_path),
                                "-outform", "DER",
                                "-days", "1",
                                "-subj", "/CN=example.com",
                            ],
                            check=True,
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                        )
                        subprocess.run(
                            [
                                "openssl", "rsa", "-traditional",
                                "-in", str(Path(cert_tmp) / "key.pem"),
                                "-outform", "DER",
                                "-out", str(key_der_path),
                            ],
                            check=True,
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                        )

                        def _read_der_ints(data: bytes) -> list[int]:
                            def _read_len(buf: bytes, idx: int) -> tuple[int, int]:
                                first = buf[idx]
                                idx += 1
                                if first < 0x80:
                                    return first, idx
                                nbytes = first & 0x7F
                                return int.from_bytes(buf[idx:idx + nbytes], "big"), idx + nbytes

                            assert data[0] == 0x30
                            seq_len, pos = _read_len(data, 1)
                            end = pos + seq_len
                            vals: list[int] = []
                            while pos < end:
                                assert data[pos] == 0x02
                                ilen, pos = _read_len(data, pos + 1)
                                vals.append(int.from_bytes(data[pos:pos + ilen], "big"))
                                pos += ilen
                            return vals

                        _ver, mod_n, pub_e, priv_d, prime_p, prime_q, exp1, exp2, coeff = _read_der_ints(
                            key_der_path.read_bytes()
                        )
                        bitlen = 2048
                        full, half = bitlen // 8, bitlen // 16
                        key_blob = (
                            bytes([7, 2, 0, 0]) + (0x0000_A400).to_bytes(4, "little")  # BLOBHEADER
                            + b"RSA2" + bitlen.to_bytes(4, "little") + pub_e.to_bytes(4, "little")  # RSAPUBKEY
                            + mod_n.to_bytes(full, "little")
                            + prime_p.to_bytes(half, "little")
                            + prime_q.to_bytes(half, "little")
                            + exp1.to_bytes(half, "little")
                            + exp2.to_bytes(half, "little")
                            + coeff.to_bytes(half, "little")
                            + priv_d.to_bytes(full, "little")
                        )
                        cert_der = cert_der_path.read_bytes()
                        cert_buf = ctypes.create_string_buffer(cert_der, len(cert_der))
                        key_buf = ctypes.create_string_buffer(key_blob, len(key_blob))

                        srv_cred = _SchanCredentials(0x1, 0x0400, 0)  # SECPKG_CRED_INBOUND, TLS 1.2 server
                        cli_cred = _SchanCredentials(0x2, 0x0800, 0)  # SECPKG_CRED_OUTBOUND, TLS 1.2 client
                        self.assertEqual(
                            funcs[2](ctypes.byref(_AllocCertCredsParams(
                                ctypes.pointer(srv_cred), 1, len(cert_der),
                                ctypes.cast(cert_buf, ctypes.c_void_p),
                                len(key_blob), ctypes.cast(key_buf, ctypes.c_void_p),
                            ))),
                            0,
                        )
                        self.assertEqual(
                            funcs[2](ctypes.byref(_AllocCertCredsParams(
                                ctypes.pointer(cli_cred), 0, 0, None, 0, None,
                            ))),
                            0,
                        )
                        try:
                            srv_s = ctypes.c_uint64(0)
                            cli_s = ctypes.c_uint64(0)
                            self.assertEqual(funcs[3](ctypes.byref(_CreateSessionParams(ctypes.pointer(srv_cred), ctypes.pointer(srv_s)))), 0)
                            self.assertEqual(funcs[3](ctypes.byref(_CreateSessionParams(ctypes.pointer(cli_cred), ctypes.pointer(cli_s)))), 0)
                            try:
                                self.assertEqual(funcs[20](ctypes.byref(_SetSessionTargetParams(cli_s.value, b"example.com"))), 0)
                                self.assertEqual(funcs[18](ctypes.byref(_SetAppProtocolsParams(srv_s.value, ctypes.cast(alpn_buf, ctypes.c_void_p), len(alpn_wire)))), 0)
                                self.assertEqual(funcs[18](ctypes.byref(_SetAppProtocolsParams(cli_s.value, ctypes.cast(alpn_buf, ctypes.c_void_p), len(alpn_wire)))), 0)

                                def _step_hs(s_handle: int, in_bytes: bytes) -> tuple[int, bytes, int]:
                                    in_raw = ctypes.create_string_buffer(in_bytes, max(1, len(in_bytes)))
                                    in_sb = _SecBuffer(len(in_bytes), 2, ctypes.cast(in_raw, ctypes.c_void_p))
                                    in_desc = _SecBufferDesc(0, 1 if in_bytes else 0, ctypes.pointer(in_sb))
                                    o_raw = ctypes.create_string_buffer(16384)
                                    o_sb = _SecBuffer(16384, 2, ctypes.cast(o_raw, ctypes.c_void_p))
                                    o_desc = _SecBufferDesc(0, 1, ctypes.pointer(o_sb))
                                    i_off = ctypes.c_uint32(0)
                                    o_idx = ctypes.c_int32(-1)
                                    o_off = ctypes.c_uint32(0)
                                    st = funcs[15](ctypes.byref(_HandshakeParams(
                                        s_handle, ctypes.pointer(in_desc) if in_bytes else None, len(in_bytes),
                                        ctypes.pointer(o_desc), ctypes.pointer(i_off),
                                        ctypes.pointer(o_idx), ctypes.pointer(o_off), 0, 0, 0,
                                    )))
                                    return st, o_raw.raw[:o_off.value], i_off.value

                                cli_done = srv_done = False
                                c2s = b""
                                s2c = b""
                                for _ in range(12):
                                    if not cli_done:
                                        st_c, out_c, used_c = _step_hs(cli_s.value, s2c)
                                        self.assertIn(st_c, (0, 0x0009_0312))
                                        s2c = s2c[used_c:]
                                        c2s += out_c
                                        cli_done = (st_c == 0)
                                    if not srv_done:
                                        st_s, out_s, used_s = _step_hs(srv_s.value, c2s)
                                        self.assertIn(st_s, (0, 0x0009_0312))
                                        c2s = c2s[used_s:]
                                        s2c += out_s
                                        srv_done = (st_s == 0)
                                    if cli_done and srv_done:
                                        break
                                self.assertTrue(cli_done and srv_done, "TLS 1.2 loopback handshake did not finish")

                                # ALPN negotiated to "h2".
                                nego = _AppProtocol()
                                self.assertEqual(funcs[6](ctypes.byref(_GetAppProtocolParams(cli_s.value, ctypes.pointer(nego)))), 0)
                                self.assertEqual(nego.ProtoNegoStatus, 1)
                                self.assertEqual(nego.ProtoNegoExt, 2)
                                self.assertEqual(bytes(nego.ProtocolId[:nego.ProtocolIdSize]), b"h2")

                                # Connection info, cipher info, and key signature algorithm.
                                ci = _ConnectionInfo()
                                self.assertEqual(funcs[8](ctypes.byref(_GetConnectionInfoParams(cli_s.value, ctypes.pointer(ci)))), 0)
                                self.assertEqual(ci.dwProtocol, 0x0800)  # SP_PROT_TLS1_2_CLIENT
                                self.assertGreater(ci.dwCipherStrength, 0)
                                cpi = _CipherInfo()
                                self.assertEqual(funcs[7](ctypes.byref(_GetCipherInfoParams(cli_s.value, ctypes.pointer(cpi)))), 0)
                                self.assertEqual(cpi.dwProtocol, 0x303)
                                suite = bytes(cpi.szCipherSuite).decode("utf-16le").split("\x00", 1)[0]
                                self.assertTrue(suite.startswith("TLS_"), f"unexpected cipher suite: {suite!r}")
                                self.assertEqual(funcs[10](ctypes.byref(_SessionParams(cli_s.value))), 0x2400)  # CALG_RSA_SIGN

                                # Peer certificate chain export (probe + fill).
                                p_sz = ctypes.c_uint32(0)
                                p_cnt = ctypes.c_uint32(0)
                                self.assertEqual(
                                    funcs[13](ctypes.byref(_GetPeerCertParams(cli_s.value, None, ctypes.pointer(p_sz), ctypes.pointer(p_cnt)))),
                                    0x8009_0321,  # SEC_E_BUFFER_TOO_SMALL
                                )
                                self.assertEqual(p_sz.value, 4 + len(cert_der))
                                p_buf = ctypes.create_string_buffer(p_sz.value)
                                self.assertEqual(
                                    funcs[13](ctypes.byref(_GetPeerCertParams(cli_s.value, ctypes.cast(p_buf, ctypes.c_void_p), ctypes.pointer(p_sz), ctypes.pointer(p_cnt)))),
                                    0,
                                )
                                self.assertEqual(p_cnt.value, 1)
                                self.assertEqual(int.from_bytes(p_buf.raw[0:4], "little"), len(cert_der))
                                self.assertEqual(p_buf.raw[4:], cert_der)

                                # Unique channel binding (tls-unique, probe + fill).
                                cb_sz = ctypes.c_uint32(0)
                                self.assertEqual(
                                    funcs[14](ctypes.byref(_GetChannelBindingParams(cli_s.value, None, ctypes.pointer(cb_sz)))),
                                    0x8009_0321,
                                )
                                self.assertGreater(cb_sz.value, 0)
                                cb_buf = ctypes.create_string_buffer(cb_sz.value)
                                self.assertEqual(
                                    funcs[14](ctypes.byref(_GetChannelBindingParams(cli_s.value, ctypes.cast(cb_buf, ctypes.c_void_p), ctypes.pointer(cb_sz)))),
                                    0,
                                )

                                # Encrypted record send -> recv round-trip.
                                payload = b"hello schannel over rust gnutls"
                                tx_in = ctypes.create_string_buffer(payload, len(payload))
                                tx_raw = ctypes.create_string_buffer(4096)
                                tx_sb = _SecBuffer(4096, 2, ctypes.cast(tx_raw, ctypes.c_void_p))
                                tx_desc = _SecBufferDesc(0, 1, ctypes.pointer(tx_sb))
                                tx_idx = ctypes.c_int32(-1)
                                tx_off = ctypes.c_uint32(0)
                                self.assertEqual(
                                    funcs[17](ctypes.byref(_SendParams(
                                        cli_s.value, ctypes.pointer(tx_desc),
                                        ctypes.cast(tx_in, ctypes.c_void_p), len(payload),
                                        ctypes.pointer(tx_idx), ctypes.pointer(tx_off),
                                    ))),
                                    0,
                                )
                                self.assertGreater(tx_off.value, len(payload))

                                rec_bytes = tx_raw.raw[:tx_off.value]
                                r_in = ctypes.create_string_buffer(rec_bytes, len(rec_bytes))
                                r_sb = _SecBuffer(len(rec_bytes), 2, ctypes.cast(r_in, ctypes.c_void_p))
                                r_desc = _SecBufferDesc(0, 1, ctypes.pointer(r_sb))
                                rx_out = ctypes.create_string_buffer(128)
                                rx_out_len = ctypes.c_uint32(128)
                                self.assertEqual(
                                    funcs[16](ctypes.byref(_RecvParams(
                                        srv_s.value, ctypes.pointer(r_desc), len(rec_bytes),
                                        ctypes.cast(rx_out, ctypes.c_void_p), ctypes.pointer(rx_out_len),
                                    ))),
                                    0,
                                )
                                self.assertEqual(rx_out.raw[:rx_out_len.value], payload)
                            finally:
                                self.assertEqual(funcs[4](ctypes.byref(_SessionParams(cli_s.value))), 0)
                                self.assertEqual(funcs[4](ctypes.byref(_SessionParams(srv_s.value))), 0)
                        finally:
                            self.assertEqual(funcs[5](ctypes.byref(_FreeCertCredsParams(ctypes.pointer(cli_cred)))), 0)
                            self.assertEqual(funcs[5](ctypes.byref(_FreeCertCredsParams(ctypes.pointer(srv_cred)))), 0)

                    # DTLS MTU/timeouts calls succeed cleanly on a DTLS session.
                    dtls_cred = _SchanCredentials(0x2, 0x0008_0000, 0)  # DTLS 1.2 client
                    if funcs[2](ctypes.byref(_AllocCertCredsParams(ctypes.pointer(dtls_cred), 0, 0, None, 0, None))) == 0:
                        try:
                            dtls_sess = ctypes.c_uint64(0)
                            if funcs[3](ctypes.byref(_CreateSessionParams(ctypes.pointer(dtls_cred), ctypes.pointer(dtls_sess)))) == 0:
                                try:
                                    self.assertEqual(funcs[19](ctypes.byref(_SetDtlsMtuParams(dtls_sess.value, 1200))), 0)
                                    self.assertEqual(funcs[21](ctypes.byref(_SetDtlsTimeoutsParams(dtls_sess.value, 100, 1000))), 0)
                                finally:
                                    self.assertEqual(funcs[4](ctypes.byref(_SessionParams(dtls_sess.value))), 0)
                        finally:
                            self.assertEqual(funcs[5](ctypes.byref(_FreeCertCredsParams(ctypes.pointer(dtls_cred)))), 0)

                    # Invalid RSA key blob returns STATUS_INTERNAL_ERROR without mutating caller buffer.
                    bad_cert = ctypes.create_string_buffer(b"\x30\x00", 2)
                    bad_key = ctypes.create_string_buffer(b"\x00" * 4, 4)
                    bad_cred = _SchanCredentials(0x1, 0x0400, 0)
                    self.assertEqual(
                        funcs[2](ctypes.byref(_AllocCertCredsParams(
                            ctypes.pointer(bad_cred), 1, 2, ctypes.cast(bad_cert, ctypes.c_void_p),
                            4, ctypes.cast(bad_key, ctypes.c_void_p),
                        ))),
                        0xC000_00E5,
                    )

                    # WoW64 thunk parity with real 32-bit pointers via MAP_32BIT.
                    libc = ctypes.CDLL("libc.so.6")
                    libc.mmap.restype = ctypes.c_void_p
                    libc.mmap.argtypes = [
                        ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int,
                        ctypes.c_int, ctypes.c_int, ctypes.c_long,
                    ]
                    libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
                    arena = libc.mmap(None, 65536, 3, 0x62, -1, 0)
                    if arena and arena != ctypes.c_void_p(-1).value and arena + 65536 <= 0x1_0000_0000:
                        try:
                            class _Wow64AllocCred(ctypes.Structure):
                                _fields_ = [
                                    ("c", ctypes.c_uint32),
                                    ("cert_encoding", ctypes.c_uint32),
                                    ("cert_size", ctypes.c_uint32),
                                    ("cert_blob", ctypes.c_uint32),
                                    ("key_size", ctypes.c_uint32),
                                    ("key_blob", ctypes.c_uint32),
                                ]

                            class _Wow64CreateSess(ctypes.Structure):
                                _fields_ = [("cred", ctypes.c_uint32), ("session", ctypes.c_uint32)]

                            class _Wow64FreeCred(ctypes.Structure):
                                _fields_ = [("c", ctypes.c_uint32)]

                            class _Wow64SecBuffer32(ctypes.Structure):
                                _fields_ = [
                                    ("cbBuffer", ctypes.c_uint32),
                                    ("BufferType", ctypes.c_uint32),
                                    ("pvBuffer", ctypes.c_uint32),
                                ]

                            class _Wow64SecBufferDesc32(ctypes.Structure):
                                _fields_ = [
                                    ("ulVersion", ctypes.c_uint32),
                                    ("cBuffers", ctypes.c_uint32),
                                    ("pBuffers", ctypes.c_uint32),
                                ]

                            class _Wow64Handshake32(ctypes.Structure):
                                _fields_ = [
                                    ("session", ctypes.c_uint64),
                                    ("input", ctypes.c_uint32),
                                    ("input_size", ctypes.c_uint32),
                                    ("output", ctypes.c_uint32),
                                    ("input_offset", ctypes.c_uint32),
                                    ("output_buffer_idx", ctypes.c_uint32),
                                    ("output_offset", ctypes.c_uint32),
                                    ("control_token", ctypes.c_uint32),
                                    ("alert_type", ctypes.c_uint32),
                                    ("alert_number", ctypes.c_uint32),
                                ]

                            w_cred_addr = arena
                            w_sess_addr = arena + 32
                            w_sb_addr = arena + 64
                            w_desc_addr = arena + 96
                            w_in_off_addr = arena + 128
                            w_out_idx_addr = arena + 132
                            w_out_off_addr = arena + 136
                            w_out_buf_addr = arena + 256

                            wc = _SchanCredentials.from_address(w_cred_addr)
                            wc.credential_use = 0x2
                            wc.enabled_protocols = 0x0800
                            wc.credentials = 0

                            self.assertEqual(wow[2](ctypes.byref(_Wow64AllocCred(w_cred_addr, 0, 0, 0, 0, 0))), 0)
                            self.assertNotEqual(wc.credentials, 0)
                            self.assertEqual(wow[3](ctypes.byref(_Wow64CreateSess(w_cred_addr, w_sess_addr))), 0)
                            w_sess = ctypes.c_uint64.from_address(w_sess_addr).value
                            self.assertNotEqual(w_sess, 0)

                            wsb = _Wow64SecBuffer32.from_address(w_sb_addr)
                            wsb.cbBuffer = 4096
                            wsb.BufferType = 2
                            wsb.pvBuffer = w_out_buf_addr
                            wdesc = _Wow64SecBufferDesc32.from_address(w_desc_addr)
                            wdesc.ulVersion = 0
                            wdesc.cBuffers = 1
                            wdesc.pBuffers = w_sb_addr

                            self.assertEqual(
                                wow[15](ctypes.byref(_Wow64Handshake32(
                                    w_sess, 0, 0, w_desc_addr, w_in_off_addr,
                                    w_out_idx_addr, w_out_off_addr, 0, 0, 0,
                                ))),
                                0x0009_0312,
                            )
                            self.assertGreater(ctypes.c_uint32.from_address(w_out_off_addr).value, 40)
                            self.assertEqual(ctypes.string_at(w_out_buf_addr, 2), b"\x16\x03")

                            self.assertEqual(wow[4](ctypes.byref(_SessionParams(w_sess))), 0)
                            self.assertEqual(wow[5](ctypes.byref(_Wow64FreeCred(w_cred_addr))), 0)
                        finally:
                            libc.munmap(arena, 65536)
                finally:
                    self.assertEqual(funcs[4](ctypes.byref(_SessionParams(sess.value))), 0)
            finally:
                self.assertEqual(funcs[5](ctypes.byref(_FreeCertCredsParams(ctypes.pointer(cred)))), 0)
        finally:
            self.assertEqual(funcs[1](None), 0)
            self.assertEqual(funcs[1](None), 0)
            if old_prio is None:
                os.environ.pop("GNUTLS_SYSTEM_PRIORITY_FILE", None)
            else:
                os.environ["GNUTLS_SYSTEM_PRIORITY_FILE"] = old_prio

    def test_bcrypt_live_unixlib_and_optional_libs(self) -> None:
        self.assertIn("bcrypt", self.built, "target 'bcrypt' not registered in build-rust-unix.py")
        so_path = self.built["bcrypt"]
        self.assertTrue(is_elf64_dyn(so_path), f"{so_path} is not ELF64 ET_DYN")
        self.assertEqual(read_elf_needed(so_path), {"libc.so.6"})
        max_ver = read_max_glibc_version(so_path)
        self.assertTrue(
            max_ver is None or max_ver <= (2, 35),
            f"bcrypt.so requires GLIBC_{max_ver}, exceeding (2, 35)",
        )
        syms = read_dynsym_sizes(so_path)
        self.assertEqual(syms.get("__wine_unix_call_funcs"), 18 * 8)
        self.assertEqual(syms.get("__wine_unix_call_wow64_funcs"), 18 * 8)

        class _CriticalSection64(ctypes.Structure):
            _fields_ = [
                ("debug_info", ctypes.c_void_p),
                ("lock_count", ctypes.c_int32),
                ("recursion_count", ctypes.c_int32),
                ("owning_thread", ctypes.c_void_p),
                ("lock_semaphore", ctypes.c_void_p),
                ("spin_count", ctypes.c_size_t),
            ]

        class _DssSeed(ctypes.Structure):
            _fields_ = [("counter", ctypes.c_uint32), ("seed", ctypes.c_ubyte * 20)]

        class _KeySymmetric(ctypes.Structure):
            _fields_ = [
                ("mode", ctypes.c_uint32),
                ("block_size", ctypes.c_uint32),
                ("vector", ctypes.c_void_p),
                ("vector_len", ctypes.c_uint32),
                ("secret", ctypes.c_void_p),
                ("secret_len", ctypes.c_uint32),
                ("cs", _CriticalSection64),
            ]

        class _KeyAsymmetric(ctypes.Structure):
            _fields_ = [
                ("bitlen", ctypes.c_uint32),
                ("curve_id", ctypes.c_uint32),
                ("flags", ctypes.c_uint32),
                ("dss_seed", _DssSeed),
            ]

        class _KeyUnion(ctypes.Union):
            _fields_ = [("s", _KeySymmetric), ("a", _KeyAsymmetric)]

        class _Key(ctypes.Structure):
            _fields_ = [
                ("magic", ctypes.c_uint32),
                ("alg_id", ctypes.c_uint32),
                ("private", ctypes.c_uint64 * 3),
                ("u", _KeyUnion),
            ]

        class _SetAuthParams(ctypes.Structure):
            _fields_ = [
                ("key", ctypes.POINTER(_Key)),
                ("auth_data", ctypes.c_void_p),
                ("len", ctypes.c_uint32),
            ]

        class _CryptParams(ctypes.Structure):
            _fields_ = [
                ("key", ctypes.POINTER(_Key)),
                ("input", ctypes.c_void_p),
                ("input_len", ctypes.c_uint32),
                ("output", ctypes.c_void_p),
                ("output_len", ctypes.c_uint32),
            ]

        class _GetTagParams(ctypes.Structure):
            _fields_ = [
                ("key", ctypes.POINTER(_Key)),
                ("tag", ctypes.c_void_p),
                ("len", ctypes.c_uint32),
            ]

        class _AsymSignParams(ctypes.Structure):
            _fields_ = [
                ("key", ctypes.POINTER(_Key)),
                ("padding", ctypes.c_void_p),
                ("input", ctypes.c_void_p),
                ("input_len", ctypes.c_uint32),
                ("output", ctypes.c_void_p),
                ("output_len", ctypes.c_uint32),
                ("ret_len", ctypes.POINTER(ctypes.c_uint32)),
                ("flags", ctypes.c_uint32),
            ]

        class _AsymVerifyParams(ctypes.Structure):
            _fields_ = [
                ("key", ctypes.POINTER(_Key)),
                ("padding", ctypes.c_void_p),
                ("hash", ctypes.c_void_p),
                ("hash_len", ctypes.c_uint32),
                ("signature", ctypes.c_void_p),
                ("signature_len", ctypes.c_uint32),
                ("flags", ctypes.c_uint32),
            ]

        class _AsymDeriveParams(ctypes.Structure):
            _fields_ = [
                ("privkey", ctypes.POINTER(_Key)),
                ("pubkey", ctypes.POINTER(_Key)),
                ("output", ctypes.c_void_p),
                ("output_len", ctypes.c_uint32),
                ("ret_len", ctypes.POINTER(ctypes.c_uint32)),
            ]

        class _Pkcs1Pad(ctypes.Structure):
            _fields_ = [("pszAlgId", ctypes.c_void_p)]

        self.assertEqual(ctypes.sizeof(_Key), 112)
        self.assertEqual(ctypes.sizeof(_CryptParams), 40)

        lib = ctypes.CDLL(str(so_path))
        funcs = load_entry_table(lib, "__wine_unix_call_funcs", 18)
        wow = load_entry_table(lib, "__wine_unix_call_wow64_funcs", 18)
        self.assertEqual(funcs[0](None), 0)
        try:
            # 1. AES-128-GCM NIST SP 800-38D Test Case 4 (key/iv/pt/aad/ct/tag)
            key_b = bytes.fromhex("feffe9928665731c6d6a8f9467308308")
            iv_b = bytes.fromhex("cafebabefacedbaddecaf888")
            aad_b = bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
            pt_b = bytes.fromhex(
                "d9313225f88406e5a55909c5aff5269a"
                "86a7a9531534f7da2e4c303d8a318a72"
                "1c3c0c95956809532fcf0e2449a6b525"
                "b16aedf5aa0de657ba637b39"
            )
            exp_ct = bytes.fromhex(
                "42831ec2217774244b7221b784d0d49c"
                "e3aa212f2c02a4e035c17e2329aca12e"
                "21d514b25466931c7d8f6a5aac84aa05"
                "1ba30b396a0aac973d58e091"
            )
            exp_tag = bytes.fromhex("5bc94fbc3221a5db94fae95ae7121a47")

            kbuf = ctypes.create_string_buffer(key_b, len(key_b))
            vbuf = ctypes.create_string_buffer(iv_b, len(iv_b))
            abuf = ctypes.create_string_buffer(aad_b, len(aad_b))
            ibuf = ctypes.create_string_buffer(pt_b, len(pt_b))
            obuf = ctypes.create_string_buffer(len(pt_b))
            tbuf = ctypes.create_string_buffer(16)

            gcm_key = _Key(magic=0x4B455930, alg_id=1)  # ALG_ID_AES
            gcm_key.u.s.mode = 4  # CHAIN_MODE_GCM
            gcm_key.u.s.block_size = 16
            gcm_key.u.s.vector = ctypes.cast(vbuf, ctypes.c_void_p)
            gcm_key.u.s.vector_len = len(iv_b)
            gcm_key.u.s.secret = ctypes.cast(kbuf, ctypes.c_void_p)
            gcm_key.u.s.secret_len = len(key_b)

            self.assertEqual(
                funcs[3](ctypes.byref(_SetAuthParams(ctypes.pointer(gcm_key), ctypes.cast(abuf, ctypes.c_void_p), len(aad_b)))),
                0,
            )
            self.assertEqual(
                funcs[4](ctypes.byref(_CryptParams(ctypes.pointer(gcm_key), ctypes.cast(ibuf, ctypes.c_void_p), len(pt_b), ctypes.cast(obuf, ctypes.c_void_p), len(pt_b)))),
                0,
            )
            self.assertEqual(
                funcs[6](ctypes.byref(_GetTagParams(ctypes.pointer(gcm_key), ctypes.cast(tbuf, ctypes.c_void_p), 16))),
                0,
            )
            self.assertEqual(obuf.raw, exp_ct)
            self.assertEqual(tbuf.raw, exp_tag)

            # Decrypt in-place after vector_reset
            self.assertEqual(funcs[2](ctypes.byref(gcm_key)), 0)
            self.assertEqual(
                funcs[3](ctypes.byref(_SetAuthParams(ctypes.pointer(gcm_key), ctypes.cast(abuf, ctypes.c_void_p), len(aad_b)))),
                0,
            )
            self.assertEqual(
                funcs[5](ctypes.byref(_CryptParams(ctypes.pointer(gcm_key), ctypes.cast(obuf, ctypes.c_void_p), len(exp_ct), ctypes.cast(obuf, ctypes.c_void_p), len(exp_ct)))),
                0,
            )
            self.assertEqual(
                funcs[6](ctypes.byref(_GetTagParams(ctypes.pointer(gcm_key), ctypes.cast(tbuf, ctypes.c_void_p), 16))),
                0,
            )
            self.assertEqual(obuf.raw, pt_b)
            self.assertEqual(tbuf.raw, exp_tag)
            self.assertEqual(funcs[7](ctypes.byref(gcm_key)), 0)

            # 1b. AES-128-GCM partially overlapping input/output buffers
            ov_buf = ctypes.create_string_buffer(pt_b + b"\x00", len(pt_b) + 1)
            ov_in = ctypes.cast(ov_buf, ctypes.c_void_p).value
            ov_out = ov_in + 1
            self.assertEqual(
                funcs[3](ctypes.byref(_SetAuthParams(ctypes.pointer(gcm_key), ctypes.cast(abuf, ctypes.c_void_p), len(aad_b)))),
                0,
            )
            self.assertEqual(
                funcs[4](ctypes.byref(_CryptParams(ctypes.pointer(gcm_key), ov_in, len(pt_b), ov_out, len(pt_b)))),
                0,
            )
            self.assertEqual(
                funcs[6](ctypes.byref(_GetTagParams(ctypes.pointer(gcm_key), ctypes.cast(tbuf, ctypes.c_void_p), 16))),
                0,
            )
            self.assertEqual(ctypes.string_at(ov_out, len(pt_b)), exp_ct)
            self.assertEqual(tbuf.raw, exp_tag)
            self.assertEqual(funcs[7](ctypes.byref(gcm_key)), 0)

            # 1c. AES-128-CCM get_tag rejects len != 16 and rejects repeated sym_crypt call
            ccm_nonce = bytes.fromhex("00000003020100a0a1a2a3a4a5")
            ccm_aad = bytes.fromhex("0001020304050607")
            ccm_pt = b"CCM single-shot!"
            ccm_nbuf = ctypes.create_string_buffer(ccm_nonce, len(ccm_nonce))
            ccm_abuf = ctypes.create_string_buffer(ccm_aad, len(ccm_aad))
            ccm_pbuf = ctypes.create_string_buffer(ccm_pt, len(ccm_pt))
            ccm_cbuf = ctypes.create_string_buffer(len(ccm_pt))
            ccm_tbuf = ctypes.create_string_buffer(16)
            ccm_key = _Key(magic=0x4B455930, alg_id=1)  # ALG_ID_AES
            ccm_key.u.s.mode = 3  # CHAIN_MODE_CCM
            ccm_key.u.s.block_size = 16
            ccm_key.u.s.vector = ctypes.cast(ccm_nbuf, ctypes.c_void_p)
            ccm_key.u.s.vector_len = len(ccm_nonce)
            ccm_key.u.s.secret = ctypes.cast(kbuf, ctypes.c_void_p)
            ccm_key.u.s.secret_len = len(key_b)
            self.assertEqual(
                funcs[3](ctypes.byref(_SetAuthParams(ctypes.pointer(ccm_key), ctypes.cast(ccm_abuf, ctypes.c_void_p), len(ccm_aad)))),
                0,
            )
            self.assertEqual(
                funcs[4](ctypes.byref(_CryptParams(ctypes.pointer(ccm_key), ctypes.cast(ccm_pbuf, ctypes.c_void_p), len(ccm_pt), ctypes.cast(ccm_cbuf, ctypes.c_void_p), len(ccm_pt)))),
                0,
            )
            self.assertEqual(
                funcs[6](ctypes.byref(_GetTagParams(ctypes.pointer(ccm_key), ctypes.cast(ccm_tbuf, ctypes.c_void_p), 8))),
                0xC000_00BB,  # STATUS_NOT_SUPPORTED
            )
            self.assertEqual(
                funcs[6](ctypes.byref(_GetTagParams(ctypes.pointer(ccm_key), ctypes.cast(ccm_tbuf, ctypes.c_void_p), 16))),
                0,
            )
            self.assertEqual(
                funcs[4](ctypes.byref(_CryptParams(ctypes.pointer(ccm_key), ctypes.cast(ccm_pbuf, ctypes.c_void_p), len(ccm_pt), ctypes.cast(ccm_cbuf, ctypes.c_void_p), len(ccm_pt)))),
                0xC000_000D,  # STATUS_INVALID_PARAMETER
            )
            self.assertEqual(funcs[7](ctypes.byref(ccm_key)), 0)

            # 2. AES-128-CBC round-trip (NIST SP 800-38A F.2.1)
            cbc_k = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
            cbc_iv = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
            cbc_pt = bytes.fromhex(
                "6bc1bee22e409f96e93d7e117393172a"
                "ae2d8a571e03ac9c9eb76fac45af8e51"
            )
            cbc_exp = bytes.fromhex(
                "7649abac8119b246cee98e9b12e9197d"
                "5086cb9b507219ee95db113a917678b2"
            )
            ck_buf = ctypes.create_string_buffer(cbc_k, len(cbc_k))
            civ_buf = ctypes.create_string_buffer(cbc_iv, len(cbc_iv))
            cp_buf = ctypes.create_string_buffer(cbc_pt, len(cbc_pt))
            co_buf = ctypes.create_string_buffer(len(cbc_pt))
            cbc_key = _Key(magic=0x4B455930, alg_id=1)
            cbc_key.u.s.mode = 0  # CHAIN_MODE_CBC
            cbc_key.u.s.block_size = 16
            cbc_key.u.s.vector = ctypes.cast(civ_buf, ctypes.c_void_p)
            cbc_key.u.s.vector_len = 16
            cbc_key.u.s.secret = ctypes.cast(ck_buf, ctypes.c_void_p)
            cbc_key.u.s.secret_len = 16

            self.assertEqual(
                funcs[4](ctypes.byref(_CryptParams(ctypes.pointer(cbc_key), ctypes.cast(cp_buf, ctypes.c_void_p), 32, ctypes.cast(co_buf, ctypes.c_void_p), 32))),
                0,
            )
            self.assertEqual(co_buf.raw, cbc_exp)
            self.assertEqual(funcs[2](ctypes.byref(cbc_key)), 0)
            self.assertEqual(
                funcs[5](ctypes.byref(_CryptParams(ctypes.pointer(cbc_key), ctypes.cast(co_buf, ctypes.c_void_p), 32, ctypes.cast(co_buf, ctypes.c_void_p), 32))),
                0,
            )
            self.assertEqual(co_buf.raw, cbc_pt)
            self.assertEqual(funcs[2](ctypes.byref(cbc_key)), 0)
            unalign_in = ctypes.create_string_buffer(b"\x11" * 15, 15)
            unalign_out = ctypes.create_string_buffer(b"\xAA" * 16, 16)
            self.assertEqual(
                funcs[4](ctypes.byref(_CryptParams(ctypes.pointer(cbc_key), ctypes.cast(unalign_in, ctypes.c_void_p), 15, ctypes.cast(unalign_out, ctypes.c_void_p), 16))),
                0xC000_000D,
            )
            self.assertEqual(unalign_out.raw, b"\xAA" * 16)
            self.assertEqual(funcs[7](ctypes.byref(cbc_key)), 0)

            # 3. 3DES-CBC round-trip (ALG_ID_3DES = 0)
            des3_k = bytes.fromhex("0123456789abcdef23456789abcdef01456789abcdef0123")
            des3_iv = bytes.fromhex("1234567890abcdef")
            des3_pt = b"Now is the time for all "
            dk_buf = ctypes.create_string_buffer(des3_k, 24)
            div_buf = ctypes.create_string_buffer(des3_iv, 8)
            dp_buf = ctypes.create_string_buffer(des3_pt, 24)
            dc_buf = ctypes.create_string_buffer(24)
            dd_buf = ctypes.create_string_buffer(24)
            des3_key = _Key(magic=0x4B455930, alg_id=0)
            des3_key.u.s.mode = 0  # CHAIN_MODE_CBC
            des3_key.u.s.block_size = 8
            des3_key.u.s.vector = ctypes.cast(div_buf, ctypes.c_void_p)
            des3_key.u.s.vector_len = 8
            des3_key.u.s.secret = ctypes.cast(dk_buf, ctypes.c_void_p)
            des3_key.u.s.secret_len = 24

            self.assertEqual(
                funcs[4](ctypes.byref(_CryptParams(ctypes.pointer(des3_key), ctypes.cast(dp_buf, ctypes.c_void_p), 24, ctypes.cast(dc_buf, ctypes.c_void_p), 24))),
                0,
            )
            self.assertNotEqual(dc_buf.raw, des3_pt)
            self.assertEqual(funcs[2](ctypes.byref(des3_key)), 0)
            self.assertEqual(
                funcs[5](ctypes.byref(_CryptParams(ctypes.pointer(des3_key), ctypes.cast(dc_buf, ctypes.c_void_p), 24, ctypes.cast(dd_buf, ctypes.c_void_p), 24))),
                0,
            )
            self.assertEqual(dd_buf.raw, des3_pt)
            self.assertEqual(funcs[2](ctypes.byref(des3_key)), 0)
            des3_uin = ctypes.create_string_buffer(b"\x22" * 7, 7)
            des3_uout = ctypes.create_string_buffer(b"\x55" * 8, 8)
            self.assertEqual(
                funcs[4](ctypes.byref(_CryptParams(ctypes.pointer(des3_key), ctypes.cast(des3_uin, ctypes.c_void_p), 7, ctypes.cast(des3_uout, ctypes.c_void_p), 8))),
                0xC000_000D,
            )
            self.assertEqual(des3_uout.raw, b"\x55" * 8)
            self.assertEqual(funcs[7](ctypes.byref(des3_key)), 0)

            # 4. Lazy GnuTLS RSA sign/verify round-trip
            rsa_key = _Key(magic=0x4B455930, alg_id=10)  # ALG_ID_RSA
            rsa_key.u.a.bitlen = 2048
            gen_st = funcs[8](ctypes.byref(rsa_key))
            if gen_st == 0:
                try:
                    alg_w = "SHA256\0".encode("utf-16le")
                    alg_buf = ctypes.create_string_buffer(alg_w, len(alg_w))
                    pad = _Pkcs1Pad(ctypes.cast(alg_buf, ctypes.c_void_p))
                    digest = ctypes.create_string_buffer(b"\x11" * 32, 32)
                    sig = ctypes.create_string_buffer(256)
                    ret_len = ctypes.c_uint32(0)
                    self.assertEqual(
                        funcs[12](ctypes.byref(_AsymSignParams(
                            ctypes.pointer(rsa_key), ctypes.cast(ctypes.byref(pad), ctypes.c_void_p),
                            ctypes.cast(digest, ctypes.c_void_p), 32,
                            ctypes.cast(sig, ctypes.c_void_p), 256,
                            ctypes.pointer(ret_len), 2,  # BCRYPT_PAD_PKCS1
                        ))),
                        0,
                    )
                    self.assertEqual(ret_len.value, 256)
                    self.assertEqual(
                        funcs[13](ctypes.byref(_AsymVerifyParams(
                            ctypes.pointer(rsa_key), ctypes.cast(ctypes.byref(pad), ctypes.c_void_p),
                            ctypes.cast(digest, ctypes.c_void_p), 32,
                            ctypes.cast(sig, ctypes.c_void_p), 256,
                            2,
                        ))),
                        0,
                    )
                finally:
                    self.assertEqual(funcs[14](ctypes.byref(rsa_key)), 0)
            else:
                self.assertEqual(gen_st, 0xC000_0135)

            # 4b. key_asymmetric_derive_key validates peer_k alg_id, bitlen, klen, and private[1]
            der_ret = ctypes.c_uint32(0)
            der_out = ctypes.create_string_buffer(128)
            dh_priv = _Key(magic=0x4B455930, alg_id=11)
            dh_priv.u.a.bitlen = 1024
            dh_rsa_peer = _Key(magic=0x4B455930, alg_id=10)
            dh_rsa_peer.u.a.bitlen = 1024
            dh_rsa_peer.private[1] = 1
            self.assertEqual(
                funcs[17](ctypes.byref(_AsymDeriveParams(ctypes.pointer(dh_priv), ctypes.pointer(dh_rsa_peer), ctypes.cast(der_out, ctypes.c_void_p), 128, ctypes.pointer(der_ret)))),
                0xC000_000D,
            )
            dh_bad_len = _Key(magic=0x4B455930, alg_id=11)
            dh_bad_len.u.a.bitlen = 2048
            dh_bad_len.private[1] = 1
            self.assertEqual(
                funcs[17](ctypes.byref(_AsymDeriveParams(ctypes.pointer(dh_priv), ctypes.pointer(dh_bad_len), ctypes.cast(der_out, ctypes.c_void_p), 128, ctypes.pointer(der_ret)))),
                0xC000_000D,
            )
            dh_zero = _Key(magic=0x4B455930, alg_id=11)
            dh_zero.private[1] = 1
            self.assertEqual(
                funcs[17](ctypes.byref(_AsymDeriveParams(ctypes.pointer(dh_zero), ctypes.pointer(dh_zero), ctypes.cast(der_out, ctypes.c_void_p), 128, ctypes.pointer(der_ret)))),
                0xC000_000D,
            )
            dh_null_peer = _Key(magic=0x4B455930, alg_id=11)
            dh_null_peer.u.a.bitlen = 1024
            self.assertEqual(
                funcs[17](ctypes.byref(_AsymDeriveParams(ctypes.pointer(dh_priv), ctypes.pointer(dh_null_peer), ctypes.cast(der_out, ctypes.c_void_p), 128, ctypes.pointer(der_ret)))),
                0xC000_000D,
            )
            ec_priv = _Key(magic=0x4B455930, alg_id=13)  # ALG_ID_ECDH_P256
            ec_priv.u.a.bitlen = 256
            ec_wrong_peer = _Key(magic=0x4B455930, alg_id=14)  # ALG_ID_ECDH_P384
            ec_wrong_peer.u.a.bitlen = 384
            self.assertEqual(
                funcs[17](ctypes.byref(_AsymDeriveParams(ctypes.pointer(ec_priv), ctypes.pointer(ec_wrong_peer), ctypes.cast(der_out, ctypes.c_void_p), 32, ctypes.pointer(der_ret)))),
                0xC000_000D,
            )

            # 5. WoW64 null safety + MAP_32BIT AES-128-CBC round-trip
            self.assertEqual(wow[2](None), 0xC000_000D)
            self.assertEqual(wow[4](None), 0xC000_000D)
            self.assertEqual(wow[5](None), 0xC000_000D)
            libc = ctypes.CDLL("libc.so.6")
            libc.mmap.restype = ctypes.c_void_p
            libc.mmap.argtypes = [
                ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int,
                ctypes.c_int, ctypes.c_int, ctypes.c_long,
            ]
            libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
            arena = libc.mmap(None, 4096, 3, 0x62, -1, 0)
            if arena and arena != ctypes.c_void_p(-1).value and arena + 4096 <= 0x1_0000_0000:
                try:
                    class _KS32(ctypes.Structure):
                        _fields_ = [
                            ("mode", ctypes.c_uint32),
                            ("block_size", ctypes.c_uint32),
                            ("vector", ctypes.c_uint32),
                            ("vector_len", ctypes.c_uint32),
                            ("secret", ctypes.c_uint32),
                            ("secret_len", ctypes.c_uint32),
                            ("cs", ctypes.c_uint32 * 6),
                        ]

                    class _Key32(ctypes.Structure):
                        _fields_ = [
                            ("magic", ctypes.c_uint32),
                            ("alg_id", ctypes.c_uint32),
                            ("private", ctypes.c_uint64 * 3),
                            ("s", _KS32),
                        ]

                    class _SymCrypt32(ctypes.Structure):
                        _fields_ = [
                            ("key", ctypes.c_uint32),
                            ("input", ctypes.c_uint32),
                            ("input_len", ctypes.c_uint32),
                            ("output", ctypes.c_uint32),
                            ("output_len", ctypes.c_uint32),
                        ]

                    w_key_a = arena
                    w_sec_a = arena + 128
                    w_iv_a = arena + 160
                    w_pt_a = arena + 192
                    w_ct_a = arena + 256
                    ctypes.memmove(w_sec_a, cbc_k, 16)
                    ctypes.memmove(w_iv_a, cbc_iv, 16)
                    ctypes.memmove(w_pt_a, cbc_pt, 32)
                    wk = _Key32.from_address(w_key_a)
                    wk.magic = 0x4B455930
                    wk.alg_id = 1
                    wk.s.mode = 0
                    wk.s.block_size = 16
                    wk.s.vector = w_iv_a
                    wk.s.vector_len = 16
                    wk.s.secret = w_sec_a
                    wk.s.secret_len = 16
                    self.assertEqual(wow[4](ctypes.byref(_SymCrypt32(w_key_a, w_pt_a, 32, w_ct_a, 32))), 0)
                    self.assertEqual(ctypes.string_at(w_ct_a, 32), cbc_exp)
                    self.assertEqual(wow[2](ctypes.c_void_p(w_key_a)), 0)
                    self.assertEqual(wow[5](ctypes.byref(_SymCrypt32(w_key_a, w_ct_a, 32, w_ct_a, 32))), 0)
                    self.assertEqual(ctypes.string_at(w_ct_a, 32), cbc_pt)
                    self.assertEqual(wow[7](ctypes.c_void_p(w_key_a)), 0)
                finally:
                    libc.munmap(arena, 4096)

            # 6. Optional libgmp / libgcrypt loader returning None -> STATUS_NOT_SUPPORTED (0xC000_00BB)
            with tempfile.TemporaryDirectory() as tmp:
                shim_c = Path(tmp) / "block_opt_libs.c"
                shim_so = Path(tmp) / "block_opt_libs.so"
                shim_c.write_text(
                    r"""#define _GNU_SOURCE
#include <dlfcn.h>
#include <string.h>
void *dlopen(const char *filename, int flags) {
    static void *(*real_dlopen)(const char *, int) = 0;
    if (!real_dlopen) real_dlopen = dlsym(RTLD_NEXT, "dlopen");
    if (filename && (strstr(filename, "libgmp.so") || strstr(filename, "libgcrypt.so")))
        return 0;
    return real_dlopen(filename, flags);
}
""",
                    encoding="utf-8",
                )
                subprocess.run(
                    ["clang", "-shared", "-fPIC", str(shim_c), "-ldl", "-o", str(shim_so)],
                    check=True,
                )
                child_code = f"""
import ctypes, sys
lib = ctypes.CDLL({str(so_path)!r})
ENTRY = ctypes.CFUNCTYPE(ctypes.c_uint32, ctypes.c_void_p)
arr = (ctypes.c_void_p * 18).in_dll(lib, "__wine_unix_call_funcs")
funcs = [ENTRY(arr[i]) for i in range(18)]
assert funcs[0](None) == 0

class CS(ctypes.Structure):
    _fields_ = [("a", ctypes.c_void_p), ("b", ctypes.c_int32), ("c", ctypes.c_int32), ("d", ctypes.c_void_p), ("e", ctypes.c_void_p), ("f", ctypes.c_size_t)]
class Seed(ctypes.Structure):
    _fields_ = [("c", ctypes.c_uint32), ("s", ctypes.c_ubyte * 20)]
class KA(ctypes.Structure):
    _fields_ = [("bitlen", ctypes.c_uint32), ("curve_id", ctypes.c_uint32), ("flags", ctypes.c_uint32), ("seed", Seed)]
class KS(ctypes.Structure):
    _fields_ = [("m", ctypes.c_uint32), ("bs", ctypes.c_uint32), ("v", ctypes.c_void_p), ("vl", ctypes.c_uint32), ("s", ctypes.c_void_p), ("sl", ctypes.c_uint32), ("cs", CS)]
class KU(ctypes.Union):
    _fields_ = [("s", KS), ("a", KA)]
class Key(ctypes.Structure):
    _fields_ = [("magic", ctypes.c_uint32), ("alg_id", ctypes.c_uint32), ("private", ctypes.c_uint64 * 3), ("u", KU)]
class EncP(ctypes.Structure):
    _fields_ = [("key", ctypes.POINTER(Key)), ("inp", ctypes.c_void_p), ("inl", ctypes.c_uint32), ("pad", ctypes.c_void_p), ("out", ctypes.c_void_p), ("outl", ctypes.c_uint32), ("ret", ctypes.POINTER(ctypes.c_uint32)), ("flags", ctypes.c_uint32)]
class DerP(ctypes.Structure):
    _fields_ = [("priv", ctypes.POINTER(Key)), ("pub", ctypes.POINTER(Key)), ("out", ctypes.c_void_p), ("outl", ctypes.c_uint32), ("ret", ctypes.POINTER(ctypes.c_uint32))]

# DH generate without libgmp -> STATUS_NOT_SUPPORTED (0xC000_00BB)
dh = Key(magic=0x4B455930, alg_id=11)
dh.u.a.bitlen = 1024
st_dh = funcs[8](ctypes.byref(dh))
assert st_dh == 0xC000_00BB, f"expected STATUS_NOT_SUPPORTED for DH without libgmp, got {{hex(st_dh)}}"

# RSA BCRYPT_PAD_NONE encrypt without libgcrypt -> STATUS_NOT_SUPPORTED (0xC000_00BB)
rsa = Key(magic=0x4B455930, alg_id=10)
rsa.u.a.bitlen = 1024
if funcs[8](ctypes.byref(rsa)) == 0:
    try:
        inp = ctypes.create_string_buffer(128)
        out = ctypes.create_string_buffer(128)
        rl = ctypes.c_uint32(0)
        st_rsa = funcs[10](ctypes.byref(EncP(ctypes.pointer(rsa), ctypes.cast(inp, ctypes.c_void_p), 128, None, ctypes.cast(out, ctypes.c_void_p), 128, ctypes.pointer(rl), 1)))
        assert st_rsa == 0xC000_00BB, f"expected STATUS_NOT_SUPPORTED for PAD_NONE without libgcrypt, got {{hex(st_rsa)}}"
    finally:
        funcs[14](ctypes.byref(rsa))

# ECDH P256 derive without libgcrypt -> STATUS_NOT_SUPPORTED (0xC000_00BB)
ec1 = Key(magic=0x4B455930, alg_id=13)
ec1.u.a.bitlen = 256
ec2 = Key(magic=0x4B455930, alg_id=13)
ec2.u.a.bitlen = 256
if funcs[8](ctypes.byref(ec1)) == 0 and funcs[8](ctypes.byref(ec2)) == 0:
    try:
        sec = ctypes.create_string_buffer(32)
        rl = ctypes.c_uint32(0)
        st_ec = funcs[17](ctypes.byref(DerP(ctypes.pointer(ec1), ctypes.pointer(ec2), ctypes.cast(sec, ctypes.c_void_p), 32, ctypes.pointer(rl))))
        assert st_ec == 0xC000_00BB, f"expected STATUS_NOT_SUPPORTED for ECDH derive without libgcrypt, got {{hex(st_ec)}}"
    finally:
        funcs[14](ctypes.byref(ec1))
        funcs[14](ctypes.byref(ec2))

assert funcs[1](None) == 0
"""
                env = os.environ.copy()
                env["LD_PRELOAD"] = str(shim_so)
                subprocess.run([sys.executable, "-c", child_code], env=env, check=True)
        finally:
            self.assertEqual(funcs[1](None), 0)
            self.assertEqual(funcs[1](None), 0)

    def test_nsiproxy_live_unixlib_abi(self) -> None:
        self.assertIn("nsiproxy", self.built, "target 'nsiproxy' not registered in build-rust-unix.py")
        so_path = self.built["nsiproxy"]
        self.assertTrue(is_elf64_dyn(so_path), f"{so_path} is not ELF64 ET_DYN")
        self.assertLessEqual(read_elf_needed(so_path), {"libc.so.6"})
        max_ver = read_max_glibc_version(so_path)
        self.assertTrue(
            max_ver is None or max_ver <= (2, 35),
            f"nsiproxy.so requires GLIBC_{max_ver}, exceeding (2, 35)",
        )
        syms = read_dynsym_sizes(so_path)
        self.assertEqual(syms.get("__wine_unix_call_funcs"), 7 * 8)
        self.assertNotIn("__wine_unix_call_wow64_funcs", syms)

        class _Guid(ctypes.Structure):
            _fields_ = [
                ("data1", ctypes.c_uint32),
                ("data2", ctypes.c_uint16),
                ("data3", ctypes.c_uint16),
                ("data4", ctypes.c_ubyte * 8),
            ]

        class _NpiModuleId(ctypes.Structure):
            _fields_ = [
                ("length", ctypes.c_uint16),
                ("_pad", ctypes.c_uint16),
                ("module_type", ctypes.c_uint32),
                ("guid", _Guid),
            ]

        def _ms_mod(last_byte: int) -> _NpiModuleId:
            return _NpiModuleId(
                length=24,
                _pad=0,
                module_type=1,  # MIT_GUID
                guid=_Guid(
                    0xEB004A00 + last_byte,
                    0x9B1A,
                    0x11D4,
                    (ctypes.c_ubyte * 8)(0x91, 0x23, 0x00, 0x50, 0x04, 0x77, 0x59, 0xBC),
                ),
            )

        mod_ipv4 = _ms_mod(0x00)
        mod_ipv6 = _ms_mod(0x01)
        mod_udp = _ms_mod(0x02)
        mod_tcp = _ms_mod(0x03)
        mod_ndis = _ms_mod(0x11)

        class _NsiEnumAllEx(ctypes.Structure):
            _fields_ = [
                ("unknown", ctypes.c_void_p * 2),
                ("module", ctypes.POINTER(_NpiModuleId)),
                ("table", ctypes.c_size_t),
                ("first_arg", ctypes.c_uint32),
                ("second_arg", ctypes.c_uint32),
                ("key_data", ctypes.c_void_p),
                ("key_size", ctypes.c_uint32),
                ("rw_data", ctypes.c_void_p),
                ("rw_size", ctypes.c_uint32),
                ("dynamic_data", ctypes.c_void_p),
                ("dynamic_size", ctypes.c_uint32),
                ("static_data", ctypes.c_void_p),
                ("static_size", ctypes.c_uint32),
                ("count", ctypes.c_size_t),
            ]

        class _NsiGetAllEx(ctypes.Structure):
            _fields_ = [
                ("unknown", ctypes.c_void_p * 2),
                ("module", ctypes.POINTER(_NpiModuleId)),
                ("table", ctypes.c_size_t),
                ("first_arg", ctypes.c_uint32),
                ("unknown2", ctypes.c_uint32),
                ("key", ctypes.c_void_p),
                ("key_size", ctypes.c_uint32),
                ("rw_data", ctypes.c_void_p),
                ("rw_size", ctypes.c_uint32),
                ("dynamic_data", ctypes.c_void_p),
                ("dynamic_size", ctypes.c_uint32),
                ("static_data", ctypes.c_void_p),
                ("static_size", ctypes.c_uint32),
            ]

        class _NsiGetParamEx(ctypes.Structure):
            _fields_ = [
                ("unknown", ctypes.c_void_p * 2),
                ("module", ctypes.POINTER(_NpiModuleId)),
                ("table", ctypes.c_size_t),
                ("first_arg", ctypes.c_uint32),
                ("unknown2", ctypes.c_uint32),
                ("key", ctypes.c_void_p),
                ("key_size", ctypes.c_uint32),
                ("param_type", ctypes.c_size_t),
                ("data", ctypes.c_void_p),
                ("data_size", ctypes.c_uint32),
                ("data_offset", ctypes.c_uint32),
            ]

        self.assertEqual(ctypes.sizeof(_NpiModuleId), 24)
        self.assertEqual(ctypes.sizeof(_NsiEnumAllEx), 112)
        self.assertEqual(ctypes.sizeof(_NsiGetAllEx), 104)
        self.assertEqual(ctypes.sizeof(_NsiGetParamEx), 80)

        lib = ctypes.CDLL(str(so_path))
        funcs = load_entry_table(lib, "__wine_unix_call_funcs", 7)

        # Null and invalid-parameter handling
        self.assertEqual(funcs[0](None), 0xC000_000D)
        self.assertEqual(funcs[2](None), 0xC000_000D)
        self.assertEqual(funcs[3](None), 0xC000_000D)
        self.assertEqual(funcs[4](None), 0xC000_000D)
        self.assertEqual(funcs[5](None), 0xC000_000D)

        # Invalid ICMP handle
        bad_get = (ctypes.c_uint64 * 4)(0, 0, 0, 64)
        self.assertEqual(funcs[0](ctypes.byref(bad_get)), 0xC000_000D)

        # 1. NDIS IFINFO enumerate_all (probe + fill + overflow check)
        p_ndis = _NsiEnumAllEx(module=ctypes.pointer(mod_ndis), table=0, first_arg=1)
        self.assertEqual(funcs[3](ctypes.byref(p_ndis)), 0)
        if_count = p_ndis.count
        self.assertGreaterEqual(if_count, 1)

        luid_buf = (ctypes.c_uint64 * if_count)()
        rw_buf = ctypes.create_string_buffer(if_count * 1092)
        dyn_buf = ctypes.create_string_buffer(if_count * 216)
        stat_buf = ctypes.create_string_buffer(if_count * 600)

        # Overflow check when caller requests 0 slots but passes non-zero sizes
        p_ovf = _NsiEnumAllEx(
            module=ctypes.pointer(mod_ndis),
            table=0,
            first_arg=1,
            key_data=ctypes.cast(luid_buf, ctypes.c_void_p),
            key_size=8,
            count=0,
        )
        self.assertEqual(funcs[3](ctypes.byref(p_ovf)), 0x8000_0005)

        # Size mismatch check
        p_bad_sz = _NsiEnumAllEx(
            module=ctypes.pointer(mod_ndis),
            table=0,
            first_arg=1,
            key_data=ctypes.cast(luid_buf, ctypes.c_void_p),
            key_size=4,
            count=if_count,
        )
        self.assertEqual(funcs[3](ctypes.byref(p_bad_sz)), 0xC000_000D)

        p_ndis_fill = _NsiEnumAllEx(
            module=ctypes.pointer(mod_ndis),
            table=0,
            first_arg=1,
            key_data=ctypes.cast(luid_buf, ctypes.c_void_p),
            key_size=8,
            rw_data=ctypes.cast(rw_buf, ctypes.c_void_p),
            rw_size=1092,
            dynamic_data=ctypes.cast(dyn_buf, ctypes.c_void_p),
            dynamic_size=216,
            static_data=ctypes.cast(stat_buf, ctypes.c_void_p),
            static_size=600,
            count=if_count,
        )
        self.assertEqual(funcs[3](ctypes.byref(p_ndis_fill)), 0)
        lo_luid = None
        lo_index = None
        for i in range(p_ndis_fill.count):
            sb = stat_buf.raw[i * 600 : (i + 1) * 600]
            if_idx = int.from_bytes(sb[0:4], "little")
            descr_len = int.from_bytes(sb[4:6], "little")
            descr = sb[6 : 6 + descr_len].decode("utf-16-le")
            if_type = int.from_bytes(sb[520:524], "little")
            if descr == "lo":
                lo_luid = luid_buf[i]
                lo_index = if_idx
                self.assertEqual(if_type, 24)  # MIB_IF_TYPE_LOOPBACK
                db = dyn_buf.raw[i * 216 : (i + 1) * 216]
                oper_status = int.from_bytes(db[0:4], "little")
                mtu = int.from_bytes(db[16:20], "little")
                self.assertEqual(oper_status, 1)  # IfOperStatusUp
                self.assertGreaterEqual(mtu, 1500)
                break
        self.assertIsNotNone(lo_luid, "loopback interface 'lo' not found in NDIS IFINFO table")
        assert lo_luid is not None and lo_index is not None

        # NDIS INDEX_LUID_TABLE and IFINFO get_parameter
        key_idx = ctypes.c_uint32(lo_index)
        out_luid = ctypes.c_uint64(0)
        self.assertEqual(
            funcs[5](ctypes.byref(_NsiGetParamEx(
                module=ctypes.pointer(mod_ndis),
                table=2,
                first_arg=1,
                key=ctypes.cast(ctypes.byref(key_idx), ctypes.c_void_p),
                key_size=4,
                param_type=2,
                data=ctypes.cast(ctypes.byref(out_luid), ctypes.c_void_p),
                data_size=8,
                data_offset=0,
            ))),
            0,
        )
        self.assertEqual(out_luid.value, lo_luid)

        key_luid = ctypes.c_uint64(lo_luid)
        out_idx = ctypes.c_uint32(0)
        self.assertEqual(
            funcs[5](ctypes.byref(_NsiGetParamEx(
                module=ctypes.pointer(mod_ndis),
                table=0,
                first_arg=1,
                key=ctypes.cast(ctypes.byref(key_luid), ctypes.c_void_p),
                key_size=8,
                param_type=2,
                data=ctypes.cast(ctypes.byref(out_idx), ctypes.c_void_p),
                data_size=4,
                data_offset=0,
            ))),
            0,
        )
        self.assertEqual(out_idx.value, lo_index)

        out_alias = ctypes.create_string_buffer(516)
        self.assertEqual(
            funcs[5](ctypes.byref(_NsiGetParamEx(
                module=ctypes.pointer(mod_ndis),
                table=0,
                first_arg=1,
                key=ctypes.cast(ctypes.byref(key_luid), ctypes.c_void_p),
                key_size=8,
                param_type=0,
                data=ctypes.cast(out_alias, ctypes.c_void_p),
                data_size=516,
                data_offset=20,
            ))),
            0,
        )
        alen = int.from_bytes(out_alias.raw[0:2], "little")
        self.assertEqual(out_alias.raw[2 : 2 + alen].decode("utf-16-le"), "lo")

        # 2. IPv4 UNICAST table contains 127.0.0.1 on lo with prefix_len=8
        p_uni = _NsiEnumAllEx(module=ctypes.pointer(mod_ipv4), table=10, first_arg=1)
        self.assertEqual(funcs[3](ctypes.byref(p_uni)), 0)
        self.assertGreaterEqual(p_uni.count, 1)
        u_keys = ctypes.create_string_buffer(p_uni.count * 16)
        u_rw = ctypes.create_string_buffer(p_uni.count * 28)
        u_dyn = ctypes.create_string_buffer(p_uni.count * 8)
        u_stat = ctypes.create_string_buffer(p_uni.count * 8)
        p_uni_fill = _NsiEnumAllEx(
            module=ctypes.pointer(mod_ipv4),
            table=10,
            first_arg=1,
            key_data=ctypes.cast(u_keys, ctypes.c_void_p),
            key_size=16,
            rw_data=ctypes.cast(u_rw, ctypes.c_void_p),
            rw_size=28,
            dynamic_data=ctypes.cast(u_dyn, ctypes.c_void_p),
            dynamic_size=8,
            static_data=ctypes.cast(u_stat, ctypes.c_void_p),
            static_size=8,
            count=p_uni.count,
        )
        self.assertEqual(funcs[3](ctypes.byref(p_uni_fill)), 0)
        found_lo_v4 = False
        for i in range(p_uni_fill.count):
            kb = u_keys.raw[i * 16 : (i + 1) * 16]
            rb = u_rw.raw[i * 28 : (i + 1) * 28]
            db = u_dyn.raw[i * 8 : (i + 1) * 8]
            addr = kb[8:12]
            if addr == bytes([127, 0, 0, 1]):
                self.assertEqual(int.from_bytes(kb[0:8], "little"), lo_luid)
                self.assertEqual(int.from_bytes(rb[16:20], "little"), 8)  # on_link_prefix
                self.assertEqual(int.from_bytes(db[4:8], "little"), 4)  # IpDadStatePreferred
                found_lo_v4 = True
                break
        self.assertTrue(found_lo_v4, "127.0.0.1 not found in IPv4 NSI_IP_UNICAST_TABLE")

        # IPv4 UNICAST get_all_parameters_ex for 127.0.0.1
        uni_key = ctypes.create_string_buffer(lo_luid.to_bytes(8, "little") + bytes([127, 0, 0, 1]) + b"\x00\x00\x00\x00", 16)
        uni_rw_one = ctypes.create_string_buffer(28)
        self.assertEqual(
            funcs[4](ctypes.byref(_NsiGetAllEx(
                module=ctypes.pointer(mod_ipv4),
                table=10,
                first_arg=1,
                key=ctypes.cast(uni_key, ctypes.c_void_p),
                key_size=16,
                rw_data=ctypes.cast(uni_rw_one, ctypes.c_void_p),
                rw_size=28,
            ))),
            0,
        )
        self.assertEqual(int.from_bytes(uni_rw_one.raw[16:20], "little"), 8)

        # 3. IPv4 INTERFACE, FORWARD, NEIGHBOUR, COMPARTMENT, ICMPSTATS, IPSTATS
        p_iface = _NsiEnumAllEx(module=ctypes.pointer(mod_ipv4), table=7, first_arg=1)
        self.assertEqual(funcs[3](ctypes.byref(p_iface)), 0)
        self.assertGreaterEqual(p_iface.count, 1)

        p_fwd = _NsiEnumAllEx(module=ctypes.pointer(mod_ipv4), table=16, first_arg=1)
        self.assertEqual(funcs[3](ctypes.byref(p_fwd)), 0)
        self.assertGreaterEqual(p_fwd.count, 2)
        fk = ctypes.create_string_buffer(p_fwd.count * 48)
        frw = ctypes.create_string_buffer(p_fwd.count * 32)
        p_fwd_fill = _NsiEnumAllEx(
            module=ctypes.pointer(mod_ipv4),
            table=16,
            first_arg=1,
            key_data=ctypes.cast(fk, ctypes.c_void_p),
            key_size=48,
            rw_data=ctypes.cast(frw, ctypes.c_void_p),
            rw_size=32,
            count=p_fwd.count,
        )
        self.assertEqual(funcs[3](ctypes.byref(p_fwd_fill)), 0)
        prefixes = [(fk.raw[i * 48 + 4 : i * 48 + 8], fk.raw[i * 48 + 8]) for i in range(p_fwd_fill.count)]
        self.assertIn((bytes([127, 0, 0, 0]), 8), prefixes)

        p_nbr = _NsiEnumAllEx(module=ctypes.pointer(mod_ipv4), table=11, first_arg=1)
        self.assertEqual(funcs[3](ctypes.byref(p_nbr)), 0)
        self.assertGreaterEqual(p_nbr.count, 2)
        nk = ctypes.create_string_buffer(p_nbr.count * 24)
        p_nbr_fill = _NsiEnumAllEx(
            module=ctypes.pointer(mod_ipv4),
            table=11,
            first_arg=1,
            key_data=ctypes.cast(nk, ctypes.c_void_p),
            key_size=24,
            count=p_nbr.count,
        )
        self.assertEqual(funcs[3](ctypes.byref(p_nbr_fill)), 0)
        nbr_addrs = {nk.raw[i * 24 + 16 : i * 24 + 20] for i in range(p_nbr_fill.count)}
        self.assertIn(bytes([224, 0, 0, 22]), nbr_addrs)
        self.assertIn(bytes([239, 255, 255, 250]), nbr_addrs)

        cmpt_key = ctypes.c_uint32(1)
        cmpt_rw = ctypes.create_string_buffer(16)
        cmpt_dyn = ctypes.create_string_buffer(16)
        self.assertEqual(
            funcs[4](ctypes.byref(_NsiGetAllEx(
                module=ctypes.pointer(mod_ipv4),
                table=2,
                first_arg=1,
                key=ctypes.cast(ctypes.byref(cmpt_key), ctypes.c_void_p),
                key_size=4,
                rw_data=ctypes.cast(cmpt_rw, ctypes.c_void_p),
                rw_size=16,
                dynamic_data=ctypes.cast(cmpt_dyn, ctypes.c_void_p),
                dynamic_size=16,
            ))),
            0,
        )
        self.assertGreaterEqual(int.from_bytes(cmpt_dyn.raw[0:4], "little"), 1)
        self.assertGreaterEqual(int.from_bytes(cmpt_dyn.raw[12:16], "little"), 1)

        icmp_dyn = ctypes.create_string_buffer(2064)
        self.assertEqual(
            funcs[4](ctypes.byref(_NsiGetAllEx(
                module=ctypes.pointer(mod_ipv4),
                table=3,
                first_arg=1,
                dynamic_data=ctypes.cast(icmp_dyn, ctypes.c_void_p),
                dynamic_size=2064,
            ))),
            0,
        )
        ip_dyn = ctypes.create_string_buffer(216)
        ip_stat = ctypes.create_string_buffer(4)
        self.assertEqual(
            funcs[4](ctypes.byref(_NsiGetAllEx(
                module=ctypes.pointer(mod_ipv4),
                table=6,
                first_arg=1,
                dynamic_data=ctypes.cast(ip_dyn, ctypes.c_void_p),
                dynamic_size=216,
                static_data=ctypes.cast(ip_stat, ctypes.c_void_p),
                static_size=4,
            ))),
            0,
        )

        # 4. TCP/UDP stats + live /proc/net fallback with bound loopback sockets
        import socket as _sock
        fam_v4 = ctypes.c_uint16(2)
        tcp_stat_dyn = ctypes.create_string_buffer(104)
        tcp_stat_stat = ctypes.create_string_buffer(20)
        self.assertEqual(
            funcs[4](ctypes.byref(_NsiGetAllEx(
                module=ctypes.pointer(mod_tcp),
                table=0,
                first_arg=1,
                key=ctypes.cast(ctypes.byref(fam_v4), ctypes.c_void_p),
                key_size=2,
                dynamic_data=ctypes.cast(tcp_stat_dyn, ctypes.c_void_p),
                dynamic_size=104,
                static_data=ctypes.cast(tcp_stat_stat, ctypes.c_void_p),
                static_size=20,
            ))),
            0,
        )
        udp_stat_dyn = ctypes.create_string_buffer(48)
        self.assertEqual(
            funcs[4](ctypes.byref(_NsiGetAllEx(
                module=ctypes.pointer(mod_udp),
                table=0,
                first_arg=1,
                key=ctypes.cast(ctypes.byref(fam_v4), ctypes.c_void_p),
                key_size=2,
                dynamic_data=ctypes.cast(udp_stat_dyn, ctypes.c_void_p),
                dynamic_size=48,
            ))),
            0,
        )

        with _sock.socket(_sock.AF_INET, _sock.SOCK_STREAM) as ts, _sock.socket(_sock.AF_INET, _sock.SOCK_DGRAM) as us:
            ts.bind(("127.0.0.1", 0))
            ts.listen(1)
            tport = ts.getsockname()[1]
            us.bind(("127.0.0.1", 0))
            uport = us.getsockname()[1]

            p_tl = _NsiEnumAllEx(module=ctypes.pointer(mod_tcp), table=5, first_arg=1)
            self.assertEqual(funcs[3](ctypes.byref(p_tl)), 0)
            self.assertGreaterEqual(p_tl.count, 1)
            tk = ctypes.create_string_buffer(p_tl.count * 56)
            td = ctypes.create_string_buffer(p_tl.count * 24)
            p_tl_fill = _NsiEnumAllEx(
                module=ctypes.pointer(mod_tcp),
                table=5,
                first_arg=1,
                key_data=ctypes.cast(tk, ctypes.c_void_p),
                key_size=56,
                dynamic_data=ctypes.cast(td, ctypes.c_void_p),
                dynamic_size=24,
                count=p_tl.count,
            )
            self.assertEqual(funcs[3](ctypes.byref(p_tl_fill)), 0)
            found_tcp = False
            for i in range(p_tl_fill.count):
                kb = tk.raw[i * 56 : (i + 1) * 56]
                fam = int.from_bytes(kb[0:2], "little")
                port = int.from_bytes(kb[2:4], "big")
                addr = kb[4:8]
                if fam == 2 and addr == bytes([127, 0, 0, 1]) and port == tport:
                    self.assertEqual(int.from_bytes(td.raw[i * 24 : i * 24 + 4], "little"), 2)  # LISTEN
                    found_tcp = True
                    break
            self.assertTrue(found_tcp, f"bound loopback TCP port {tport} not found in NSI_TCP_LISTEN_TABLE")

            p_ue = _NsiEnumAllEx(module=ctypes.pointer(mod_udp), table=1, first_arg=1)
            self.assertEqual(funcs[3](ctypes.byref(p_ue)), 0)
            self.assertGreaterEqual(p_ue.count, 1)
            uk = ctypes.create_string_buffer(p_ue.count * 28)
            p_ue_fill = _NsiEnumAllEx(
                module=ctypes.pointer(mod_udp),
                table=1,
                first_arg=1,
                key_data=ctypes.cast(uk, ctypes.c_void_p),
                key_size=28,
                count=p_ue.count,
            )
            self.assertEqual(funcs[3](ctypes.byref(p_ue_fill)), 0)
            found_udp = any(
                int.from_bytes(uk.raw[i * 28 : i * 28 + 2], "little") == 2
                and uk.raw[i * 28 + 4 : i * 28 + 8] == bytes([127, 0, 0, 1])
                and int.from_bytes(uk.raw[i * 28 + 2 : i * 28 + 4], "big") == uport
                for i in range(p_ue_fill.count)
            )
            self.assertTrue(found_udp, f"bound loopback UDP port {uport} not found in NSI_UDP_ENDPOINT_TABLE")

        # IPv6 module smoke check (stats/interfaces may be empty on IPv4-only hosts, must not fail)
        p_v6_uni = _NsiEnumAllEx(module=ctypes.pointer(mod_ipv6), table=10, first_arg=1)
        self.assertEqual(funcs[3](ctypes.byref(p_v6_uni)), 0)
        if p_v6_uni.count > 0:
            luid_to_idx = {
                luid_buf[i]: int.from_bytes(stat_buf.raw[i * 600 : i * 600 + 4], "little")
                for i in range(p_ndis_fill.count)
            }
            v6k = ctypes.create_string_buffer(p_v6_uni.count * 24)
            v6d = ctypes.create_string_buffer(p_v6_uni.count * 8)
            p_v6_fill = _NsiEnumAllEx(
                module=ctypes.pointer(mod_ipv6),
                table=10,
                first_arg=1,
                key_data=ctypes.cast(v6k, ctypes.c_void_p),
                key_size=24,
                dynamic_data=ctypes.cast(v6d, ctypes.c_void_p),
                dynamic_size=8,
                count=p_v6_uni.count,
            )
            self.assertEqual(funcs[3](ctypes.byref(p_v6_fill)), 0)
            for i in range(p_v6_fill.count):
                luid_i = int.from_bytes(v6k.raw[i * 24 : i * 24 + 8], "little")
                addr_i = v6k.raw[i * 24 + 8 : i * 24 + 24]
                scope_i = int.from_bytes(v6d.raw[i * 8 : i * 8 + 4], "little")
                expected_scope = (
                    luid_to_idx[luid_i]
                    if addr_i[0] == 0xFE and (addr_i[1] & 0xC0) == 0x80
                    else 0
                )
                self.assertEqual(scope_i, expected_scope)

        # 5. Isolated subprocess test verifying local-scope ntdll.so bridge (wine_server_call + NtQuerySystemInformation)
        with tempfile.TemporaryDirectory() as tmp:
            fake_c = Path(tmp) / "fake_ntdll.c"
            fake_so = Path(tmp) / "ntdll.so"
            fake_c.write_text(
                r"""#include <stdint.h>
#include <string.h>
struct req_info {
    uint32_t req_code;
    uint32_t req_size;
    uint32_t reply_size;
    uint32_t pad0;
    uint8_t rest[48];
    uint32_t data_count;
    uint32_t pad1;
    void *reply_data;
};
uint32_t NtQuerySystemInformation(uint32_t cls, void *info, uint32_t len, uint32_t *ret_len) {
    if (cls == 3 && info && len >= 48) {
        uint64_t boot = 0x1122334455667788ULL;
        memcpy(info, &boot, 8);
        if (ret_len) *ret_len = 48;
        return 0;
    }
    return 0xC000000D;
}
uint32_t wine_server_call(void *req_ptr) {
    struct req_info *r = (struct req_info *)req_ptr;
    if (r->req_code == 239) { /* REQ_get_tcp_connections */
        uint32_t rsize = r->reply_size;
        uint32_t filter = 0;
        memcpy(&filter, ((uint8_t *)r) + 12, 4);
        uint32_t cnt = 1;
        memcpy(((uint8_t *)r) + 8, &cnt, 4);
        if (rsize == 0) return filter == 2 ? 0 : 0xC0000023; /* 2=LISTEN probe tests null guard */
        if (r->reply_data && rsize >= 60) {
            uint8_t conn[60];
            memset(conn, 0, sizeof(conn));
            uint32_t fam = 2, own = 4242, st = 5;
            uint32_t la = 0x04030201u, lp = 0x3930u; /* 1.2.3.4:12345 (BE) */
            uint32_t ra = 0x08070605u, rp = 0x5000u; /* 5.6.7.8:80 (BE) */
            memcpy(conn + 0, &fam, 4);
            memcpy(conn + 4, &own, 4);
            memcpy(conn + 8, &st, 4);
            memcpy(conn + 12, &la, 4);
            memcpy(conn + 16, &lp, 4);
            memcpy(conn + 20, &ra, 4);
            memcpy(conn + 24, &rp, 4);
            memcpy(r->reply_data, conn, 60);
            return 0;
        }
        return 0xC0000023;
    }
    if (r->req_code == 240) { /* REQ_get_udp_endpoints */
        uint32_t rsize = r->reply_size;
        uint32_t cnt = 1;
        memcpy(((uint8_t *)r) + 8, &cnt, 4);
        if (rsize == 0) return 0xC0000023;
        if (r->reply_data && rsize >= 32) {
            uint8_t ep[32];
            memset(ep, 0, sizeof(ep));
            uint32_t fam = 2, own = 5151, addr = 0x0100007Fu, port = 0x3500u; /* 127.0.0.1:53 */
            memcpy(ep + 0, &fam, 4);
            memcpy(ep + 4, &own, 4);
            memcpy(ep + 8, &addr, 4);
            memcpy(ep + 12, &port, 4);
            memcpy(r->reply_data, ep, 32);
            return 0;
        }
        return 0xC0000023;
    }
    return 0xC0000002;
}
""",
                encoding="utf-8",
            )
            subprocess.run(
                ["clang", "-shared", "-fPIC", "-Wl,-soname,ntdll.so", str(fake_c), "-o", str(fake_so)],
                check=True,
            )
            child = f"""
import ctypes
nt = ctypes.CDLL({str(fake_so)!r})  # RTLD_LOCAL, never RTLD_GLOBAL
lib = ctypes.CDLL({str(so_path)!r})
ENTRY = ctypes.CFUNCTYPE(ctypes.c_uint32, ctypes.c_void_p)
arr = (ctypes.c_void_p * 7).in_dll(lib, "__wine_unix_call_funcs")
funcs = [ENTRY(arr[i]) for i in range(7)]

class Guid(ctypes.Structure):
    _fields_ = [("d1", ctypes.c_uint32), ("d2", ctypes.c_uint16), ("d3", ctypes.c_uint16), ("d4", ctypes.c_ubyte * 8)]
class Mod(ctypes.Structure):
    _fields_ = [("len", ctypes.c_uint16), ("pad", ctypes.c_uint16), ("typ", ctypes.c_uint32), ("guid", Guid)]
def ms_mod(b):
    return Mod(24, 0, 1, Guid(0xEB004A00 + b, 0x9B1A, 0x11D4, (ctypes.c_ubyte * 8)(0x91,0x23,0x00,0x50,0x04,0x77,0x59,0xBC)))
class EnumEx(ctypes.Structure):
    _fields_ = [
        ("u", ctypes.c_void_p * 2), ("mod", ctypes.POINTER(Mod)), ("tbl", ctypes.c_size_t),
        ("fa", ctypes.c_uint32), ("sa", ctypes.c_uint32),
        ("kd", ctypes.c_void_p), ("ks", ctypes.c_uint32),
        ("rd", ctypes.c_void_p), ("rs", ctypes.c_uint32),
        ("dd", ctypes.c_void_p), ("ds", ctypes.c_uint32),
        ("sd", ctypes.c_void_p), ("ss", ctypes.c_uint32),
        ("cnt", ctypes.c_size_t),
    ]

m_v4, m_udp, m_tcp = ms_mod(0), ms_mod(2), ms_mod(3)
# Verify NtQuerySystemInformation BootTime flows into IPv4 unicast static creation_time
p_u = EnumEx(mod=ctypes.pointer(m_v4), tbl=10, fa=1)
assert funcs[3](ctypes.byref(p_u)) == 0 and p_u.cnt >= 1
us = ctypes.create_string_buffer(p_u.cnt * 8)
p_u2 = EnumEx(mod=ctypes.pointer(m_v4), tbl=10, fa=1, sd=ctypes.cast(us, ctypes.c_void_p), ss=8, cnt=p_u.cnt)
assert funcs[3](ctypes.byref(p_u2)) == 0
assert int.from_bytes(us.raw[0:8], "little") == 0x1122334455667788

# Verify wine_server_call returning STATUS_SUCCESS with reply_count > 0 on non-zero count probe does not null-deref
p_t_probe = EnumEx(mod=ctypes.pointer(m_tcp), tbl=5, fa=1, cnt=1)
assert funcs[3](ctypes.byref(p_t_probe)) == 0 and p_t_probe.cnt == 1

# Verify wine_server_call flows into TCP & UDP tables
p_t = EnumEx(mod=ctypes.pointer(m_tcp), tbl=3, fa=1)
assert funcs[3](ctypes.byref(p_t)) == 0 and p_t.cnt == 1
tk = ctypes.create_string_buffer(56)
td = ctypes.create_string_buffer(24)
ts = ctypes.create_string_buffer(32)
p_t2 = EnumEx(mod=ctypes.pointer(m_tcp), tbl=3, fa=1, kd=ctypes.cast(tk, ctypes.c_void_p), ks=56, dd=ctypes.cast(td, ctypes.c_void_p), ds=24, sd=ctypes.cast(ts, ctypes.c_void_p), ss=32, cnt=1)
assert funcs[3](ctypes.byref(p_t2)) == 0
assert tk.raw[4:8] == bytes([1, 2, 3, 4])
assert int.from_bytes(ts.raw[12:16], "little") == 4242

p_d = EnumEx(mod=ctypes.pointer(m_udp), tbl=1, fa=1)
assert funcs[3](ctypes.byref(p_d)) == 0 and p_d.cnt == 1
uk = ctypes.create_string_buffer(28)
us2 = ctypes.create_string_buffer(32)
p_d2 = EnumEx(mod=ctypes.pointer(m_udp), tbl=1, fa=1, kd=ctypes.cast(uk, ctypes.c_void_p), ks=28, sd=ctypes.cast(us2, ctypes.c_void_p), ss=32, cnt=1)
assert funcs[3](ctypes.byref(p_d2)) == 0
assert uk.raw[4:8] == bytes([127, 0, 0, 1])
assert int.from_bytes(us2.raw[0:4], "little") == 5151
"""
            subprocess.run([sys.executable, "-c", child], check=True)

    def test_winebus_abi_and_behavior(self) -> None:
        self.assertIn("winebus", self.built, "target 'winebus' not registered in build-rust-unix.py")
        so_path = self.built["winebus"]
        self.assertTrue(is_elf64_dyn(so_path), f"{so_path} is not ELF64 ET_DYN")
        self.assertLess(so_path.stat().st_size, 88 * 1024)
        needed = read_elf_needed(so_path)
        self.assertLessEqual(needed, {"libc.so.6"}, f"unexpected DT_NEEDED for winebus: {needed}")
        self.assertNotIn("libudev.so.1", needed)
        self.assertFalse(any("SDL" in lib for lib in needed), f"unexpected SDL dep: {needed}")
        max_ver = read_max_glibc_version(so_path)
        self.assertTrue(
            max_ver is None or max_ver <= (2, 35),
            f"winebus.so requires GLIBC_{max_ver}, exceeding (2, 35)",
        )

        syms = read_dynsym_sizes(so_path)
        self.assertEqual(syms.get("__wine_unix_call_funcs"), 17 * 8)
        self.assertNotIn("__wine_unix_call_wow64_funcs", syms)

        lib = ctypes.CDLL(str(so_path))
        funcs = load_entry_table(lib, "__wine_unix_call_funcs", 17)

        # SDL (0..2) and IOHID (6..8) backends are compiled out cleanly (STATUS_NOT_IMPLEMENTED)
        for idx in (0, 1, 2, 6, 7, 8):
            self.assertEqual(funcs[idx](None), 0xC000_0002)

        # Null-pointer guards across udev and device entry points
        for idx in (3, 4, 9, 10, 11, 12, 13, 14, 15, 16):
            self.assertEqual(funcs[idx](None), 0xC000_000D, f"slot {idx} failed null guard")

        class _Guid(ctypes.Structure):
            _fields_ = [
                ("Data1", ctypes.c_uint32),
                ("Data2", ctypes.c_uint16),
                ("Data3", ctypes.c_uint16),
                ("Data4", ctypes.c_ubyte * 8),
            ]

        class _DeviceDesc(ctypes.Structure):
            _fields_ = [
                ("vid", ctypes.c_uint32),
                ("pid", ctypes.c_uint32),
                ("version", ctypes.c_uint32),
                ("input", ctypes.c_uint32),
                ("uid", ctypes.c_uint32),
                ("bus_type", ctypes.c_uint32),
                ("is_gamepad", ctypes.c_int32),
                ("is_hidraw", ctypes.c_int32),
                ("manufacturer", ctypes.c_uint16 * 260),
                ("product", ctypes.c_uint16 * 260),
                ("serialnumber", ctypes.c_uint16 * 260),
                ("bus_container_id", _Guid),
            ]

        class _DeviceCreateParams(ctypes.Structure):
            _fields_ = [("desc", _DeviceDesc), ("device", ctypes.c_uint64)]

        class _DeviceHandleParams(ctypes.Structure):
            _fields_ = [("device", ctypes.c_uint64)]

        class _DeviceDescriptorParams(ctypes.Structure):
            _fields_ = [
                ("device", ctypes.c_uint64),
                ("buffer", ctypes.c_void_p),
                ("length", ctypes.c_uint32),
                ("out_length", ctypes.POINTER(ctypes.c_uint32)),
            ]

        class _HidXferPacket(ctypes.Structure):
            _fields_ = [
                ("reportBuffer", ctypes.c_void_p),
                ("reportBufferLen", ctypes.c_uint32),
                ("reportId", ctypes.c_ubyte),
            ]

        class _IoStatusBlock(ctypes.Structure):
            _fields_ = [("Status", ctypes.c_uint64), ("Information", ctypes.c_size_t)]

        class _DeviceReportParams(ctypes.Structure):
            _fields_ = [
                ("device", ctypes.c_uint64),
                ("packet", ctypes.POINTER(_HidXferPacket)),
                ("io", ctypes.POINTER(_IoStatusBlock)),
            ]

        class _ListEntry(ctypes.Structure):
            _fields_ = [("next", ctypes.c_void_p), ("prev", ctypes.c_void_p)]

        class _BusOptions(ctypes.Structure):
            _fields_ = [
                ("disable_sdl", ctypes.c_int32),
                ("disable_hidraw", ctypes.c_int32),
                ("disable_input", ctypes.c_int32),
                ("disable_udevd", ctypes.c_int32),
                ("split_controllers", ctypes.c_int32),
                ("map_controllers", ctypes.c_int32),
                ("mappings_count", ctypes.c_uint32),
                ("devices", _ListEntry),
                ("mappings", ctypes.c_void_p),
            ]

        self.assertEqual(ctypes.sizeof(_DeviceDesc), 1608)
        self.assertEqual(ctypes.sizeof(_DeviceCreateParams), 1616)
        self.assertEqual(ctypes.sizeof(_BusOptions), 56)

        # Verify synthetic mouse_create (slot 9) & keyboard_create (slot 10)
        for slot, exp_pid in ((9, 0x0001), (10, 0x0002)):
            cp = _DeviceCreateParams()
            self.assertEqual(funcs[slot](ctypes.byref(cp)), 0)
            self.assertEqual(cp.desc.vid, 0x845E)
            self.assertEqual(cp.desc.pid, exp_pid)
            self.assertNotEqual(cp.device, 0)

            hp = _DeviceHandleParams(cp.device)
            self.assertEqual(funcs[12](ctypes.byref(hp)), 0)  # device_start

            out_len = ctypes.c_uint32(0)
            dp_probe = _DeviceDescriptorParams(cp.device, None, 0, ctypes.pointer(out_len))
            self.assertEqual(funcs[13](ctypes.byref(dp_probe)), 0xC000_0023)  # STATUS_BUFFER_TOO_SMALL
            self.assertGreater(out_len.value, 10)
            dbuf = ctypes.create_string_buffer(out_len.value)
            dp_fill = _DeviceDescriptorParams(
                cp.device, ctypes.cast(dbuf, ctypes.c_void_p), out_len.value, ctypes.pointer(out_len)
            )
            self.assertEqual(funcs[13](ctypes.byref(dp_fill)), 0)
            # First byte is HID Usage Page item (0x06), last byte is End Collection (0xC0)
            self.assertEqual(dbuf.raw[0], 0x06)
            self.assertEqual(dbuf.raw[-1], 0xC0)

            rbuf = ctypes.create_string_buffer(8)
            pkt = _HidXferPacket(ctypes.cast(rbuf, ctypes.c_void_p), 8, 99)
            iosb = _IoStatusBlock(0, 123)
            rp = _DeviceReportParams(cp.device, ctypes.pointer(pkt), ctypes.pointer(iosb))
            for rslot in (14, 15, 16):
                self.assertEqual(funcs[rslot](ctypes.byref(rp)), 0)
                self.assertEqual(iosb.Status & 0xFFFF_FFFF, 0xC000_0002)
                self.assertEqual(iosb.Information, 0)

            self.assertEqual(funcs[11](ctypes.byref(hp)), 0)  # device_remove

        # Verify udev_init -> udev_stop -> udev_wait clean shutdown (with both subsystems disabled)
        opts = _BusOptions(disable_sdl=1, disable_hidraw=1, disable_input=1, disable_udevd=1)
        self.assertEqual(funcs[3](ctypes.byref(opts)), 0)
        self.assertEqual(funcs[5](None), 0)
        ev_buf = ctypes.create_string_buffer(65554)
        self.assertEqual(funcs[4](ctypes.cast(ev_buf, ctypes.c_void_p)), 0)

        # Verify udev_init with PROTON_DISABLE_HIDRAW=1 scans sysfs cleanly and stops cleanly
        old_dis = os.environ.get("PROTON_DISABLE_HIDRAW")
        os.environ["PROTON_DISABLE_HIDRAW"] = "1"
        try:
            opts2 = _BusOptions(disable_sdl=1, disable_hidraw=0, disable_input=0, disable_udevd=1)
            self.assertEqual(funcs[3](ctypes.byref(opts2)), 0)
            self.assertEqual(funcs[5](None), 0)
            while True:
                st = funcs[4](ctypes.cast(ev_buf, ctypes.c_void_p))
                if st == 0:
                    break
                self.assertEqual(st, 0x0000_0103)  # STATUS_PENDING
                ev_type = int.from_bytes(ev_buf.raw[0:4], "little")
                if ev_type == 2:  # BUS_EVENT_TYPE_DEVICE_CREATED
                    is_hidraw = int.from_bytes(ev_buf.raw[16 + 28 : 16 + 32], "little", signed=True)
                    dev_ptr = int.from_bytes(ev_buf.raw[8:16], "little")
                    self.assertEqual(is_hidraw, 0, "PROTON_DISABLE_HIDRAW=1 must suppress hidraw devices")
                    if dev_ptr:
                        self.assertEqual(funcs[11](ctypes.byref(_DeviceHandleParams(dev_ptr))), 0)
        finally:
            if old_dis is None:
                os.environ.pop("PROTON_DISABLE_HIDRAW", None)
            else:
                os.environ["PROTON_DISABLE_HIDRAW"] = old_dis

        # Verify uevent_fd POLLNVAL is disabled cleanly instead of spinning at 100% CPU
        nl_child = f"""
import ctypes, os, threading, time
lib = ctypes.CDLL({str(so_path)!r})
funcs = (ctypes.CFUNCTYPE(ctypes.c_uint32, ctypes.c_void_p) * 17).in_dll(lib, "__wine_unix_call_funcs")
class ListEntry(ctypes.Structure):
    _fields_ = [("next", ctypes.c_void_p), ("prev", ctypes.c_void_p)]
class BusOptions(ctypes.Structure):
    _fields_ = [
        ("disable_sdl", ctypes.c_int32),
        ("disable_hidraw", ctypes.c_int32),
        ("disable_input", ctypes.c_int32),
        ("disable_udevd", ctypes.c_int32),
        ("split_controllers", ctypes.c_int32),
        ("map_controllers", ctypes.c_int32),
        ("mappings_count", ctypes.c_uint32),
        ("devices", ListEntry),
        ("mappings", ctypes.c_void_p),
    ]
before = set(os.listdir("/proc/self/fd"))
opts = BusOptions(disable_sdl=1, disable_hidraw=1, disable_input=1, disable_udevd=0)
assert funcs[3](ctypes.byref(opts)) == 0
after = set(os.listdir("/proc/self/fd"))
nl_fds = []
for name in sorted(after - before):
    try:
        if os.readlink(f"/proc/self/fd/{{name}}").startswith("socket:["):
            nl_fds.append(int(name))
    except OSError:
        pass
ev_buf = ctypes.create_string_buffer(65554)
if nl_fds:
    os.close(nl_fds[0])
    res = []
    t = threading.Thread(target=lambda: res.append(funcs[4](ctypes.cast(ev_buf, ctypes.c_void_p))), daemon=True)
    cpu0 = time.process_time()
    t.start()
    time.sleep(0.15)
    cpu_delta = time.process_time() - cpu0
    assert funcs[5](None) == 0
    t.join(timeout=2.0)
    assert not t.is_alive() and res == [0], f"udev_wait failed to exit cleanly: alive={{t.is_alive()}} res={{res}}"
    assert cpu_delta < 0.05, f"udev_wait spun on POLLNVAL: cpu_delta={{cpu_delta:.4f}}s"
else:
    assert funcs[5](None) == 0
    assert funcs[4](ctypes.cast(ev_buf, ctypes.c_void_p)) == 0
"""
        subprocess.run([sys.executable, "-c", nl_child], check=True, timeout=5)

        # Ensure live sysfs walk stops at the device's own usb_device node
        usb_child = f"""
import ctypes, threading, time
lib = ctypes.CDLL({str(so_path)!r})
ENTRY = ctypes.CFUNCTYPE(ctypes.c_uint32, ctypes.c_void_p)
arr = (ctypes.c_void_p * 17).in_dll(lib, "__wine_unix_call_funcs")
funcs = [ENTRY(arr[i]) for i in range(17)]
class ListEntry(ctypes.Structure):
    _fields_ = [("next", ctypes.c_void_p), ("prev", ctypes.c_void_p)]
class BusOptions(ctypes.Structure):
    _fields_ = [
        ("disable_sdl", ctypes.c_int32), ("disable_hidraw", ctypes.c_int32),
        ("disable_input", ctypes.c_int32), ("disable_udevd", ctypes.c_int32),
        ("split_controllers", ctypes.c_int32), ("map_controllers", ctypes.c_int32),
        ("mappings_count", ctypes.c_uint32), ("devices", ListEntry), ("mappings", ctypes.c_void_p),
    ]
class DeviceDesc(ctypes.Structure):
    _fields_ = [
        ("vid", ctypes.c_uint32), ("pid", ctypes.c_uint32), ("version", ctypes.c_uint32),
        ("input", ctypes.c_uint32), ("uid", ctypes.c_uint32), ("bus_type", ctypes.c_uint32),
        ("is_gamepad", ctypes.c_int32), ("is_hidraw", ctypes.c_int32),
        ("manufacturer", ctypes.c_uint16 * 260), ("product", ctypes.c_uint16 * 260),
        ("serialnumber", ctypes.c_uint16 * 260), ("bus_container_id", ctypes.c_ubyte * 16),
    ]
class BusEvent(ctypes.Structure):
    _fields_ = [("event_type", ctypes.c_uint32), ("_pad", ctypes.c_uint32), ("device", ctypes.c_uint64), ("desc", DeviceDesc), ("extra", ctypes.c_ubyte * 1024)]
opts = BusOptions(disable_sdl=1, disable_hidraw=0, disable_input=0, disable_udevd=0)
assert funcs[3](ctypes.byref(opts)) == 0
ev = BusEvent()
threading.Thread(target=lambda: (time.sleep(0.15), funcs[5](None)), daemon=True).start()
while funcs[4](ctypes.byref(ev)) == 0x103:
    if ev.event_type == 2:
        prod = bytes(ev.desc.product).decode("utf-16-le").split("\\x00")[0]
        mfg = bytes(ev.desc.manufacturer).decode("utf-16-le").split("\\x00")[0]
        assert prod != "xHCI Host Controller", f"USB walk leaked root hub product: {{prod!r}}"
        assert "xhci-hcd" not in mfg, f"USB walk leaked root hub manufacturer: {{mfg!r}}"
"""
        subprocess.run([sys.executable, "-c", usb_child], check=True, timeout=5)

        # Run host Rust unit tests in unix/winebus/mappings.rs
        with tempfile.TemporaryDirectory() as tmp:
            test_bin = Path(tmp) / "test_winebus"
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
                    str(REPO_ROOT / "unix" / "winebus" / "mappings.rs"),
                    "-o",
                    str(test_bin),
                ],
                check=True,
            )
            subprocess.run([str(test_bin)], check=True)

    def test_winepipewire_abi_and_behavior(self) -> None:
        self.assertIn("winepipewire", self.built, "target 'winepipewire' not registered in build-rust-unix.py")
        so_path = self.built["winepipewire"]
        self.assertTrue(is_elf64_dyn(so_path), f"{so_path} is not ELF64 ET_DYN")
        self.assertLess(so_path.stat().st_size, 120 * 1024)
        needed = read_elf_needed(so_path)
        self.assertEqual(needed, {"libc.so.6"}, f"unexpected DT_NEEDED for winepipewire: {needed}")
        max_ver = read_max_glibc_version(so_path)
        self.assertTrue(
            max_ver is None or max_ver <= (2, 35),
            f"winepipewire.so requires GLIBC_{max_ver}, exceeding (2, 35)",
        )

        syms = read_dynsym_sizes(so_path)
        self.assertEqual(syms.get("__wine_unix_call_funcs"), 39 * 8)
        self.assertEqual(syms.get("__wine_unix_call_wow64_funcs"), 39 * 8)

        # Host Rust unit tests in ring.rs (lock-free SPSC + backend selection + quantum target)
        with tempfile.TemporaryDirectory() as tmp:
            test_bin = Path(tmp) / "test_pw_ring"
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
                    str(REPO_ROOT / "unix" / "winepipewire" / "ring.rs"),
                    "-o",
                    str(test_bin),
                ],
                check=True,
            )
            subprocess.run([str(test_bin)], check=True)

        # Struct layouts checked against Wine mmdevapi/unixlib.h
        class _Guid(ctypes.Structure):
            _fields_ = [
                ("Data1", ctypes.c_uint32),
                ("Data2", ctypes.c_uint16),
                ("Data3", ctypes.c_uint16),
                ("Data4", ctypes.c_ubyte * 8),
            ]

        class _PropKey(ctypes.Structure):
            _fields_ = [("fmtid", _Guid), ("pid", ctypes.c_uint32)]

        class _PropVariant(ctypes.Structure):
            _fields_ = [
                ("vt", ctypes.c_uint16),
                ("r1", ctypes.c_uint16),
                ("r2", ctypes.c_uint16),
                ("r3", ctypes.c_uint16),
                ("val", ctypes.c_uint64),
                ("extra", ctypes.c_uint64),
            ]

        class _WaveFormatEx(ctypes.Structure):
            _layout_ = "ms"
            _pack_ = 2
            _fields_ = [
                ("wFormatTag", ctypes.c_uint16),
                ("nChannels", ctypes.c_uint16),
                ("nSamplesPerSec", ctypes.c_uint32),
                ("nAvgBytesPerSec", ctypes.c_uint32),
                ("nBlockAlign", ctypes.c_uint16),
                ("wBitsPerSample", ctypes.c_uint16),
                ("cbSize", ctypes.c_uint16),
            ]

        class _WaveFormatExtensible(ctypes.Structure):
            _layout_ = "ms"
            _pack_ = 2
            _fields_ = [
                ("Format", _WaveFormatEx),
                ("wValidBitsPerSample", ctypes.c_uint16),
                ("dwChannelMask", ctypes.c_uint32),
                ("SubFormat", _Guid),
            ]

        class _TestConnectParams(ctypes.Structure):
            _fields_ = [("name", ctypes.c_void_p), ("priority", ctypes.c_int32)]

        class _GetEndpointIdsParams(ctypes.Structure):
            _fields_ = [
                ("flow", ctypes.c_uint32),
                ("endpoints", ctypes.c_void_p),
                ("size", ctypes.c_uint32),
                ("result", ctypes.c_uint32),
                ("num", ctypes.c_uint32),
                ("default_idx", ctypes.c_uint32),
            ]

        class _GetMixFormatParams(ctypes.Structure):
            _fields_ = [
                ("device", ctypes.c_char_p),
                ("flow", ctypes.c_uint32),
                ("fmt", ctypes.POINTER(_WaveFormatExtensible)),
                ("result", ctypes.c_uint32),
            ]

        class _GetDevicePeriodParams(ctypes.Structure):
            _fields_ = [
                ("device", ctypes.c_char_p),
                ("flow", ctypes.c_uint32),
                ("result", ctypes.c_uint32),
                ("def_period", ctypes.POINTER(ctypes.c_int64)),
                ("min_period", ctypes.POINTER(ctypes.c_int64)),
            ]

        class _IsFormatSupportedParams(ctypes.Structure):
            _fields_ = [
                ("device", ctypes.c_char_p),
                ("flow", ctypes.c_uint32),
                ("share", ctypes.c_uint32),
                ("fmt_in", ctypes.c_void_p),
                ("result", ctypes.c_uint32),
            ]

        class _CreateStreamParams(ctypes.Structure):
            _fields_ = [
                ("name", ctypes.c_void_p),
                ("device", ctypes.c_char_p),
                ("flow", ctypes.c_uint32),
                ("share", ctypes.c_uint32),
                ("flags", ctypes.c_uint32),
                ("duration", ctypes.c_int64),
                ("period", ctypes.c_int64),
                ("fmt", ctypes.c_void_p),
                ("result", ctypes.c_uint32),
                ("channel_count", ctypes.POINTER(ctypes.c_uint32)),
                ("stream", ctypes.POINTER(ctypes.c_uint64)),
                ("category", ctypes.c_uint32),
            ]

        class _StreamU32Out(ctypes.Structure):
            _fields_ = [
                ("stream", ctypes.c_uint64),
                ("result", ctypes.c_uint32),
                ("out", ctypes.POINTER(ctypes.c_uint32)),
            ]

        class _StreamU64Out(ctypes.Structure):
            _fields_ = [
                ("stream", ctypes.c_uint64),
                ("result", ctypes.c_uint32),
                ("out", ctypes.POINTER(ctypes.c_uint64)),
            ]

        class _StreamResult(ctypes.Structure):
            _fields_ = [("stream", ctypes.c_uint64), ("result", ctypes.c_uint32)]

        class _GetRenderBufferParams(ctypes.Structure):
            _fields_ = [
                ("stream", ctypes.c_uint64),
                ("frames", ctypes.c_uint32),
                ("result", ctypes.c_uint32),
                ("data", ctypes.POINTER(ctypes.c_void_p)),
            ]

        class _ReleaseRenderBufferParams(ctypes.Structure):
            _fields_ = [
                ("stream", ctypes.c_uint64),
                ("written_frames", ctypes.c_uint32),
                ("flags", ctypes.c_uint32),
                ("result", ctypes.c_uint32),
            ]

        class _GetPositionParams(ctypes.Structure):
            _fields_ = [
                ("stream", ctypes.c_uint64),
                ("device", ctypes.c_int32),
                ("result", ctypes.c_uint32),
                ("pos", ctypes.POINTER(ctypes.c_uint64)),
                ("qpctime", ctypes.POINTER(ctypes.c_uint64)),
            ]

        class _SetVolumesParams(ctypes.Structure):
            _fields_ = [
                ("stream", ctypes.c_uint64),
                ("master_volume", ctypes.c_float),
                ("volumes", ctypes.POINTER(ctypes.c_float)),
                ("session_volumes", ctypes.POINTER(ctypes.c_float)),
            ]

        class _GetPropValueParams(ctypes.Structure):
            _fields_ = [
                ("device", ctypes.c_char_p),
                ("flow", ctypes.c_uint32),
                ("guid", ctypes.POINTER(_Guid)),
                ("prop", ctypes.POINTER(_PropKey)),
                ("result", ctypes.c_uint32),
                ("value", ctypes.POINTER(_PropVariant)),
                ("buffer", ctypes.c_void_p),
                ("buffer_size", ctypes.POINTER(ctypes.c_uint32)),
            ]

        class _WaitEndpointChangeParams(ctypes.Structure):
            _fields_ = [
                ("generation", ctypes.c_uint64),
                ("disconnect_generation", ctypes.c_uint64),
                ("timeout_ms", ctypes.c_uint32),
                ("quit", ctypes.c_int32),
                ("result", ctypes.c_uint32),
                ("default_changed", ctypes.c_uint32),
            ]

        class _GetDisconnectReasonParams(ctypes.Structure):
            _fields_ = [
                ("stream", ctypes.c_uint64),
                ("result", ctypes.c_uint32),
                ("reason", ctypes.c_uint32),
            ]

        class _LoopbackParams(ctypes.Structure):
            _fields_ = [
                ("name", ctypes.c_void_p),
                ("device", ctypes.c_char_p),
                ("ret_device", ctypes.c_void_p),
                ("ret_device_len", ctypes.c_uint32),
                ("result", ctypes.c_uint32),
            ]

        self.assertEqual(ctypes.sizeof(_WaveFormatEx), 18)
        self.assertEqual(ctypes.sizeof(_WaveFormatExtensible), 40)
        self.assertEqual(ctypes.sizeof(_CreateStreamParams), 88)
        self.assertEqual(ctypes.sizeof(_GetPropValueParams), 64)

        lib = ctypes.CDLL(str(so_path))
        funcs = load_entry_table(lib, "__wine_unix_call_funcs", 39)
        wow_funcs = load_entry_table(lib, "__wine_unix_call_wow64_funcs", 39)

        # process_attach (slot 0)
        self.assertEqual(funcs[0](None), 0)

        # midi_get_driver (slot 30) returns empty UTF-16 string; slots 31..36 succeed cleanly
        midi_buf = ctypes.create_string_buffer(b"\xff" * 128, 128)
        self.assertEqual(funcs[30](ctypes.cast(midi_buf, ctypes.c_void_p)), 0)
        self.assertEqual(midi_buf.raw[:2], b"\x00\x00")
        midi_buf2 = ctypes.create_string_buffer(b"\xaa" * 128, 128)
        self.assertEqual(wow_funcs[30](ctypes.cast(midi_buf2, ctypes.c_void_p)), 0)
        self.assertEqual(midi_buf2.raw[:2], b"\x00\x00")
        for idx in range(31, 37):
            self.assertEqual(funcs[idx](None), 0)
            self.assertEqual(wow_funcs[idx](None), 0)

        # test_connect (slot 27) succeeds on host (PipeWire / Pulse / ALSA)
        tc = _TestConnectParams(None, -1)
        self.assertEqual(funcs[27](ctypes.byref(tc)), 0)
        self.assertEqual(tc.priority, 3)  # Priority_Preferred

        # get_endpoint_ids (slot 4) probe + fill for eRender (0)
        ep_probe = _GetEndpointIdsParams(0, None, 0, 0, 0, 0)
        self.assertEqual(funcs[4](ctypes.byref(ep_probe)), 0)
        self.assertGreaterEqual(ep_probe.num, 1)
        self.assertEqual(ep_probe.result, 0x8007_007A)  # ERROR_INSUFFICIENT_BUFFER
        ep_buf = ctypes.create_string_buffer(ep_probe.size)
        ep_fill = _GetEndpointIdsParams(0, ctypes.cast(ep_buf, ctypes.c_void_p), ep_probe.size, 0, 0, 0)
        self.assertEqual(funcs[4](ctypes.byref(ep_fill)), 0)
        self.assertEqual(ep_fill.result, 0)
        self.assertEqual(ep_fill.num, ep_probe.num)

        # Verify default_idx selects an endpoint whose friendly name is "Default Output"
        self.assertLess(ep_fill.default_idx, ep_fill.num)
        def_ep_off = ep_fill.default_idx * 8
        def_name_off = int.from_bytes(ep_buf.raw[def_ep_off : def_ep_off + 4], "little")
        def_dev_off = int.from_bytes(ep_buf.raw[def_ep_off + 4 : def_ep_off + 8], "little")
        def_name = ep_buf.raw[def_name_off:def_dev_off].decode("utf-16-le").rstrip("\x00")
        self.assertEqual(def_name, "Default Output")

        # Extract default endpoint device string
        nul = ep_buf.raw.index(b"\x00", def_dev_off)
        first_dev = ep_buf.raw[def_dev_off:nul]

        # get_mix_format (slot 16)
        wfx = _WaveFormatExtensible()
        gmf = _GetMixFormatParams(first_dev, 0, ctypes.pointer(wfx), 0x8000_4005)
        self.assertEqual(funcs[16](ctypes.byref(gmf)), 0)
        self.assertEqual(gmf.result, 0)
        self.assertGreaterEqual(wfx.Format.nSamplesPerSec, 8000)
        self.assertGreaterEqual(wfx.Format.nChannels, 1)

        # get_device_period (slot 17)
        def_p = ctypes.c_int64(0)
        min_p = ctypes.c_int64(0)
        gdp = _GetDevicePeriodParams(first_dev, 0, 0x8000_4005, ctypes.pointer(def_p), ctypes.pointer(min_p))
        self.assertEqual(funcs[17](ctypes.byref(gdp)), 0)
        self.assertEqual(gdp.result, 0)
        self.assertGreater(def_p.value, 0)
        self.assertGreater(min_p.value, 0)
        self.assertLessEqual(min_p.value, def_p.value)

        # is_format_supported (slot 14): reject exclusive, accept mix format in shared mode
        wfx_ptr = ctypes.cast(ctypes.byref(wfx), ctypes.c_void_p)
        ifs_ex = _IsFormatSupportedParams(first_dev, 0, 1, wfx_ptr, 0)
        self.assertEqual(funcs[14](ctypes.byref(ifs_ex)), 0)
        self.assertEqual(ifs_ex.result, 0x8889_000E)  # AUDCLNT_E_EXCLUSIVE_MODE_NOT_ALLOWED
        ifs_sh = _IsFormatSupportedParams(first_dev, 0, 0, wfx_ptr, 1)
        self.assertEqual(funcs[14](ctypes.byref(ifs_sh)), 0)
        self.assertEqual(ifs_sh.result, 0)

        # get_prop_value (slot 29) for PKEY_AudioEndpoint_FormFactor
        ep_guid = _Guid(0x1DA5D803, 0xD492, 0x4EDD, (ctypes.c_ubyte * 8)(0x8C, 0x23, 0xE0, 0xC0, 0xFF, 0xEE, 0x7F, 0x0E))
        pkey_form = _PropKey(ep_guid, 0)
        pv = _PropVariant()
        bsz = ctypes.c_uint32(0)
        gpv = _GetPropValueParams(first_dev, 0, ctypes.pointer(ep_guid), ctypes.pointer(pkey_form), 1, ctypes.pointer(pv), None, ctypes.pointer(bsz))
        self.assertEqual(funcs[29](ctypes.byref(gpv)), 0)
        self.assertEqual(gpv.result, 0)
        self.assertEqual(pv.vt, 19)  # VT_UI4

        # get_loopback_capture_device (slot 15)
        lb_buf = ctypes.create_string_buffer(256)
        lb = _LoopbackParams(None, b"", ctypes.cast(lb_buf, ctypes.c_void_p), 256, 1)
        self.assertEqual(funcs[15](ctypes.byref(lb)), 0)
        self.assertEqual(lb.result, 0)

        # wait_endpoint_change (slot 37) with timeout_ms=0 and short live watch wait
        wec = _WaitEndpointChangeParams(0, 0, 0, 1, 1, 9)
        self.assertEqual(funcs[37](ctypes.byref(wec)), 0)
        self.assertEqual(wec.result, 0)
        self.assertEqual(wec.quit, 0)

        # Full render stream lifecycle (slots 2, 5, 6, 7, 8, 9, 10, 11, 18, 19, 20, 22, 23, 24, 28, 38, 3)
        self.assertEqual(funcs[2](None), 0)  # main_loop_start
        wec_wait = _WaitEndpointChangeParams(wec.generation, wec.disconnect_generation, 50, 1, 9, 9)
        self.assertEqual(funcs[37](ctypes.byref(wec_wait)), 0)
        self.assertIn(wec_wait.result, (0, 1))  # S_OK (event) or S_FALSE (timeout)
        self.assertEqual(wec_wait.quit, 0)
        ch_out = ctypes.c_uint32(0)
        sh_out = ctypes.c_uint64(0)
        app_name = ctypes.create_unicode_buffer("rust_pw_test")
        cs = _CreateStreamParams(
            ctypes.cast(app_name, ctypes.c_void_p),
            b"",
            0,  # eRender
            0,  # SHARED
            0,
            1_000_000,  # 100 ms duration
            0,          # let driver pick 256-frame quantum target
            wfx_ptr,
            1,
            ctypes.pointer(ch_out),
            ctypes.pointer(sh_out),
            0,
        )
        self.assertEqual(funcs[5](ctypes.byref(cs)), 0)
        self.assertEqual(cs.result, 0)
        self.assertNotEqual(sh_out.value, 0)
        self.assertEqual(ch_out.value, wfx.Format.nChannels)

        bs = ctypes.c_uint32(0)
        self.assertEqual(funcs[18](ctypes.byref(_StreamU32Out(sh_out.value, 1, ctypes.pointer(bs)))), 0)
        self.assertGreater(bs.value, 0)

        lat = ctypes.c_uint64(0)
        self.assertEqual(funcs[19](ctypes.byref(_StreamU64Out(sh_out.value, 1, ctypes.pointer(lat)))), 0)
        self.assertGreater(lat.value, 0)

        pad = ctypes.c_uint32(999)
        self.assertEqual(funcs[20](ctypes.byref(_StreamU32Out(sh_out.value, 1, ctypes.pointer(pad)))), 0)
        self.assertEqual(pad.value, 0)

        freq = ctypes.c_uint64(0)
        self.assertEqual(funcs[22](ctypes.byref(_StreamU64Out(sh_out.value, 1, ctypes.pointer(freq)))), 0)
        self.assertEqual(freq.value, wfx.Format.nSamplesPerSec * wfx.Format.nBlockAlign)

        vols = (ctypes.c_float * wfx.Format.nChannels)(*([0.25] * wfx.Format.nChannels))
        svols = (ctypes.c_float * wfx.Format.nChannels)(*([1.0] * wfx.Format.nChannels))
        self.assertEqual(funcs[24](ctypes.byref(_SetVolumesParams(sh_out.value, 1.0, vols, svols))), 0)

        buf_ptr = ctypes.c_void_p(0)
        grb = _GetRenderBufferParams(sh_out.value, 256, 1, ctypes.pointer(buf_ptr))
        self.assertEqual(funcs[10](ctypes.byref(grb)), 0)
        self.assertEqual(grb.result, 0)
        self.assertNotEqual(buf_ptr.value, 0)

        rrb = _ReleaseRenderBufferParams(sh_out.value, 256, 2, 1)  # SILENT
        self.assertEqual(funcs[11](ctypes.byref(rrb)), 0)
        self.assertEqual(rrb.result, 0)

        st_res = _StreamResult(sh_out.value, 9)
        self.assertEqual(funcs[7](ctypes.byref(st_res)), 0)  # start
        self.assertEqual(st_res.result, 0)
        ist = _StreamResult(sh_out.value, 9)
        self.assertEqual(funcs[28](ctypes.byref(ist)), 0)  # is_started -> S_OK
        self.assertEqual(ist.result, 0)

        pos = ctypes.c_uint64(0)
        qpc = ctypes.c_uint64(0)
        gp = _GetPositionParams(sh_out.value, 0, 1, ctypes.pointer(pos), ctypes.pointer(qpc))
        self.assertEqual(funcs[23](ctypes.byref(gp)), 0)
        self.assertEqual(gp.result, 0)

        # Drain live audio briefly so clock_lastpos watermark is non-zero, then verify
        # interleaving device=0 (bytes) and device=1 (frames) keeps units consistent.
        import time as _time
        deadline = _time.monotonic() + 0.5
        while pos.value == 0 and _time.monotonic() < deadline:
            _time.sleep(0.01)
            self.assertEqual(funcs[23](ctypes.byref(gp)), 0)
            self.assertEqual(gp.result, 0)
        self.assertGreater(pos.value, 0, "expected live render stream to advance clock position")

        dr = _GetDisconnectReasonParams(sh_out.value, 9, 9)
        self.assertEqual(funcs[38](ctypes.byref(dr)), 0)
        self.assertEqual(dr.result, 1)  # S_FALSE

        self.assertEqual(funcs[8](ctypes.byref(st_res)), 0)  # stop
        self.assertEqual(st_res.result, 0)
        self.assertEqual(funcs[28](ctypes.byref(ist)), 0)  # is_started -> S_FALSE
        self.assertEqual(ist.result, 1)

        frame_size = wfx.Format.nBlockAlign
        pos_b1 = ctypes.c_uint64(0)
        pos_f = ctypes.c_uint64(0)
        pos_b2 = ctypes.c_uint64(0)
        gp_b1 = _GetPositionParams(sh_out.value, 0, 1, ctypes.pointer(pos_b1), ctypes.pointer(qpc))
        gp_f = _GetPositionParams(sh_out.value, 1, 1, ctypes.pointer(pos_f), ctypes.pointer(qpc))
        gp_b2 = _GetPositionParams(sh_out.value, 0, 1, ctypes.pointer(pos_b2), ctypes.pointer(qpc))
        self.assertEqual(funcs[23](ctypes.byref(gp_b1)), 0)
        self.assertEqual(gp_b1.result, 0)
        self.assertGreater(pos_b1.value, 0)
        self.assertEqual(funcs[23](ctypes.byref(gp_f)), 0)
        self.assertEqual(gp_f.result, 0)
        self.assertEqual(pos_f.value, pos_b1.value // frame_size)
        self.assertEqual(funcs[23](ctypes.byref(gp_b2)), 0)
        self.assertEqual(gp_b2.result, 0)
        self.assertEqual(pos_b2.value, pos_b1.value)

        # Live non-null WoW64 MAP_32BIT ABI tests for slots 18..25
        libc = ctypes.CDLL("libc.so.6")
        libc.mmap.restype = ctypes.c_void_p
        libc.mmap.argtypes = [
            ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int,
            ctypes.c_int, ctypes.c_int, ctypes.c_long,
        ]
        libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        arena = libc.mmap(None, 65536, 3, 0x62, -1, 0)  # PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS|MAP_32BIT
        if arena and arena != ctypes.c_void_p(-1).value and arena + 65536 <= 0x1_0000_0000:
            try:
                class _StreamU32Out32(ctypes.Structure):
                    _fields_ = [("stream", ctypes.c_uint64), ("result", ctypes.c_uint32), ("ptr", ctypes.c_uint32)]

                class _GetPositionParams32(ctypes.Structure):
                    _fields_ = [
                        ("stream", ctypes.c_uint64),
                        ("device", ctypes.c_int32),
                        ("result", ctypes.c_uint32),
                        ("pos", ctypes.c_uint32),
                        ("qpctime", ctypes.c_uint32),
                    ]

                class _SetVolumesParams32(ctypes.Structure):
                    _fields_ = [
                        ("stream", ctypes.c_uint64),
                        ("master_volume", ctypes.c_float),
                        ("volumes", ctypes.c_uint32),
                        ("session_volumes", ctypes.c_uint32),
                    ]

                class _SetEventHandleParams32(ctypes.Structure):
                    _fields_ = [("stream", ctypes.c_uint64), ("event", ctypes.c_uint32), ("result", ctypes.c_uint32)]

                p_bs = arena
                p_lat = arena + 16
                p_pad = arena + 32
                p_pkt = arena + 48
                p_freq = arena + 64
                p_pos = arena + 80
                p_qpc = arena + 96
                p_vols = arena + 128
                p_svols = arena + 256
                p_arg = arena + 512

                # Slot 18: get_buffer_size
                a18 = _StreamU32Out32.from_address(p_arg)
                a18.stream, a18.result, a18.ptr = sh_out.value, 9, p_bs
                self.assertEqual(wow_funcs[18](ctypes.c_void_p(p_arg)), 0)
                self.assertEqual(a18.result, 0)
                self.assertEqual(ctypes.c_uint32.from_address(p_bs).value, bs.value)

                # Slot 19: get_latency
                a19 = _StreamU32Out32.from_address(p_arg)
                a19.stream, a19.result, a19.ptr = sh_out.value, 9, p_lat
                self.assertEqual(wow_funcs[19](ctypes.c_void_p(p_arg)), 0)
                self.assertEqual(a19.result, 0)
                self.assertEqual(ctypes.c_int64.from_address(p_lat).value, lat.value)

                # Slot 20: get_current_padding
                ctypes.c_uint32.from_address(p_pad).value = 0xDEAD_BEEF
                a20 = _StreamU32Out32.from_address(p_arg)
                a20.stream, a20.result, a20.ptr = sh_out.value, 9, p_pad
                self.assertEqual(wow_funcs[20](ctypes.c_void_p(p_arg)), 0)
                self.assertEqual(a20.result, 0)
                self.assertLessEqual(ctypes.c_uint32.from_address(p_pad).value, bs.value)

                # Slot 21: get_next_packet_size
                ctypes.c_uint32.from_address(p_pkt).value = 0xDEAD_BEEF
                a21 = _StreamU32Out32.from_address(p_arg)
                a21.stream, a21.result, a21.ptr = sh_out.value, 9, p_pkt
                self.assertEqual(wow_funcs[21](ctypes.c_void_p(p_arg)), 0)
                self.assertEqual(a21.result, 0)
                self.assertLessEqual(ctypes.c_uint32.from_address(p_pkt).value, bs.value)

                # Slot 22: get_frequency
                a22 = _StreamU32Out32.from_address(p_arg)
                a22.stream, a22.result, a22.ptr = sh_out.value, 9, p_freq
                self.assertEqual(wow_funcs[22](ctypes.c_void_p(p_arg)), 0)
                self.assertEqual(a22.result, 0)
                self.assertEqual(ctypes.c_uint64.from_address(p_freq).value, freq.value)

                # Slot 23: get_position (both device=0 bytes and device=1 frames)
                a23 = _GetPositionParams32.from_address(p_arg)
                a23.stream, a23.device, a23.result, a23.pos, a23.qpctime = sh_out.value, 0, 9, p_pos, p_qpc
                self.assertEqual(wow_funcs[23](ctypes.c_void_p(p_arg)), 0)
                self.assertEqual(a23.result, 0)
                self.assertEqual(ctypes.c_uint64.from_address(p_pos).value, pos_b1.value)
                self.assertGreater(ctypes.c_uint64.from_address(p_qpc).value, 0)
                a23.device, a23.result = 1, 9
                self.assertEqual(wow_funcs[23](ctypes.c_void_p(p_arg)), 0)
                self.assertEqual(a23.result, 0)
                self.assertEqual(ctypes.c_uint64.from_address(p_pos).value, pos_b1.value // frame_size)

                # Slot 24: set_volumes
                ch_count = wfx.Format.nChannels
                for i in range(ch_count):
                    ctypes.c_float.from_address(p_vols + i * 4).value = 0.5
                    ctypes.c_float.from_address(p_svols + i * 4).value = 0.8
                a24 = _SetVolumesParams32.from_address(p_arg)
                a24.stream, a24.master_volume, a24.volumes, a24.session_volumes = sh_out.value, 1.0, p_vols, p_svols
                self.assertEqual(wow_funcs[24](ctypes.c_void_p(p_arg)), 0)

                # Slot 25: set_event_handle on non-EVENTCALLBACK stream -> AUDCLNT_E_EVENTHANDLE_NOT_EXPECTED
                a25 = _SetEventHandleParams32.from_address(p_arg)
                a25.stream, a25.event, a25.result = sh_out.value, 0x1234, 9
                self.assertEqual(wow_funcs[25](ctypes.c_void_p(p_arg)), 0)
                self.assertEqual(a25.result, 0x8889_0011)

                # Slot 25: set_event_handle on EVENTCALLBACK stream -> S_OK, then duplicate -> ERROR_INVALID_NAME
                ev_ch = ctypes.c_uint32(0)
                ev_sh = ctypes.c_uint64(0)
                cs_ev = _CreateStreamParams(
                    ctypes.cast(app_name, ctypes.c_void_p),
                    b"",
                    0,
                    0,
                    0x0004_0000,  # AUDCLNT_STREAMFLAGS_EVENTCALLBACK
                    1_000_000,
                    0,
                    wfx_ptr,
                    1,
                    ctypes.pointer(ev_ch),
                    ctypes.pointer(ev_sh),
                    0,
                )
                self.assertEqual(funcs[5](ctypes.byref(cs_ev)), 0)
                self.assertEqual(cs_ev.result, 0)
                try:
                    a25.stream, a25.event, a25.result = ev_sh.value, 0x1234, 9
                    self.assertEqual(wow_funcs[25](ctypes.c_void_p(p_arg)), 0)
                    self.assertEqual(a25.result, 0)
                    a25.result = 9
                    self.assertEqual(wow_funcs[25](ctypes.c_void_p(p_arg)), 0)
                    self.assertEqual(a25.result, 0x8007_007B)
                finally:
                    ev_rel = _StreamResult(ev_sh.value, 9)
                    self.assertEqual(funcs[6](ctypes.byref(ev_rel)), 0)
                    self.assertEqual(ev_rel.result, 0)
            finally:
                libc.munmap(ctypes.c_void_p(arena), 65536)
        else:
            self.fail("MAP_32BIT mmap arena unavailable for WoW64 slots 18..25 test")

        self.assertEqual(funcs[9](ctypes.byref(st_res)), 0)  # reset
        self.assertEqual(st_res.result, 0)
        self.assertEqual(funcs[6](ctypes.byref(st_res)), 0)  # release_stream
        self.assertEqual(st_res.result, 0)
        self.assertEqual(funcs[3](None), 0)  # main_loop_stop
        self.assertEqual(funcs[1](None), 0)  # process_detach

        # Null guards for WoW64 & native entry points
        self.assertEqual(funcs[4](None), 0xC000_000D)
        self.assertEqual(wow_funcs[4](None), 0xC000_000D)
        self.assertEqual(wow_funcs[27](None), 0xC000_000D)
        self.assertEqual(wow_funcs[30](None), 0xC000_000D)

        # Isolated subprocess tests for WINE_AUDIO_DRIVER=pulse|alsa (lazy dlopen check)
        for drv in ("pulse", "alsa"):
            env = os.environ.copy()
            env["WINE_AUDIO_DRIVER"] = drv
            child = f"""
import ctypes, os
lib = ctypes.CDLL({str(so_path)!r})
ENTRY = ctypes.CFUNCTYPE(ctypes.c_uint32, ctypes.c_void_p)
arr = (ctypes.c_void_p * 39).in_dll(lib, "__wine_unix_call_funcs")
funcs = [ENTRY(arr[i]) for i in range(39)]
class TC(ctypes.Structure):
    _fields_ = [("name", ctypes.c_void_p), ("priority", ctypes.c_int32)]
assert funcs[0](None) == 0
tc = TC(None, -1)
assert funcs[27](ctypes.byref(tc)) == 0
assert tc.priority == 3, f"driver={drv!r} priority={{tc.priority}}"
class GEI(ctypes.Structure):
    _fields_ = [("flow", ctypes.c_uint32), ("eps", ctypes.c_void_p), ("sz", ctypes.c_uint32), ("res", ctypes.c_uint32), ("num", ctypes.c_uint32), ("def_idx", ctypes.c_uint32)]
gei = GEI(0, None, 0, 0, 0, 0)
assert funcs[4](ctypes.byref(gei)) == 0 and gei.num == 1
eb = ctypes.create_string_buffer(gei.sz)
gei2 = GEI(0, ctypes.cast(eb, ctypes.c_void_p), gei.sz, 0, 0, 0)
assert funcs[4](ctypes.byref(gei2)) == 0 and gei2.res == 0
name_off = int.from_bytes(eb.raw[0:4], "little")
dev_off = int.from_bytes(eb.raw[4:8], "little")
ep_name = eb.raw[name_off:dev_off].decode("utf-16-le").rstrip("\\x00")
expected_label = "PulseAudio Output" if {drv!r} == "pulse" else "ALSA Output"
assert ep_name == expected_label, f"driver={drv!r} got {{ep_name!r}}"
maps = open("/proc/self/maps").read()
if {drv!r} == "pulse":
    assert "libpulse.so" in maps, "pulse did not dlopen libpulse"
    assert "libpipewire-0.3.so" not in maps, "pulse unexpectedly dlopened libpipewire"
else:
    assert "libasound.so" in maps, "alsa did not dlopen libasound"
class WFX(ctypes.Structure):
    _layout_ = "ms"
    _pack_ = 2
    _fields_ = [("tag", ctypes.c_uint16), ("ch", ctypes.c_uint16), ("rate", ctypes.c_uint32), ("avg", ctypes.c_uint32), ("align", ctypes.c_uint16), ("bits", ctypes.c_uint16), ("cb", ctypes.c_uint16)]
class CS(ctypes.Structure):
    _fields_ = [("name", ctypes.c_void_p), ("dev", ctypes.c_char_p), ("flow", ctypes.c_uint32), ("share", ctypes.c_uint32), ("flags", ctypes.c_uint32), ("dur", ctypes.c_int64), ("per", ctypes.c_int64), ("fmt", ctypes.c_void_p), ("res", ctypes.c_uint32), ("ch", ctypes.POINTER(ctypes.c_uint32)), ("st", ctypes.POINTER(ctypes.c_uint64)), ("cat", ctypes.c_uint32)]
class GRB(ctypes.Structure):
    _fields_ = [("st", ctypes.c_uint64), ("frames", ctypes.c_uint32), ("res", ctypes.c_uint32), ("data", ctypes.POINTER(ctypes.c_void_p))]
class RRB(ctypes.Structure):
    _fields_ = [("st", ctypes.c_uint64), ("frames", ctypes.c_uint32), ("flags", ctypes.c_uint32), ("res", ctypes.c_uint32)]
class SR(ctypes.Structure):
    _fields_ = [("st", ctypes.c_uint64), ("res", ctypes.c_uint32)]
wfx = WFX(3, 2, 48000, 48000*8, 8, 32, 0)
ch, st = ctypes.c_uint32(0), ctypes.c_uint64(0)
cs = CS(None, b"default", 0, 0, 0, 1_000_000, 0, ctypes.cast(ctypes.byref(wfx), ctypes.c_void_p), 1, ctypes.pointer(ch), ctypes.pointer(st), 0)
assert funcs[5](ctypes.byref(cs)) == 0 and cs.res == 0, f"driver={drv!r} create_stream hr={{cs.res:#x}}"
bp = ctypes.c_void_p(0)
grb = GRB(st.value, 256, 1, ctypes.pointer(bp))
assert funcs[10](ctypes.byref(grb)) == 0 and grb.res == 0 and bp.value
assert funcs[11](ctypes.byref(RRB(st.value, 256, 2, 1))) == 0
sr = SR(st.value, 9)
assert funcs[7](ctypes.byref(sr)) == 0 and sr.res == 0
assert funcs[8](ctypes.byref(sr)) == 0 and sr.res == 0
assert funcs[9](ctypes.byref(sr)) == 0 and sr.res == 0
assert funcs[6](ctypes.byref(sr)) == 0 and sr.res == 0
assert funcs[1](None) == 0
"""
            subprocess.run([sys.executable, "-c", child], env=env, check=True)

        # Isolated subprocess test for local-scope fake ntdll.so (prevents SONAME collision)
        with tempfile.TemporaryDirectory() as tmp:
            fake_c = Path(tmp) / "fake_ntdll.c"
            fake_so = Path(tmp) / "ntdll.so"
            fake_c.write_text(
                r"""#include <stdint.h>
#include <stdlib.h>
#include <string.h>
static int alloc_calls, free_calls, qpc_calls, sysinfo_calls;
uint32_t NtQuerySystemInformation(uint32_t cls, void *info, uint32_t len, uint32_t *ret) {
    if (cls == 62 && info && len >= 64) {
        uint64_t high = 0x000000007ffeffffULL;
        memcpy((uint8_t *)info + 40, &high, 8);
        sysinfo_calls++;
        if (ret) *ret = 64;
        return 0;
    }
    return 0xC000000D;
}
uint32_t NtAllocateVirtualMemory(void *proc, void **base, uintptr_t zero_bits, uintptr_t *size, uint32_t typ, uint32_t prot) {
    (void)proc; (void)zero_bits; (void)typ; (void)prot;
    if (!base || !size || !*size) return 0xC000000D;
    void *p = calloc(1, *size);
    if (!p) return 0xC0000017;
    *base = p;
    alloc_calls++;
    return 0;
}
uint32_t NtFreeVirtualMemory(void *proc, void **base, uintptr_t *size, uint32_t free_type) {
    (void)proc; (void)size; (void)free_type;
    if (!base) return 0xC000000D;
    free(*base);
    *base = NULL;
    free_calls++;
    return 0;
}
uint32_t NtQueryPerformanceCounter(int64_t *ctr, int64_t *freq) {
    if (ctr) *ctr = 123456789LL;
    if (freq) *freq = 10000000LL;
    qpc_calls++;
    return 0;
}
uint32_t NtClose(void *h) { (void)h; return 0; }
uint32_t NtDelayExecution(uint8_t a, const int64_t *d) { (void)a; (void)d; return 0; }
uint32_t NtSetEvent(void *h, int32_t *prev) { (void)h; (void)prev; return 0; }
uint32_t NtSetInformationThread(void *h, uint32_t c, const void *i, uint32_t l) { (void)h; (void)c; (void)i; (void)l; return 0; }
uint32_t NtWaitForSingleObject(void *h, uint8_t a, const int64_t *t) { (void)h; (void)a; (void)t; return 0; }
void RtlInitUnicodeString(void *dst, const uint16_t *src) { (void)dst; (void)src; }
int test_get_counts(int idx) {
    return idx == 0 ? alloc_calls : idx == 1 ? free_calls : idx == 2 ? qpc_calls : sysinfo_calls;
}
""",
                encoding="utf-8",
            )
            subprocess.run(
                ["clang", "-shared", "-fPIC", "-Wl,-soname,ntdll.so", str(fake_c), "-o", str(fake_so)],
                check=True,
            )
            nt_child = f"""
import ctypes, signal
nt = ctypes.CDLL({str(fake_so)!r})
lib = ctypes.CDLL({str(so_path)!r})
ENTRY = ctypes.CFUNCTYPE(ctypes.c_uint32, ctypes.c_void_p)
wow_arr = (ctypes.c_void_p * 39).in_dll(lib, "__wine_unix_call_wow64_funcs")
wow = [ENTRY(wow_arr[i]) for i in range(39)]
arr = (ctypes.c_void_p * 39).in_dll(lib, "__wine_unix_call_funcs")
funcs = [ENTRY(arr[i]) for i in range(39)]
assert wow[0](None) == 0
assert nt.test_get_counts(3) == 1
class TC(ctypes.Structure):
    _fields_ = [("name", ctypes.c_void_p), ("priority", ctypes.c_int32)]
tc = TC(None, -1)
assert funcs[27](ctypes.byref(tc)) == 0 and tc.priority == 3
class WFX(ctypes.Structure):
    _layout_ = "ms"
    _pack_ = 2
    _fields_ = [("tag", ctypes.c_uint16), ("ch", ctypes.c_uint16), ("rate", ctypes.c_uint32), ("avg", ctypes.c_uint32), ("align", ctypes.c_uint16), ("bits", ctypes.c_uint16), ("cb", ctypes.c_uint16)]
class CS(ctypes.Structure):
    _fields_ = [("name", ctypes.c_void_p), ("dev", ctypes.c_char_p), ("flow", ctypes.c_uint32), ("share", ctypes.c_uint32), ("flags", ctypes.c_uint32), ("dur", ctypes.c_int64), ("per", ctypes.c_int64), ("fmt", ctypes.c_void_p), ("res", ctypes.c_uint32), ("ch", ctypes.POINTER(ctypes.c_uint32)), ("st", ctypes.POINTER(ctypes.c_uint64)), ("cat", ctypes.c_uint32)]
class GRB(ctypes.Structure):
    _fields_ = [("st", ctypes.c_uint64), ("frames", ctypes.c_uint32), ("res", ctypes.c_uint32), ("data", ctypes.POINTER(ctypes.c_void_p))]
class RRB(ctypes.Structure):
    _fields_ = [("st", ctypes.c_uint64), ("frames", ctypes.c_uint32), ("flags", ctypes.c_uint32), ("res", ctypes.c_uint32)]
class GP(ctypes.Structure):
    _fields_ = [("st", ctypes.c_uint64), ("dev", ctypes.c_int32), ("res", ctypes.c_uint32), ("pos", ctypes.POINTER(ctypes.c_uint64)), ("qpc", ctypes.POINTER(ctypes.c_uint64))]
class RS(ctypes.Structure):
    _fields_ = [("st", ctypes.c_uint64), ("res", ctypes.c_uint32)]
wfx = WFX(3, 2, 48000, 48000*8, 8, 32, 0)
ch, st = ctypes.c_uint32(0), ctypes.c_uint64(0)
assert funcs[2](None) == 0
assert signal.SIGQUIT not in signal.pthread_sigmask(signal.SIG_BLOCK, set())
cs = CS(None, b"", 0, 0, 0, 500000, 0, ctypes.cast(ctypes.byref(wfx), ctypes.c_void_p), 1, ctypes.pointer(ch), ctypes.pointer(st), 0)
assert funcs[5](ctypes.byref(cs)) == 0 and cs.res == 0
assert nt.test_get_counts(0) == 2
bp = ctypes.c_void_p(0)
seen_ptrs = set()
for nframes in (256, 512, 1024):
    grb = GRB(st.value, nframes, 1, ctypes.pointer(bp))
    assert funcs[10](ctypes.byref(grb)) == 0 and grb.res == 0 and bp.value
    seen_ptrs.add(bp.value)
    assert funcs[11](ctypes.byref(RRB(st.value, nframes, 2, 1))) == 0
assert len(seen_ptrs) == 1
assert nt.test_get_counts(0) == 2
assert nt.test_get_counts(1) == 0
pos, qpc = ctypes.c_uint64(0), ctypes.c_uint64(0)
gp = GP(st.value, 0, 1, ctypes.pointer(pos), ctypes.pointer(qpc))
assert funcs[23](ctypes.byref(gp)) == 0 and gp.res == 0 and qpc.value == 123456789
assert nt.test_get_counts(2) == 1
assert funcs[6](ctypes.byref(RS(st.value, 1))) == 0
assert nt.test_get_counts(1) == 2
assert funcs[3](None) == 0
assert funcs[1](None) == 0
"""
            subprocess.run([sys.executable, "-c", nt_child], check=True)

        # Isolated subprocess tests for SIGQUIT masking across dlopen/pw_init and FutexMutex sleep
        with tempfile.TemporaryDirectory() as tmp:
            pw_c = Path(tmp) / "fake_pipewire.c"
            pw_so = Path(tmp) / "libpipewire-0.3.so.0"
            pw_c.write_text(
                r"""#define _POSIX_C_SOURCE 200809L
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

static int ctor_sigquit, init_sigquit, tl_new_sigquit, ctx_new_sigquit, tl_start_sigquit, deinit_sigquit;
static int notified;

static int is_sigquit_blocked(void) {
    sigset_t cur;
    sigemptyset(&cur);
    if (sigprocmask(SIG_SETMASK, NULL, &cur) != 0) return -1;
    return sigismember(&cur, SIGQUIT) == 1 ? 1 : 0;
}

__attribute__((constructor)) static void on_dlopen(void) {
    ctor_sigquit = is_sigquit_blocked();
}

void pw_init(int *argc, char ***argv) {
    (void)argc; (void)argv;
    init_sigquit = is_sigquit_blocked();
}
void pw_deinit(void) {
    deinit_sigquit = is_sigquit_blocked();
}
void *pw_thread_loop_new(const char *name, const void *props) {
    (void)name; (void)props;
    tl_new_sigquit = is_sigquit_blocked();
    if (!__atomic_exchange_n(&notified, 1, __ATOMIC_ACQ_REL)) {
        const char *fd_s = getenv("FAKE_PW_NOTIFY_FD");
        if (fd_s && *fd_s) {
            int fd = atoi(fd_s);
            char b = '1';
            ssize_t _w = write(fd, &b, 1);
            (void)_w;
        }
        const char *hold_s = getenv("FAKE_PW_HOLD_MS");
        int hold_ms = hold_s ? atoi(hold_s) : 0;
        if (hold_ms > 0) {
            struct timespec ts = { hold_ms / 1000, (long)(hold_ms % 1000) * 1000000L };
            nanosleep(&ts, NULL);
        }
    }
    return (void *)0x1001;
}
void pw_thread_loop_destroy(void *tl) { (void)tl; }
void *pw_thread_loop_get_loop(void *tl) { (void)tl; return (void *)0x1002; }
int pw_thread_loop_start(void *tl) { (void)tl; tl_start_sigquit = is_sigquit_blocked(); return 0; }
void pw_thread_loop_stop(void *tl) { (void)tl; }
void pw_thread_loop_lock(void *tl) { (void)tl; }
void pw_thread_loop_unlock(void *tl) { (void)tl; }
void pw_thread_loop_signal(void *tl, int wait) { (void)tl; (void)wait; }
int pw_thread_loop_timed_wait(void *tl, int sec) { (void)tl; (void)sec; return 0; }
void *pw_context_new(void *loop, void *props, size_t sz) {
    (void)loop; (void)props; (void)sz;
    ctx_new_sigquit = is_sigquit_blocked();
    return (void *)0x1003;
}
void pw_context_destroy(void *ctx) { (void)ctx; }
void *pw_context_connect(void *ctx, void *props, size_t sz) { (void)ctx; (void)props; (void)sz; return NULL; }
int pw_core_disconnect(void *core) { (void)core; return 0; }
void pw_proxy_destroy(void *p) { (void)p; }
void *pw_properties_new(const char *k, ...) { (void)k; return (void *)0x1004; }
int pw_properties_set(void *p, const char *k, const char *v) { (void)p; (void)k; (void)v; return 0; }
void *pw_stream_new(void *c, const char *n, void *p) { (void)c; (void)n; (void)p; return NULL; }
void pw_stream_destroy(void *s) { (void)s; }
void pw_stream_add_listener(void *s, void *h, const void *e, void *d) { (void)s; (void)h; (void)e; (void)d; }
int pw_stream_connect(void *s, int dir, uint32_t id, uint32_t fl, const void **p, uint32_t n) {
    (void)s; (void)dir; (void)id; (void)fl; (void)p; (void)n; return 0;
}
int pw_stream_get_state(void *s, const char **err) { (void)s; (void)err; return 0; }
int pw_stream_set_active(void *s, int a) { (void)s; (void)a; return 0; }
int pw_stream_flush(void *s, int d) { (void)s; (void)d; return 0; }
int pw_stream_set_control(void *s, uint32_t id, uint32_t n, float *v, uint32_t o) {
    (void)s; (void)id; (void)n; (void)v; (void)o; return 0;
}
void *pw_stream_dequeue_buffer(void *s) { (void)s; return NULL; }
int pw_stream_queue_buffer(void *s, void *b) { (void)s; (void)b; return 0; }
void *pw_stream_get_data_loop(void *s) { (void)s; return (void *)0x1005; }
int pw_loop_invoke(void *l, void *cb, uint32_t seq, const void *d, size_t sz, int bl, void *u) {
    (void)l; (void)cb; (void)seq; (void)d; (void)sz; (void)bl; (void)u; return 0;
}
int test_get_pw_state(int idx) {
    switch (idx) {
        case 0: return ctor_sigquit;
        case 1: return init_sigquit;
        case 2: return tl_new_sigquit;
        case 3: return ctx_new_sigquit;
        case 4: return tl_start_sigquit;
        case 5: return deinit_sigquit;
        default: return -1;
    }
}
""",
                encoding="utf-8",
            )
            subprocess.run(
                ["clang", "-shared", "-fPIC", "-Wl,-soname,libpipewire-0.3.so.0", str(pw_c), "-o", str(pw_so)],
                check=True,
            )
            pw_env = os.environ.copy()
            pw_env["LD_LIBRARY_PATH"] = f"{tmp}:{pw_env['LD_LIBRARY_PATH']}" if pw_env.get("LD_LIBRARY_PATH") else tmp
            pw_env["FAKE_PW_HOLD_MS"] = "150"
            pw_child = f"""
import ctypes, os, signal, threading, time
r_fd, w_fd = os.pipe()
os.environ["FAKE_PW_NOTIFY_FD"] = str(w_fd)
lib = ctypes.CDLL({str(so_path)!r})
ENTRY = ctypes.CFUNCTYPE(ctypes.c_uint32, ctypes.c_void_p)
arr = (ctypes.c_void_p * 39).in_dll(lib, "__wine_unix_call_funcs")
funcs = [ENTRY(arr[i]) for i in range(39)]
assert funcs[0](None) == 0
t1_err = []
def run_t1():
    try:
        assert funcs[2](None) == 0
        assert signal.SIGQUIT not in signal.pthread_sigmask(signal.SIG_BLOCK, set())
    except BaseException as e:
        t1_err.append(e)
t1 = threading.Thread(target=run_t1)
t1.start()
assert os.read(r_fd, 1) == b"1"
os.close(r_fd)
os.close(w_fd)
wall0 = time.monotonic()
cpu0 = time.clock_gettime(time.CLOCK_THREAD_CPUTIME_ID)
assert funcs[2](None) == 0
cpu1 = time.clock_gettime(time.CLOCK_THREAD_CPUTIME_ID)
wall1 = time.monotonic()
t1.join()
assert not t1_err, t1_err[0]
assert signal.SIGQUIT not in signal.pthread_sigmask(signal.SIG_BLOCK, set())
pw = ctypes.CDLL("libpipewire-0.3.so.0")
for i in range(5):
    assert pw.test_get_pw_state(i) == 1, f"idx={{i}} got {{pw.test_get_pw_state(i)}}"
wall_s = wall1 - wall0
cpu_s = cpu1 - cpu0
assert wall_s >= 0.08, f"expected contention wait, got wall={{wall_s:.4f}}s"
assert cpu_s < 0.025, f"expected sleeping FutexMutex, got thread cpu={{cpu_s:.4f}}s"
assert funcs[3](None) == 0
assert signal.SIGQUIT not in signal.pthread_sigmask(signal.SIG_BLOCK, set())
assert pw.test_get_pw_state(5) == 1, f"deinit_sigquit got {{pw.test_get_pw_state(5)}}"
assert funcs[1](None) == 0
"""
            subprocess.run([sys.executable, "-c", pw_child], env=pw_env, check=True)

            # Verify SIGQUIT mask is restored even when get_api() fails after dlopen()
            bad_c = Path(tmp) / "bad_pipewire.c"
            bad_so = Path(tmp) / "libpipewire-0.3.so.0"
            bad_c.write_text(
                r"""#define _POSIX_C_SOURCE 200809L
#include <signal.h>
#include <stddef.h>
static int ctor_sigquit;
__attribute__((constructor)) static void on_dlopen(void) {
    sigset_t cur;
    sigemptyset(&cur);
    if (sigprocmask(SIG_SETMASK, NULL, &cur) == 0)
        ctor_sigquit = sigismember(&cur, SIGQUIT) == 1 ? 1 : 0;
}
int test_get_ctor_sigquit(void) { return ctor_sigquit; }
""",
                encoding="utf-8",
            )
            subprocess.run(
                ["clang", "-shared", "-fPIC", "-Wl,-soname,libpipewire-0.3.so.0", str(bad_c), "-o", str(bad_so)],
                check=True,
            )
            bad_child = f"""
import ctypes, signal
lib = ctypes.CDLL({str(so_path)!r})
ENTRY = ctypes.CFUNCTYPE(ctypes.c_uint32, ctypes.c_void_p)
arr = (ctypes.c_void_p * 39).in_dll(lib, "__wine_unix_call_funcs")
funcs = [ENTRY(arr[i]) for i in range(39)]
assert funcs[0](None) == 0
assert funcs[2](None) == 0
assert signal.SIGQUIT not in signal.pthread_sigmask(signal.SIG_BLOCK, set())
pw = ctypes.CDLL("libpipewire-0.3.so.0")
assert pw.test_get_ctor_sigquit() == 1
assert funcs[1](None) == 0
"""
            subprocess.run([sys.executable, "-c", bad_child], env=pw_env, check=True)

        # Isolated subprocess tests for RT_PROCESS flag gating (default, WINEPIPEWIRE_RT=0, RLIMIT_RTTIME=0)
        # and decoupled WASAPI held_bytes with clock-steered timer thread.
        with tempfile.TemporaryDirectory() as tmp:
            rt_c = Path(tmp) / "fake_pw_rt.c"
            rt_so = Path(tmp) / "libpipewire-0.3.so.0"
            rt_c.write_text(
                r"""#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static uint32_t last_connect_flags;
static int connect_calls;
static int disconnect_calls;
static int get_time_calls;
static int stream_state;

void pw_init(int *argc, char ***argv) { (void)argc; (void)argv; }
void pw_deinit(void) {}
void *pw_thread_loop_new(const char *name, const void *props) { (void)name; (void)props; return (void *)0x1001; }
void pw_thread_loop_destroy(void *tl) { (void)tl; }
void *pw_thread_loop_get_loop(void *tl) { (void)tl; return (void *)0x1002; }
int pw_thread_loop_start(void *tl) { (void)tl; return 0; }
void pw_thread_loop_stop(void *tl) { (void)tl; }
void pw_thread_loop_lock(void *tl) { (void)tl; }
void pw_thread_loop_unlock(void *tl) { (void)tl; }
void pw_thread_loop_signal(void *tl, int wait) { (void)tl; (void)wait; }
int pw_thread_loop_timed_wait(void *tl, int sec) { (void)tl; (void)sec; return 0; }
void *pw_context_new(void *loop, void *props, size_t sz) { (void)loop; (void)props; (void)sz; return (void *)0x1003; }
void pw_context_destroy(void *ctx) { (void)ctx; }

static int core_add_listener_stub(void *d, void *h, const void *e, void *u) { (void)d; (void)h; (void)e; (void)u; return 0; }
static int core_sync_stub(void *d, uint32_t id, int seq) { (void)d; (void)id; (void)seq; return 1; }
static void *core_get_registry_stub(void *d, uint32_t v, size_t sz) { (void)d; (void)v; (void)sz; return NULL; }
struct fake_core_methods { uint32_t ver; void *add_l; void *hello; void *sync; void *pong; void *err; void *get_reg; void *create; void *destroy; };
static struct fake_core_methods g_core_methods = { 0, core_add_listener_stub, NULL, core_sync_stub, NULL, NULL, core_get_registry_stub, NULL, NULL };
struct fake_spa_iface { const char *t; uint32_t v; void *funcs; void *data; };
static struct fake_spa_iface g_core = { "PipeWire:Interface:Core", 3, &g_core_methods, NULL };

void *pw_context_connect(void *ctx, void *props, size_t sz) { (void)ctx; (void)props; (void)sz; return &g_core; }
int pw_core_disconnect(void *core) { (void)core; return 0; }
void pw_proxy_destroy(void *p) { (void)p; }
void *pw_properties_new(const char *k, ...) { (void)k; return (void *)0x1004; }
int pw_properties_set(void *p, const char *k, const char *v) { (void)p; (void)k; (void)v; return 0; }
void *pw_stream_new(void *c, const char *n, void *p) { (void)c; (void)n; (void)p; return (void *)0x2001; }
void pw_stream_destroy(void *s) { (void)s; }
void pw_stream_add_listener(void *s, void *h, const void *e, void *d) { (void)s; (void)h; (void)e; (void)d; }
int pw_stream_connect(void *s, int dir, uint32_t id, uint32_t fl, const void **p, uint32_t n) {
    (void)s; (void)dir; (void)id; (void)p; (void)n;
    last_connect_flags = fl;
    connect_calls++;
    stream_state = 2; /* PAUSED */
    return 0;
}
int pw_stream_disconnect(void *s) { (void)s; disconnect_calls++; stream_state = 0; return 0; }
int pw_stream_get_state(void *s, const char **err) { (void)s; if (err) *err = NULL; return stream_state; }
int pw_stream_set_active(void *s, int a) { (void)s; stream_state = a ? 3 : 2; return 0; }
int pw_stream_flush(void *s, int d) { (void)s; (void)d; return 0; }
int pw_stream_set_control(void *s, uint32_t id, uint32_t n, float *v, uint32_t o) {
    (void)s; (void)id; (void)n; (void)v; (void)o; return 0;
}
void *pw_stream_dequeue_buffer(void *s) { (void)s; return NULL; }
int pw_stream_queue_buffer(void *s, void *b) { (void)s; (void)b; return 0; }
void *pw_stream_get_data_loop(void *s) { (void)s; return (void *)0x1005; }
int pw_stream_get_time_n(void *s, void *tm, size_t sz) {
    (void)s;
    if (!tm || sz < 64) return -1;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    int64_t now_ns = (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
    uint32_t rnum = 1, rden = 48000;
    uint64_t ticks = (uint64_t)(now_ns / 1000000000LL) * 48000ULL + (uint64_t)((now_ns % 1000000000LL) * 48ULL / 1000000ULL);
    memset(tm, 0, sz);
    memcpy((uint8_t *)tm + 0, &now_ns, 8);
    memcpy((uint8_t *)tm + 8, &rnum, 4);
    memcpy((uint8_t *)tm + 12, &rden, 4);
    memcpy((uint8_t *)tm + 16, &ticks, 8);
    get_time_calls++;
    return 0;
}
int pw_loop_invoke(void *l, void *cb, uint32_t seq, const void *d, size_t sz, int bl, void *u) {
    (void)l; (void)cb; (void)seq; (void)d; (void)sz; (void)bl; (void)u; return 0;
}
uint32_t test_get_flags(void) { return last_connect_flags; }
int test_get_stat(int idx) {
    return idx == 0 ? connect_calls : idx == 1 ? disconnect_calls : get_time_calls;
}
""",
                encoding="utf-8",
            )
            subprocess.run(
                ["clang", "-shared", "-fPIC", "-Wl,-soname,libpipewire-0.3.so.0", str(rt_c), "-o", str(rt_so)],
                check=True,
            )

            # Part A: RT_PROCESS gating under default, WINEPIPEWIRE_RT=0, and RLIMIT_RTTIME=0
            for mode in ("default", "env_off", "rlimit_zero"):
                rt_env = os.environ.copy()
                rt_env["LD_LIBRARY_PATH"] = f"{tmp}:{rt_env['LD_LIBRARY_PATH']}" if rt_env.get("LD_LIBRARY_PATH") else tmp
                rt_env.pop("WINEPIPEWIRE_RT", None)
                if mode == "env_off":
                    rt_env["WINEPIPEWIRE_RT"] = "0"
                rlim_code = (
                    "import resource; resource.setrlimit(resource.RLIMIT_RTTIME, (0, 0))"
                    if mode == "rlimit_zero"
                    else ""
                )
                expect_rt = mode == "default"
                rt_child = f"""
import ctypes
{rlim_code}
lib = ctypes.CDLL({str(so_path)!r})
ENTRY = ctypes.CFUNCTYPE(ctypes.c_uint32, ctypes.c_void_p)
arr = (ctypes.c_void_p * 39).in_dll(lib, "__wine_unix_call_funcs")
funcs = [ENTRY(arr[i]) for i in range(39)]
class WFX(ctypes.Structure):
    _layout_ = "ms"
    _pack_ = 2
    _fields_ = [("tag", ctypes.c_uint16), ("ch", ctypes.c_uint16), ("rate", ctypes.c_uint32), ("avg", ctypes.c_uint32), ("align", ctypes.c_uint16), ("bits", ctypes.c_uint16), ("cb", ctypes.c_uint16)]
class CS(ctypes.Structure):
    _fields_ = [("name", ctypes.c_void_p), ("dev", ctypes.c_char_p), ("flow", ctypes.c_uint32), ("share", ctypes.c_uint32), ("flags", ctypes.c_uint32), ("dur", ctypes.c_int64), ("per", ctypes.c_int64), ("fmt", ctypes.c_void_p), ("res", ctypes.c_uint32), ("ch", ctypes.POINTER(ctypes.c_uint32)), ("st", ctypes.POINTER(ctypes.c_uint64)), ("cat", ctypes.c_uint32)]
class RS(ctypes.Structure):
    _fields_ = [("st", ctypes.c_uint64), ("res", ctypes.c_uint32)]
assert funcs[0](None) == 0
wfx = WFX(3, 2, 48000, 48000*8, 8, 32, 0)
ch, st = ctypes.c_uint32(0), ctypes.c_uint64(0)
cs = CS(None, b"", 0, 0, 0, 300_000, 100_000, ctypes.cast(ctypes.byref(wfx), ctypes.c_void_p), 1, ctypes.pointer(ch), ctypes.pointer(st), 0)
assert funcs[5](ctypes.byref(cs)) == 0 and cs.res == 0
pw = ctypes.CDLL("libpipewire-0.3.so.0")
flags = pw.test_get_flags()
expected = {expect_rt!r}
assert bool(flags & 16) == expected, f"mode={mode!r} flags={{flags:#x}} expected_rt={{expected}}"
assert funcs[6](ctypes.byref(RS(st.value, 9))) == 0
assert funcs[3](None) == 0
assert funcs[1](None) == 0
"""
                subprocess.run([sys.executable, "-c", rt_child], env=rt_env, check=True)

            # Part B: Fake ntdll.so with real pthread timer thread verifying clock steering,
            # EVENTCALLBACK firing, and decoupled held_bytes against the 2x ring cushion.
            nt_c = Path(tmp) / "fake_ntdll_timer.c"
            nt_so = Path(tmp) / "ntdll.so"
            nt_c.write_text(
                r"""#define _POSIX_C_SOURCE 200809L
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <time.h>

static int event_count;

struct thread_ctx {
    void (*entry)(void *);
    void *arg;
};

static void *thread_trampoline(void *p) {
    struct thread_ctx *ctx = (struct thread_ctx *)p;
    void (*entry)(void *) = ctx->entry;
    void *arg = ctx->arg;
    free(ctx);
    entry(arg);
    return NULL;
}

uint32_t PsCreateSystemThread(void **handle, uint32_t access, void *attr, void *proc, void *cid, void (*entry)(void *), void *arg) {
    (void)access; (void)attr; (void)proc; (void)cid;
    struct thread_ctx *ctx = (struct thread_ctx *)malloc(sizeof(*ctx));
    if (!ctx) return 0xC0000017;
    ctx->entry = entry;
    ctx->arg = arg;
    pthread_t *tid = (pthread_t *)malloc(sizeof(*tid));
    if (!tid) { free(ctx); return 0xC0000017; }
    if (pthread_create(tid, NULL, thread_trampoline, ctx) != 0) { free(tid); free(ctx); return 0xC0000001; }
    *handle = tid;
    return 0;
}
uint32_t PsTerminateSystemThread(uint32_t status) { (void)status; return 0; }
uint32_t NtWaitForSingleObject(void *h, uint8_t a, const int64_t *t) {
    (void)a; (void)t;
    pthread_t *tid = (pthread_t *)h;
    if (tid) pthread_join(*tid, NULL);
    return 0;
}
uint32_t NtClose(void *h) { free(h); return 0; }
uint32_t NtDelayExecution(uint8_t a, const int64_t *d) {
    (void)a; (void)d;
    struct timespec ts = { 0, 2000000L }; /* 2 ms for fast test */
    nanosleep(&ts, NULL);
    return 0;
}
uint32_t NtSetEvent(void *h, int32_t *prev) {
    (void)h; (void)prev;
    __atomic_add_fetch(&event_count, 1, __ATOMIC_RELEASE);
    return 0;
}
uint32_t NtSetInformationThread(void *h, uint32_t c, const void *i, uint32_t l) { (void)h; (void)c; (void)i; (void)l; return 0; }
void RtlInitUnicodeString(void *dst, const uint16_t *src) { (void)dst; (void)src; }
int test_get_event_count(void) { return __atomic_load_n(&event_count, __ATOMIC_ACQUIRE); }
""",
                encoding="utf-8",
            )
            subprocess.run(
                ["clang", "-shared", "-fPIC", "-pthread", "-Wl,-soname,ntdll.so", str(nt_c), "-o", str(nt_so)],
                check=True,
            )
            timer_env = os.environ.copy()
            timer_env["LD_LIBRARY_PATH"] = f"{tmp}:{timer_env['LD_LIBRARY_PATH']}" if timer_env.get("LD_LIBRARY_PATH") else tmp
            timer_child = f"""
import ctypes, time
nt = ctypes.CDLL({str(nt_so)!r})
lib = ctypes.CDLL({str(so_path)!r})
ENTRY = ctypes.CFUNCTYPE(ctypes.c_uint32, ctypes.c_void_p)
arr = (ctypes.c_void_p * 39).in_dll(lib, "__wine_unix_call_funcs")
funcs = [ENTRY(arr[i]) for i in range(39)]
class WFX(ctypes.Structure):
    _layout_ = "ms"
    _pack_ = 2
    _fields_ = [("tag", ctypes.c_uint16), ("ch", ctypes.c_uint16), ("rate", ctypes.c_uint32), ("avg", ctypes.c_uint32), ("align", ctypes.c_uint16), ("bits", ctypes.c_uint16), ("cb", ctypes.c_uint16)]
class CS(ctypes.Structure):
    _fields_ = [("name", ctypes.c_void_p), ("dev", ctypes.c_char_p), ("flow", ctypes.c_uint32), ("share", ctypes.c_uint32), ("flags", ctypes.c_uint32), ("dur", ctypes.c_int64), ("per", ctypes.c_int64), ("fmt", ctypes.c_void_p), ("res", ctypes.c_uint32), ("ch", ctypes.POINTER(ctypes.c_uint32)), ("st", ctypes.POINTER(ctypes.c_uint64)), ("cat", ctypes.c_uint32)]
class GRB(ctypes.Structure):
    _fields_ = [("st", ctypes.c_uint64), ("frames", ctypes.c_uint32), ("res", ctypes.c_uint32), ("data", ctypes.POINTER(ctypes.c_void_p))]
class RRB(ctypes.Structure):
    _fields_ = [("st", ctypes.c_uint64), ("frames", ctypes.c_uint32), ("flags", ctypes.c_uint32), ("res", ctypes.c_uint32)]
class SU(ctypes.Structure):
    _fields_ = [("st", ctypes.c_uint64), ("res", ctypes.c_uint32), ("ptr", ctypes.POINTER(ctypes.c_uint32))]
class SEH(ctypes.Structure):
    _fields_ = [("st", ctypes.c_uint64), ("ev", ctypes.c_void_p), ("res", ctypes.c_uint32)]
class SR(ctypes.Structure):
    _fields_ = [("st", ctypes.c_uint64), ("res", ctypes.c_uint32)]
assert funcs[0](None) == 0
wfx = WFX(3, 2, 48000, 48000*8, 8, 32, 0)
ch, st = ctypes.c_uint32(0), ctypes.c_uint64(0)
# 30 ms duration (1440 frames), 10 ms period (480 frames), EVENTCALLBACK
cs = CS(None, b"", 0, 0, 0x0004_0000, 300_000, 100_000, ctypes.cast(ctypes.byref(wfx), ctypes.c_void_p), 1, ctypes.pointer(ch), ctypes.pointer(st), 0)
assert funcs[5](ctypes.byref(cs)) == 0 and cs.res == 0
bs = ctypes.c_uint32(0)
assert funcs[18](ctypes.byref(SU(st.value, 9, ctypes.pointer(bs)))) == 0
assert bs.value == 1440
seh = SEH(st.value, ctypes.c_void_p(0x1234), 9)
assert funcs[25](ctypes.byref(seh)) == 0 and seh.res == 0
# Pre-fill full buffer before start (fake PipeWire never drains SpscRing!)
bp = ctypes.c_void_p(0)
grb = GRB(st.value, 1440, 1, ctypes.pointer(bp))
assert funcs[10](ctypes.byref(grb)) == 0 and grb.res == 0
rrb = RRB(st.value, 1440, 2, 1)
assert funcs[11](ctypes.byref(rrb)) == 0 and rrb.res == 0
sr = SR(st.value, 9)
assert funcs[7](ctypes.byref(sr)) == 0 and sr.res == 0
pad = ctypes.c_uint32(1440)
deadline = time.monotonic() + 0.5
while (nt.test_get_event_count() < 2 or pad.value >= 1440) and time.monotonic() < deadline:
    time.sleep(0.005)
    assert funcs[20](ctypes.byref(SU(st.value, 9, ctypes.pointer(pad)))) == 0
assert nt.test_get_event_count() >= 2, f"expected >=2 timer events, got {{nt.test_get_event_count()}}"
assert pad.value < 1440, f"expected decoupled held_bytes padding < 1440, got {{pad.value}}"
pw = ctypes.CDLL("libpipewire-0.3.so.0")
assert pw.test_get_stat(2) >= 1, "expected pw_stream_get_time_n to be queried by timer thread"
# Pushing one period succeeds into the 2x SpscRing cushion without AUDCLNT_E_BUFFER_TOO_LARGE!
grb2 = GRB(st.value, 480, 1, ctypes.pointer(bp))
assert funcs[10](ctypes.byref(grb2)) == 0 and grb2.res == 0
rrb2 = RRB(st.value, 480, 2, 1)
assert funcs[11](ctypes.byref(rrb2)) == 0 and rrb2.res == 0
assert funcs[8](ctypes.byref(sr)) == 0 and sr.res == 0
assert funcs[9](ctypes.byref(sr)) == 0 and sr.res == 0
assert funcs[6](ctypes.byref(sr)) == 0 and sr.res == 0
assert funcs[3](None) == 0
assert funcs[1](None) == 0
"""
            subprocess.run([sys.executable, "-c", timer_child], env=timer_env, check=True)


if __name__ == "__main__":
    unittest.main()
