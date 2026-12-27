"""Unit tests for Ultra-Slim helper scripts."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import struct
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_script(module_name: str, filename: str):
    path = REPO_ROOT / "scripts" / filename
    if not path.is_file():
        raise FileNotFoundError(f"Script not found: {path}")
    spec = importlib.util.spec_from_file_location(module_name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class PruneWow64Tests(unittest.TestCase):
    def test_allowlist_has_exact_68_entries(self) -> None:
        mod = _load_script("prune_wow64", "prune-wow64.py")
        self.assertEqual(len(mod.WOW64_ALLOWLIST), 68)
        for required in (
            "ntdll.dll",
            "kernel32.dll",
            "rundll32.exe",
            "atl100.dll",
            "cryptbase.dll",
            "opencl.dll",
            "shell32.dll",
            "explorer.exe",
        ):
            self.assertIn(required, mod.WOW64_ALLOWLIST)

    def test_prune_keeps_only_allowlist_case_insensitive_and_drops_symlink(self) -> None:
        mod = _load_script("prune_wow64", "prune-wow64.py")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            i386_dir = root / "i386-windows"
            i386_dir.mkdir()
            external = root / "external_target.txt"
            external.write_text("keep-me", encoding="utf-8")

            for name in mod.WOW64_ALLOWLIST:
                filename = "SHELL32.DLL" if name == "shell32.dll" else name
                (i386_dir / filename).write_bytes(b"MZ")
            (i386_dir / "extra.dll").write_bytes(b"EXTRA")
            (i386_dir / "badlink.dll").symlink_to(external)

            stats = mod.prune_wow64_dir(i386_dir)
            self.assertEqual(stats["kept"], 68)
            self.assertEqual(stats["removed"], 2)
            self.assertEqual(stats["missing"], 0)

            remaining = {p.name.lower() for p in i386_dir.iterdir()}
            self.assertEqual(remaining, set(mod.WOW64_ALLOWLIST))
            self.assertTrue((i386_dir / "SHELL32.DLL").is_file())
            self.assertFalse((i386_dir / "extra.dll").exists())
            self.assertFalse((i386_dir / "badlink.dll").is_symlink())
            self.assertEqual(external.read_text(encoding="utf-8"), "keep-me")

    def test_prune_raises_when_required_file_missing(self) -> None:
        mod = _load_script("prune_wow64", "prune-wow64.py")
        with tempfile.TemporaryDirectory() as td:
            i386_dir = Path(td) / "i386-windows"
            i386_dir.mkdir()
            for name in mod.WOW64_ALLOWLIST:
                if name == "cryptbase.dll":
                    continue
                (i386_dir / name).write_bytes(b"MZ")
            (i386_dir / "extra.dll").write_bytes(b"EXTRA")

            with self.assertRaises(FileNotFoundError):
                mod.prune_wow64_dir(i386_dir)
            # Validation runs before unlinking anything.
            self.assertTrue((i386_dir / "extra.dll").is_file())

    def test_parse_readobj_deps_and_verify_closure_detects_missing(self) -> None:
        mod = _load_script("prune_wow64", "prune-wow64.py")
        sample = """
        Import {
          Name: FOO.dll
        }
        DelayImport {
          Name: winspool.drv
        }
        Export {
          Name: RtlGenRandom
          ForwardedTo: cryptbase.SystemFunction036
        }
        Export {
          Name: OldThunk
          ForwardedTo: krnl386.exe16.OldProc
        }
        Import {
          Name: api-ms-win-core-synch-l1-2-0.dll
        }
        """
        deps = mod.parse_readobj_deps(sample)
        self.assertIn("foo.dll", deps)
        self.assertIn("cryptbase.dll", deps)
        self.assertIn("winspool.drv", deps)
        self.assertIn("krnl386.exe16", deps)
        self.assertNotIn("krnl386.exe16.dll", deps)

        # Hard Import missing fails closure; DelayImport & Win16 .exe16 forwarders do not.
        with tempfile.TemporaryDirectory() as td:
            i386_dir = Path(td) / "i386-windows"
            i386_dir.mkdir()
            for name in mod.WOW64_ALLOWLIST:
                (i386_dir / name).write_bytes(b"MZ")
            (i386_dir / "foo.dll").write_bytes(b"MZ")

            fake_proc = mock.Mock(returncode=0, stdout=sample, stderr="")
            with mock.patch.object(mod.subprocess, "run", return_value=fake_proc):
                missing = mod.verify_wow64_closure(
                    i386_dir,
                    allowlist=mod.WOW64_ALLOWLIST,
                    readobj_bin="llvm-readobj",
                )
            self.assertEqual(missing, ["foo.dll"])

    def test_prune_rejects_broken_symlink_and_case_variant_duplicates(self) -> None:
        mod = _load_script("prune_wow64", "prune-wow64.py")
        with tempfile.TemporaryDirectory() as td:
            i386_dir = Path(td) / "i386-windows"
            i386_dir.mkdir()
            for name in mod.WOW64_ALLOWLIST:
                if name == "cryptbase.dll":
                    (i386_dir / name).symlink_to(Path(td) / "does-not-exist.dll")
                else:
                    (i386_dir / name).write_bytes(b"MZ")
            with self.assertRaises(FileNotFoundError):
                mod.prune_wow64_dir(i386_dir)
            with self.assertRaises(FileNotFoundError):
                mod.verify_wow64_closure(i386_dir, readobj_bin="llvm-readobj")

        with tempfile.TemporaryDirectory() as td:
            i386_dir = Path(td) / "i386-windows"
            i386_dir.mkdir()
            for name in mod.WOW64_ALLOWLIST:
                (i386_dir / name).write_bytes(b"MZ")
            (i386_dir / "SHELL32.DLL").write_bytes(b"MZ")
            with self.assertRaises(ValueError):
                mod.prune_wow64_dir(i386_dir)


class ShrinkShell32IconsTests(unittest.TestCase):
    def test_minimal_ico_header_and_size(self) -> None:
        mod = _load_script("shrink_shell32_icons", "shrink-shell32-icons.py")
        ico = mod.make_minimal_ico()
        self.assertEqual(len(ico), 198)
        self.assertEqual(ico[:6], b"\x00\x00\x01\x00\x01\x00")
        self.assertEqual(ico[6], 16)
        self.assertEqual(ico[7], 16)
        self.assertEqual(struct.unpack_from("<II", ico, 14), (176, 22))
        bi_size, bi_w, bi_h, bi_planes, bi_bpp = struct.unpack_from("<IiiHH", ico, 22)
        self.assertEqual((bi_size, bi_w, bi_h, bi_planes, bi_bpp), (40, 16, 32, 1, 1))

    def test_shrink_replaces_only_ico_and_preserves_other_assets(self) -> None:
        mod = _load_script("shrink_shell32_icons", "shrink-shell32-icons.py")
        with tempfile.TemporaryDirectory() as td:
            res_dir = Path(td)
            (res_dir / "a.ico").write_bytes(b"\x00" * 2048)
            (res_dir / "b.ico").write_bytes(b"\x00" * 4096)
            (res_dir / "c.svg").write_bytes(b"<svg/>")
            (res_dir / "d.bmp").write_bytes(b"BM")

            stats = mod.shrink_shell32_icons(res_dir)
            self.assertEqual(stats["count"], 2)
            self.assertEqual(stats["before_bytes"], 6144)
            self.assertEqual(stats["after_bytes"], 396)
            self.assertEqual((res_dir / "a.ico").stat().st_size, 198)
            self.assertEqual((res_dir / "b.ico").stat().st_size, 198)
            self.assertEqual((res_dir / "c.svg").read_bytes(), b"<svg/>")
            self.assertEqual((res_dir / "d.bmp").read_bytes(), b"BM")

    def test_shrink_rejects_empty_dir(self) -> None:
        mod = _load_script("shrink_shell32_icons", "shrink-shell32-icons.py")
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(ValueError):
                mod.shrink_shell32_icons(Path(td))


class TrimWineNlsTests(unittest.TestCase):
    def test_keep_nls_has_exact_24_entries(self) -> None:
        mod = _load_script("trim_wine_nls", "trim-wine-nls.py")
        self.assertEqual(len(mod.KEEP_NLS_FILES), 24)
        for required in (
            "sortdefault.nls",
            "locale.nls",
            "l_intl.nls",
            "c_437.nls",
            "c_932.nls",
            "c_936.nls",
            "c_949.nls",
            "c_950.nls",
            "c_1252.nls",
            "c_28591.nls",
        ):
            self.assertIn(required, mod.KEEP_NLS_FILES)

    def test_trim_removes_extra_nls_and_syncs_only_nlsfiles_section_preserving_crlf(
        self,
    ) -> None:
        mod = _load_script("trim_wine_nls", "trim-wine-nls.py")
        with tempfile.TemporaryDirectory() as td:
            share_dir = Path(td)
            nls_dir = share_dir / "nls"
            nls_dir.mkdir()
            for name in mod.KEEP_NLS_FILES:
                (nls_dir / name).write_bytes(b"KEEP")
            (nls_dir / "c_037.nls").write_bytes(b"DROP1")
            (nls_dir / "c_10000.nls").write_bytes(b"DROP2")

            wine_inf = share_dir / "wine.inf"
            inf_text = (
                "[Other]\r\n"
                "; c_037.nls mentioned in comment must stay\r\n"
                "foo=c_037.nls\r\n"
                "\r\n"
                "[NlsFiles]\r\n"
                "c_037.nls\r\n"
                "c_1252.nls\r\n"
                "c_10000.nls\r\n"
                "sortdefault.nls\r\n"
                "\r\n"
                "[End]\r\n"
                "done=1\r\n"
            )
            wine_inf.write_bytes(inf_text.encode("utf-8"))

            stats = mod.trim_wine_nls(share_dir)
            self.assertEqual(stats["kept"], 24)
            self.assertEqual(stats["removed"], 2)
            self.assertEqual(stats["inf_removed"], 2)
            self.assertFalse((nls_dir / "c_037.nls").exists())
            self.assertFalse((nls_dir / "c_10000.nls").exists())
            self.assertTrue((nls_dir / "c_1252.nls").is_file())

            updated = wine_inf.read_bytes().decode("utf-8")
            self.assertNotIn("\n", updated.replace("\r\n", ""))
            self.assertIn("; c_037.nls mentioned in comment must stay\r\n", updated)
            self.assertIn("foo=c_037.nls\r\n", updated)
            self.assertIn("[NlsFiles]\r\nc_1252.nls\r\nsortdefault.nls\r\n", updated)

    def test_trim_raises_when_required_nls_missing_from_disk(self) -> None:
        mod = _load_script("trim_wine_nls", "trim-wine-nls.py")
        with tempfile.TemporaryDirectory() as td:
            share_dir = Path(td)
            nls_dir = share_dir / "nls"
            nls_dir.mkdir()
            for name in mod.KEEP_NLS_FILES:
                if name == "sortdefault.nls":
                    continue
                (nls_dir / name).write_bytes(b"KEEP")
            (share_dir / "wine.inf").write_text("[NlsFiles]\nc_1252.nls\n", encoding="utf-8")
            with self.assertRaises(FileNotFoundError):
                mod.trim_wine_nls(share_dir)

        with tempfile.TemporaryDirectory() as td:
            share_dir = Path(td)
            nls_dir = share_dir / "nls"
            nls_dir.mkdir()
            for name in mod.KEEP_NLS_FILES:
                (nls_dir / name).write_bytes(b"KEEP")
            (share_dir / "wine.inf").write_text(
                "[NlsFiles]\nmissing.nls\n", encoding="utf-8"
            )
            with self.assertRaises(FileNotFoundError):
                mod.trim_wine_nls(share_dir)

    def test_trim_raises_when_nlsfiles_section_missing(self) -> None:
        mod = _load_script("trim_wine_nls", "trim-wine-nls.py")
        with tempfile.TemporaryDirectory() as td:
            share_dir = Path(td)
            nls_dir = share_dir / "nls"
            nls_dir.mkdir()
            for name in mod.KEEP_NLS_FILES:
                (nls_dir / name).write_bytes(b"KEEP")
            (nls_dir / "c_037.nls").write_bytes(b"DROP")
            (share_dir / "wine.inf").write_text("[Other]\nfoo=1\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                mod.trim_wine_nls(share_dir)
            self.assertTrue((nls_dir / "c_037.nls").is_file())


if __name__ == "__main__":
    unittest.main()
