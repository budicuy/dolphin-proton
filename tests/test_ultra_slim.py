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
        Export {
          Name: RtlGenRandom
          ForwardedTo: cryptbase.SystemFunction036
        }
        Import {
          Name: api-ms-win-core-synch-l1-2-0.dll
        }
        """
        deps = mod.parse_readobj_deps(sample)
        self.assertIn("foo.dll", deps)
        self.assertIn("cryptbase.dll", deps)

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


if __name__ == "__main__":
    unittest.main()
