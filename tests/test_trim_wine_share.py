"""Unit tests for scripts/trim-wine-share.py."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_module():
    path = REPO_ROOT / "scripts" / "trim-wine-share.py"
    if not path.is_file():
        raise FileNotFoundError(f"Script not found: {path}")
    spec = importlib.util.spec_from_file_location("trim_wine_share", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["trim_wine_share"] = mod
    spec.loader.exec_module(mod)
    return mod


class TrimWineShareTests(unittest.TestCase):
    def _build_fixture(self, root: Path, newline: str = "\r\n") -> Path:
        share = root / "share" / "wine"
        fonts = share / "fonts"
        winmd = share / "winmd"
        fonts.mkdir(parents=True)
        winmd.mkdir(parents=True)

        (fonts / "tahoma.ttf").write_bytes(b"T" * 100)
        (fonts / "unused.fon").write_bytes(b"U" * 200)
        (winmd / "windows.ui.winmd").write_bytes(b"W" * 50)
        (winmd / "windows.media.winmd").write_bytes(b"M" * 60)

        inf_lines = [
            "[Fonts]",
            'Tahoma="tahoma.ttf"',
            'Unused="unused.fon"',
            "[WinmdFiles]",
            "windows.ui.winmd",
            "windows.media.winmd",
            "[RegisterDllsSection]",
            "11,,msscript.ocx,1",
            "11,,oleaut32.dll,1",
            "[InfFiles]",
            'winebth.inf,"@%12%\\winebth.sys,-1"',
            "[wuauService]",
            'ServiceBinary="%11%\\wuauserv.exe"',
            "[OtherSection]",
            "; keep comment about msscript.ocx",
            'Keep="oleaut32.dll"',
            'Note="unrelated_unused.fon_text"',
        ]
        (share / "wine.inf").write_bytes((newline.join(inf_lines) + newline).encode("utf-8"))
        return share

    def test_trim_removes_listed_fonts_and_winmd_and_syncs_wine_inf(self) -> None:
        mod = _load_module()
        with tempfile.TemporaryDirectory() as td:
            share = self._build_fixture(Path(td), newline="\n")
            stats = mod.trim_wine_share(
                share,
                remove_fonts=frozenset({"unused.fon"}),
                remove_winmd=frozenset({"windows.media.winmd"}),
                remove_inf_refs=frozenset(),
            )
            self.assertEqual(stats["fonts_removed"], 1)
            self.assertEqual(stats["winmd_removed"], 1)
            self.assertEqual(stats["inf_lines_removed"], 2)
            self.assertEqual(stats["bytes_freed"], 260)

            self.assertTrue((share / "fonts" / "tahoma.ttf").exists())
            self.assertFalse((share / "fonts" / "unused.fon").exists())
            self.assertTrue((share / "winmd" / "windows.ui.winmd").exists())
            self.assertFalse((share / "winmd" / "windows.media.winmd").exists())

            inf = (share / "wine.inf").read_text(encoding="utf-8")
            self.assertIn('Tahoma="tahoma.ttf"', inf)
            self.assertNotIn('Unused="unused.fon"', inf)
            self.assertIn("windows.ui.winmd", inf)
            self.assertNotIn("windows.media.winmd", inf)
            # Non-exact substring inside unrelated section must stay untouched.
            self.assertIn('Note="unrelated_unused.fon_text"', inf)

    def test_trim_strips_dead_register_dlls_inf_and_service_refs_preserving_crlf(self) -> None:
        mod = _load_module()
        with tempfile.TemporaryDirectory() as td:
            share = self._build_fixture(Path(td), newline="\r\n")
            stats = mod.trim_wine_share(
                share,
                remove_fonts=frozenset(),
                remove_winmd=frozenset(),
                remove_inf_refs=frozenset({"msscript.ocx", "winebth.sys", "wuauserv.exe"}),
            )
            self.assertEqual(stats["inf_lines_removed"], 3)

            raw = (share / "wine.inf").read_bytes()
            self.assertIn(b"\r\n", raw)
            # Every newline must be CRLF, zero bare LF.
            self.assertNotIn(b"\n", raw.replace(b"\r\n", b""))

            text = raw.decode("utf-8")
            self.assertNotIn("11,,msscript.ocx,1", text)
            self.assertNotIn("winebth.inf", text)
            self.assertNotIn('ServiceBinary="%11%\\wuauserv.exe"', text)
            # Kept entries & comment must remain untouched.
            self.assertIn("11,,oleaut32.dll,1", text)
            self.assertIn("; keep comment about msscript.ocx", text)
            self.assertIn('Keep="oleaut32.dll"', text)

    def test_trim_dry_run_does_not_modify_files(self) -> None:
        mod = _load_module()
        with tempfile.TemporaryDirectory() as td:
            share = self._build_fixture(Path(td), newline="\n")
            before_inf = (share / "wine.inf").read_bytes()
            stats = mod.trim_wine_share(
                share,
                remove_fonts=frozenset({"unused.fon"}),
                remove_winmd=frozenset({"windows.media.winmd"}),
                remove_inf_refs=frozenset({"msscript.ocx"}),
                dry_run=True,
            )
            self.assertEqual(stats["fonts_removed"], 1)
            self.assertEqual(stats["winmd_removed"], 1)
            self.assertEqual(stats["inf_lines_removed"], 3)
            self.assertTrue((share / "fonts" / "unused.fon").exists())
            self.assertTrue((share / "winmd" / "windows.media.winmd").exists())
            self.assertEqual((share / "wine.inf").read_bytes(), before_inf)

    def test_trim_is_idempotent(self) -> None:
        mod = _load_module()
        with tempfile.TemporaryDirectory() as td:
            share = self._build_fixture(Path(td), newline="\n")
            first = mod.trim_wine_share(
                share,
                remove_fonts=frozenset({"unused.fon"}),
                remove_winmd=frozenset({"windows.media.winmd"}),
                remove_inf_refs=frozenset({"msscript.ocx", "winebth.sys", "wuauserv.exe"}),
            )
            after_first = (share / "wine.inf").read_bytes()
            second = mod.trim_wine_share(
                share,
                remove_fonts=frozenset({"unused.fon"}),
                remove_winmd=frozenset({"windows.media.winmd"}),
                remove_inf_refs=frozenset({"msscript.ocx", "winebth.sys", "wuauserv.exe"}),
            )
            self.assertGreater(first["inf_lines_removed"], 0)
            self.assertEqual(
                second,
                {
                    "fonts_removed": 0,
                    "winmd_removed": 0,
                    "inf_lines_removed": 0,
                    "bytes_freed": 0,
                },
            )
            self.assertEqual((share / "wine.inf").read_bytes(), after_first)

    def test_trim_cleans_addservice_fakedlls_classes_directx_and_systemini(self) -> None:
        mod = _load_module()
        with tempfile.TemporaryDirectory() as td:
            share = Path(td) / "share" / "wine"
            share.mkdir(parents=True)
            inf_text = (
                "[DefaultInstall.Services]\n"
                "AddService=scardsvr,0,ScardSvrService\n"
                "AddService=Winmgmt,0,WinmgmtService\n"
                "AddService=wuauserv,0,wuauService\n"
                "AddService=RpcSs,0,RpcSsService\n"
                "[FakeDlls]\n"
                "11,,aspnet_regiis.exe,-\n"
                "11,,kernel32.dll,-\n"
                "[Classes]\n"
                'HKCR,regfile\\shell\\open\\command,,2,"regedit.exe ""%1"""\n'
                'HKCR,http\\shell\\open\\command,,2,"""%11%\\winebrowser.exe"" ""%1"""\n'
                "[DirectX]\n"
                'HKLM,SW\\DirectPlay,"NATHelp",,"dpnhupnp.dll"\n'
                "[SystemIni]\n"
                'system.ini, drivers32,,"vidc.i420=iyuv_32.dll"\n'
            )
            (share / "wine.inf").write_text(inf_text, encoding="utf-8")
            stats = mod.trim_wine_share(share)
            self.assertEqual(stats["inf_lines_removed"], 7)
            out = (share / "wine.inf").read_text(encoding="utf-8")
            self.assertIn("AddService=RpcSs,0,RpcSsService", out)
            self.assertIn("11,,kernel32.dll,-", out)
            self.assertIn("winebrowser.exe", out)
            for dead in ("scardsvr", "Winmgmt", "wuauserv", "aspnet_regiis.exe", "regedit.exe", "dpnhupnp.dll", "iyuv_32.dll"):
                self.assertNotIn(dead, out)

    def test_trim_strips_mscms_colorfiles_only(self) -> None:
        mod = _load_module()
        with tempfile.TemporaryDirectory() as td:
            share = Path(td) / "share" / "wine"
            share.mkdir(parents=True)
            inf_lines = [
                "[ColorFiles]",
                'srgb color space profile.icm,"@%11%\\mscms.dll,-1"',
                'keep.icm,"@%11%\\other.dll,-1"',
                "[FakeDlls]",
                "11,,mscms.dll,-",
            ]
            (share / "wine.inf").write_bytes(("\r\n".join(inf_lines) + "\r\n").encode("utf-8"))

            first = mod.trim_wine_share(share)
            self.assertEqual(first["inf_lines_removed"], 1)

            raw = (share / "wine.inf").read_bytes()
            self.assertIn(b"\r\n", raw)
            self.assertNotIn(b"\n", raw.replace(b"\r\n", b""))

            text = raw.decode("utf-8")
            self.assertNotIn("srgb color space profile.icm", text)
            self.assertIn('keep.icm,"@%11%\\other.dll,-1"', text)
            self.assertIn("11,,mscms.dll,-", text)

            second = mod.trim_wine_share(share)
            self.assertEqual(second["inf_lines_removed"], 0)


if __name__ == "__main__":
    unittest.main()
