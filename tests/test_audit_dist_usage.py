"""Unit tests for scripts/audit-dist-usage.py."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import tempfile
import time
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_module():
    path = REPO_ROOT / "scripts" / "audit-dist-usage.py"
    if not path.is_file():
        raise FileNotFoundError(f"Script not found: {path}")
    spec = importlib.util.spec_from_file_location("audit_dist_usage", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["audit_dist_usage"] = mod
    spec.loader.exec_module(mod)
    return mod


class AuditDistUsageTests(unittest.TestCase):
    def test_parse_pe_deps_extracts_hard_delay_and_forwarders(self) -> None:
        mod = _load_module()
        sample = """
        Import {
          Name: KERNEL32.dll
        }
        Import {
          Name: api-ms-win-core-synch-l1-2-0.dll
        }
        Import {
          Name: ext-ms-win-ntuser-l1-1-0.dll
        }
        DelayImport {
          Name: WinSpool.DRV
        }
        Export {
          Name: RtlGenRandom
          ForwardedTo: CRYPTBASE.SystemFunction036
        }
        Export {
          Name: OldThunk
          ForwardedTo: krnl386.exe16.OldProc
        }
        """
        hard, delay, fwd = mod.parse_pe_deps(sample)
        self.assertEqual(hard, {"kernel32.dll"})
        self.assertEqual(delay, {"winspool.drv"})
        self.assertEqual(fwd, {"cryptbase.dll", "krnl386.exe16"})

    def test_inotify_watcher_captures_rapid_short_lived_open(self) -> None:
        mod = _load_module()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            opened = root / "c_10000.nls"
            untouched = root / "windows.ui.winmd"
            opened.write_bytes(b"nls")
            untouched.write_bytes(b"winmd")

            with mod.InotifyOpenWatcher([root]) as watcher:
                _ = opened.read_bytes()
                time.sleep(0.12)
                hits = watcher.drain_hits()

            self.assertIn("c_10000.nls", hits)
            self.assertNotIn("windows.ui.winmd", hits)

    def test_snapshot_proc_hits_tolerates_vanishing_pids(self) -> None:
        mod = _load_module()
        with tempfile.TemporaryDirectory() as td:
            proc_root = Path(td)
            good = proc_root / "1234"
            (good / "fd").mkdir(parents=True)
            (good / "maps").write_text(
                "7f000000-7f001000 r-xp 00000000 00:00 0 /opt/runner/files/lib/wine/x86_64-windows/FOO.DLL\n",
                encoding="utf-8",
            )
            (good / "cmdline").write_bytes(b"C:\\windows\\system32\\bar.exe\x00--flag\x00")
            (good / "fd" / "3").symlink_to("/opt/runner/files/share/wine/nls/c_1252.nls")
            # Regular file inside fd/ makes os.readlink raise OSError(EINVAL), simulating race/error
            (good / "fd" / "4").write_bytes(b"")

            # Broken/empty PID directory simulating mid-poll exit
            bad = proc_root / "5678"
            (bad / "fd").mkdir(parents=True)
            (bad / "maps").symlink_to("/nonexistent/maps")

            # Non-PID entry should be ignored
            (proc_root / "self").mkdir()

            known = {"foo.dll", "bar.exe", "c_1252.nls", "ghost.dll", "unused.dll"}
            hits = mod.snapshot_proc_hits(known, proc_root=proc_root)
            self.assertEqual(hits, {"foo.dll", "bar.exe", "c_1252.nls"})

    def test_scan_wine_inf_refs_tracks_sections_case_insensitively(self) -> None:
        mod = _load_module()
        with tempfile.TemporaryDirectory() as td:
            inf = Path(td) / "wine.inf"
            inf.write_text(
                "[RegisterDllsSection]\r\n"
                "11,,msscript.ocx,1\r\n"
                "[NlsFiles]\r\n"
                "c_1252.nls\r\n"
                "[WinmdFiles]\r\n"
                "Windows.UI.winmd\r\n"
                "[Services]\r\n"
                "11,,wuauserv.exe\r\n"
                "; commented_out.dll\r\n",
                encoding="utf-8",
            )
            refs = mod.scan_wine_inf_refs(
                inf,
                {
                    "msscript.ocx",
                    "c_1252.nls",
                    "windows.ui.winmd",
                    "wuauserv.exe",
                    "commented_out.dll",
                    "missing.dll",
                },
            )
            self.assertEqual(refs["msscript.ocx"], ["RegisterDllsSection"])
            self.assertEqual(refs["c_1252.nls"], ["NlsFiles"])
            self.assertEqual(refs["windows.ui.winmd"], ["WinmdFiles"])
            self.assertEqual(refs["wuauserv.exe"], ["Services"])
            self.assertNotIn("commented_out.dll", refs)
            self.assertNotIn("missing.dll", refs)

    def test_classify_entries_assigns_three_buckets_correctly(self) -> None:
        mod = _load_module()
        entries = [
            mod.DistEntry(
                name="dead.exe",
                rel_path="files/lib/wine/x86_64-windows/dead.exe",
                category="x86_64-windows",
                ext=".exe",
                size_bytes=1024,
            ),
            mod.DistEntry(
                name="winebrowser.exe",
                rel_path="files/lib/wine/x86_64-windows/winebrowser.exe",
                category="x86_64-windows",
                ext=".exe",
                size_bytes=40960,
            ),
            mod.DistEntry(
                name="windowscodecs.dll",
                rel_path="files/lib/wine/x86_64-windows/windowscodecs.dll",
                category="x86_64-windows",
                ext=".dll",
                size_bytes=1298432,
            ),
            mod.DistEntry(
                name="riched20.dll",
                rel_path="files/lib/wine/x86_64-windows/riched20.dll",
                category="x86_64-windows",
                ext=".dll",
                size_bytes=479232,
            ),
            mod.DistEntry(
                name="active_core.dll",
                rel_path="files/lib/wine/x86_64-windows/active_core.dll",
                category="x86_64-windows",
                ext=".dll",
                size_bytes=512000,
            ),
        ]
        records = mod.classify_entries(
            entries=entries,
            game_hits={"active_core.dll": {"genshin"}},
            internal_closure={},
            runtime_hits={"winebrowser.exe": {"wuwa"}},
            wine_inf_refs={"winebrowser.exe": ["DefaultInstall"]},
            seed_refs=set(),
            phase0_candidates={"winebrowser.exe", "dead.exe"},
            conservative_keep={"windowscodecs.dll", "riched20.dll"},
        )
        by_name = {r.entry.name: r.bucket for r in records}
        self.assertEqual(by_name["dead.exe"], "ember1_dead")
        self.assertEqual(by_name["winebrowser.exe"], "ember2_rust_rewrite")
        self.assertEqual(by_name["windowscodecs.dll"], "ember3_core_or_conservative")
        self.assertEqual(by_name["riched20.dll"], "ember3_core_or_conservative")
        self.assertEqual(by_name["active_core.dll"], "ember3_core_or_conservative")


if __name__ == "__main__":
    unittest.main()
