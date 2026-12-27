"""Unit tests for scripts/e2e-games-test.py."""

from __future__ import annotations

import base64
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "scripts" / "e2e-games-test.py"

SPEC = importlib.util.spec_from_file_location("e2e_games_test", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
e2e = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(e2e)


def _decrypt_silver_palace_b64(b64_text: str) -> bytes:
    raw = base64.b64decode(b64_text)
    res = subprocess.run(
        [
            "openssl",
            "enc",
            "-d",
            "-aes-192-cbc",
            "-K",
            e2e.SILVER_PALACE_AES_KEY.hex(),
            "-iv",
            e2e.SILVER_PALACE_AES_IV.hex(),
            "-nosalt",
        ],
        input=raw,
        capture_output=True,
        check=True,
    )
    return res.stdout


class E2EGamesScriptTests(unittest.TestCase):
    def _make_fake_env(self, root: Path) -> tuple[Path, Path, Path, Path]:
        runtime_root = root / "runtime"
        hud_dir = root / "hud"
        prefix_dir = root / "pfx"
        log_dir = root / "logs"
        runtime_root.mkdir(parents=True)
        hud_dir.mkdir(parents=True)
        (hud_dir / "libdolphin_hud.so").write_bytes(b"fake-hud")
        return runtime_root, hud_dir, prefix_dir, log_dir

    def test_resolve_wuwa_plan(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            runtime_root, hud_dir, prefix_dir, log_dir = self._make_fake_env(root)
            install_dir = root / "wuwa"
            exe = install_dir / "Client/Binaries/Win64/Client-Win64-Shipping.exe"
            exe.parent.mkdir(parents=True)
            exe.write_bytes(b"MZ")

            install = {
                "id": "wuwa",
                "game_id": "wuwa",
                "display_name": "Wuthering Waves",
                "install_path": str(install_dir),
                "executable_path": str(exe),
                "selected_optional_packages": ["uhd"],
                "settings": {
                    "launch_args": "",
                    "env_vars": "",
                    "dolphin_hud": True,
                    "enable_wayland": True,
                    "wuwa_quality": "uhd",
                    "graphics_api": "dx11",
                    "shader_cache_size_gb": 4,
                },
            }
            rule = e2e.load_rule(REPO_ROOT / "rules", "wuwa")
            plan = e2e.resolve_game_plan(
                install=install,
                rule=rule,
                runtime_root=runtime_root,
                hud_dir=hud_dir,
                prefix_dir=prefix_dir,
                log_dir=log_dir,
                host_env={
                    "WAYLAND_DISPLAY": "wayland-1",
                    "SteamOS": "1",
                    "SteamDeck": "1",
                    "LD_PRELOAD": "/old/libdolphin_hud.so:/usr/lib/libfoo.so",
                    "VK_ADD_IMPLICIT_LAYER_PATH": "/opt/layers",
                    "WINEDLLOVERRIDES": "d3d11=n",
                },
            )
            self.assertEqual(plan["args"], ["-dx11", "-krqlv=uhd"])
            self.assertEqual(plan["env"]["SteamGameId"], "3513350")
            self.assertEqual(plan["env"]["DOLPHIN_PROTON_NO_STEAM_SHIM"], "1")
            self.assertNotIn("SteamOS", plan["env"])
            self.assertNotIn("SteamDeck", plan["env"])
            self.assertEqual(plan["env"]["PROTON_ENABLE_WAYLAND"], "1")
            self.assertEqual(plan["env"]["DOLPHIN_HUD"], "1")
            self.assertEqual(
                plan["env"]["LD_PRELOAD"],
                f"{hud_dir / 'libdolphin_hud.so'}:/usr/lib/libfoo.so",
            )
            self.assertEqual(
                plan["env"]["VK_ADD_IMPLICIT_LAYER_PATH"],
                f"/opt/layers:{hud_dir}",
            )
            self.assertEqual(
                plan["env"]["__GL_SHADER_DISK_CACHE_SIZE"],
                str(4 * 1024 * 1024 * 1024),
            )
            self.assertEqual(plan["env"]["WINEDLLOVERRIDES"], "d3d11=n;KRSDKExternal.exe=d")
            self.assertEqual(plan["drive_mappings"], {"g:": install_dir})

    def test_resolve_genshin_plan_disables_wayland_and_sets_rule_env(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            runtime_root, hud_dir, prefix_dir, log_dir = self._make_fake_env(root)
            install_dir = root / "genshin"
            exe = install_dir / "GenshinImpact.exe"
            exe.parent.mkdir(parents=True)
            exe.write_bytes(b"MZ")

            install = {
                "id": "genshin",
                "game_id": "genshin",
                "display_name": "Genshin Impact",
                "install_path": str(install_dir),
                "executable_path": str(exe),
                "selected_optional_packages": [],
                "settings": {
                    "enable_wayland": False,
                    "dolphin_hud": False,
                },
            }
            rule = e2e.load_rule(REPO_ROOT / "rules", "genshin")
            plan = e2e.resolve_game_plan(
                install=install,
                rule=rule,
                runtime_root=runtime_root,
                hud_dir=hud_dir,
                prefix_dir=prefix_dir,
                log_dir=log_dir,
                host_env={
                    "WAYLAND_DISPLAY": "wayland-1",
                    "PROTON_ENABLE_WAYLAND": "1",
                },
            )
            self.assertNotIn("PROTON_ENABLE_WAYLAND", plan["env"])
            self.assertIn("PROTON_ENABLE_WAYLAND", plan["unset_env"])
            self.assertEqual(plan["env"]["WINE_DISABLE_VULKAN_OPWR"], "1")
            self.assertEqual(plan["env"]["WINE_ENABLE_TIMEOUT_FIX"], "1")
            self.assertEqual(plan["env"]["DOLPHIN_PROTON_FORCE_STEAM_SHIM"], "1")
            self.assertEqual(plan["args"], [])

    def test_resolve_nte_bridge_and_proton_log_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            runtime_root, hud_dir, prefix_dir, log_dir = self._make_fake_env(root)
            install_dir = root / "nte"
            exe = install_dir / "Client/WindowsNoEditor/HT/Binaries/Win64/HTGame.exe"
            exe.parent.mkdir(parents=True)
            exe.write_bytes(b"MZ")

            nte_dir = runtime_root / "nte-launcher/NTEGlobal"
            nte_dir.mkdir(parents=True)
            (nte_dir / "NTEGlobalGame.exe").write_bytes(b"MZ")
            (nte_dir / "WPGameClientSDK_64.dll").write_bytes(b"MZ")

            install = {
                "id": "nte",
                "game_id": "nte",
                "display_name": "NTE",
                "install_path": str(install_dir),
                "executable_path": str(exe),
                "settings": {"env_vars": "PROTON_LOG=1", "enable_wayland": False},
            }
            rule = e2e.load_rule(REPO_ROOT / "rules", "nte")
            plan = e2e.resolve_game_plan(
                install=install,
                rule=rule,
                runtime_root=runtime_root,
                hud_dir=hud_dir,
                prefix_dir=prefix_dir,
                log_dir=log_dir,
                host_env={"SteamAppId": "999"},
            )
            self.assertEqual(plan["bridge_kind"], "nte")
            self.assertEqual(plan["executable"], nte_dir / "NTEGlobalGame.exe")
            self.assertEqual(plan["working_dir"], nte_dir)
            self.assertEqual(plan["args"], ["/launcher"])
            self.assertEqual(plan["drive_mappings"]["h:"], runtime_root)
            self.assertEqual(plan["env"]["PROTON_LOG_DIR"], str(log_dir))
            self.assertNotIn("SteamAppId", plan["env"])

    def test_resolve_endfield_bridge(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            runtime_root, hud_dir, prefix_dir, log_dir = self._make_fake_env(root)
            install_dir = root / "endfield"
            exe = install_dir / "Endfield.exe"
            exe.parent.mkdir(parents=True)
            exe.write_bytes(b"MZ")

            endfield_dir = runtime_root / "endfield-launcher"
            endfield_dir.mkdir(parents=True)
            (endfield_dir / "dolphin-endfield-bridge.exe").write_bytes(b"MZ")
            games_exe = endfield_dir / "Games.exe"
            games_exe.write_bytes(b"MZ")

            install = {
                "id": "endfield",
                "game_id": "endfield",
                "display_name": "Endfield",
                "install_path": str(install_dir),
                "executable_path": str(exe),
                "settings": {"graphics_api": "dx12"},
            }
            rule = e2e.load_rule(REPO_ROOT / "rules", "endfield")
            plan = e2e.resolve_game_plan(
                install=install,
                rule=rule,
                runtime_root=runtime_root,
                hud_dir=hud_dir,
                prefix_dir=prefix_dir,
                log_dir=log_dir,
                host_env={},
            )
            self.assertEqual(plan["bridge_kind"], "endfield")
            self.assertEqual(plan["executable"], endfield_dir / "dolphin-endfield-bridge.exe")
            self.assertEqual(plan["working_dir"], install_dir)
            self.assertEqual(
                plan["args"],
                [
                    "--parent",
                    e2e.unix_path_to_wine_z_drive(games_exe),
                    "--game",
                    e2e.unix_path_to_wine_z_drive(exe),
                    "--",
                    "-force-d3d12",
                ],
            )
            self.assertEqual(plan["drive_mappings"]["h:"], endfield_dir)
            self.assertEqual(len(plan["prefix_symlinks"]), 1)

    def test_resolve_silver_palace_bridge_and_aes192_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            runtime_root, hud_dir, prefix_dir, log_dir = self._make_fake_env(root)
            install_dir = root / "Silver Palace"
            shipping_exe = (
                install_dir
                / "SilverPalace/Binaries/Win64/SilverPalaceClient-Win64-Shipping.exe"
            )
            shipping_exe.parent.mkdir(parents=True)
            shipping_exe.write_bytes(b"MZ")

            bridge_dir = runtime_root / "silver-palace-bridge"
            bridge_dir.mkdir(parents=True)
            (bridge_dir / "dolphin-silver-palace-bridge.exe").write_bytes(b"MZ")
            udid = "0123456789abcdef0123456789abcdef0123"
            (bridge_dir / "device_udid.txt").write_text(udid, encoding="utf-8")

            install = {
                "id": "silver_palace",
                "game_id": "silver_palace",
                "display_name": "Silver Palace",
                "install_path": str(install_dir),
                "executable_path": str(shipping_exe),
                "settings": {"launch_args": "-dx12 -windowed"},
            }
            plan = e2e.resolve_game_plan(
                install=install,
                rule={},
                runtime_root=runtime_root,
                hud_dir=hud_dir,
                prefix_dir=prefix_dir,
                log_dir=log_dir,
                host_env={},
            )
            self.assertEqual(plan["bridge_kind"], "silver_palace")
            self.assertEqual(plan["executable"], bridge_dir / "dolphin-silver-palace-bridge.exe")
            self.assertEqual(plan["working_dir"], shipping_exe.parent)
            self.assertEqual(plan["drive_mappings"]["h:"], bridge_dir)

            args = plan["args"]
            def flag(name: str) -> str:
                return args[args.index(name) + 1]

            mem = flag("--mem")
            pipe = flag("--pipe")
            key_dec = _decrypt_silver_palace_b64(flag("--key")).decode("utf-8")
            self.assertEqual(key_dec, mem)
            self.assertTrue(mem.startswith("SilverPalace_"))
            self.assertTrue(pipe.startswith(r"\\.\pipe\SPLauncher_"))

            payload = json.loads(_decrypt_silver_palace_b64(flag("--payload")).decode("utf-8"))
            self.assertEqual(payload["DeviceUDID"], udid)
            self.assertEqual(
                payload["InstallDir"],
                e2e.unix_path_to_wine_z_drive(install_dir) + r"\SDKGamedata\Paks",
            )
            self.assertEqual(payload["IpcPipeName"], pipe)
            self.assertEqual(payload["SubPlatform"], "")
            self.assertEqual(payload["TrackId"], "")
            self.assertEqual(payload["account"], "")
            self.assertEqual(payload["env"], "official_global_release")
            self.assertGreater(payload["Timestamp"], 1_700_000_000)

            ticket_parts = payload["Ticket"].split("|")
            self.assertEqual(len(ticket_parts), 5)
            self.assertEqual(ticket_parts[0], "")
            self.assertEqual(ticket_parts[1], "")
            self.assertEqual(len(ticket_parts[3]), 23)
            self.assertEqual(ticket_parts[4], "dnMwVTlKbzFJejNUcEVmblRPUkhtN0Vo")

            sep = args.index("--")
            self.assertEqual(args[sep + 1 :], ["-dx12", "-windowed"])

    def test_analyze_log_pass_warn_fail(self) -> None:
        pass_res = e2e.analyze_log(
            "info:  DXVK: v3.2.1\ninfo:  D3D11Swapchain: 1920x1080\n",
            exit_code=-15,
            timed_out=True,
        )
        self.assertEqual(pass_res["status"], "PASS")
        self.assertTrue(pass_res["markers"]["dxvk"])
        self.assertTrue(pass_res["markers"]["swapchain"])
        self.assertEqual(pass_res["critical_errors"], {})

        warn_res = e2e.analyze_log(
            "warn:  wait on loader_section timed out\ninfo:  DXVK: v3.2.1\n",
            exit_code=-15,
            timed_out=True,
        )
        self.assertEqual(warn_res["status"], "WARN")
        self.assertEqual(warn_res["critical_errors"]["loader_section"], 1)

        fail_dll = e2e.analyze_log(
            "0024:err:module:import_dll Library RASAPI32.dll not found\n",
            exit_code=-15,
            timed_out=True,
        )
        self.assertEqual(fail_dll["status"], "FAIL")
        self.assertEqual(fail_dll["critical_errors"]["err:module:import_dll"], 1)
        self.assertEqual(len(fail_dll["missing_dlls"]), 1)

        fail_early = e2e.analyze_log("info: startup\n", exit_code=5, timed_out=False)
        self.assertEqual(fail_early["status"], "FAIL")
        self.assertEqual(fail_early["exit_code"], 5)


if __name__ == "__main__":
    unittest.main()
