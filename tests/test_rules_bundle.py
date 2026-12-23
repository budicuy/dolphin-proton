import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().parents[1] / "scripts" / "build-rules-bundle.py"


def _load_mod():
    spec = importlib.util.spec_from_file_location("build_rules_bundle", SCRIPT_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestRulesBundle(unittest.TestCase):
    def test_repo_rules_build_valid_bundle(self):
        mod = _load_mod()
        rules_dir = Path(__file__).resolve().parents[1] / "rules"
        bundle = mod.build_bundle(rules_dir, source_commit="deadbeef")
        self.assertEqual(bundle["schema_version"], 1)
        self.assertEqual(bundle["source_commit"], "deadbeef")
        self.assertEqual(
            sorted(bundle["games"].keys()),
            ["endfield", "genshin", "gfl2", "hi3", "hsr", "nte", "petit_planet", "wuwa", "zzz"],
        )
        self.assertEqual(bundle["games"]["wuwa"]["env"]["SteamGameId"], "3513350")
        self.assertEqual(
            bundle["games"]["hsr"]["runner_overrides"]["dolphin_proton"]["env"],
            {
                "BLOCK_FIRST_REQ": "1",
                "DOLPHIN_PROTON_FORCE_STEAM_SHIM": "1",
                "STUB_WINTRUST": "1",
            },
        )
        self.assertTrue(bundle["games"]["petit_planet"]["defaults"]["wayland"])
        self.assertTrue(bundle["games"]["gfl2"]["defaults"]["wayland"])

    def test_rejects_security_and_schema_violations(self):
        mod = _load_mod()
        bad_cases = [
            {"game_id": "wrong_name"},
            {"game_id": "bad", "unset_env": ["WINEPREFIX"]},
            {"game_id": "bad", "unset_env": [" WINEPREFIX "]},
            {"game_id": "bad", "ensure_files": [{"if_exists_rel": "../a", "create_rel": "b"}]},
            {"game_id": "bad", "ensure_files": [{"if_exists_rel": "a", "create_rel": "/etc/x"}]},
            {"game_id": "bad", "prefix_symlinks": [{"user_dir_rel": "AppData", "name_prefix": "X", "count": 257, "target_root": "dev_shm"}]},
            {"game_id": "bad", "prefix_symlinks": [{"user_dir_rel": "AppData", "name_prefix": "X", "target_root": "tmp"}]},
            {"game_id": "bad", "prefix_symlinks": [{"user_dir_rel": "AppData", "name_prefix": "a b", "target_root": "dev_shm"}]},
            {"game_id": "bad", "prefix_symlinks": [{"user_dir_rel": "AppData", "name_prefix": "a\nb", "target_root": "dev_shm"}]},
            {"game_id": "bad", "defaults": {"graphics_api": "vulkan"}},
            {"game_id": "bad", "launch_args": ["   "]},
            {"game_id": "bad", "unknown_field": 123},
        ]
        for case in bad_cases:
            with tempfile.TemporaryDirectory() as td:
                Path(td, "bad.json").write_text(json.dumps(case), encoding="utf-8")
                with self.assertRaises(ValueError, msg=f"should reject {case}"):
                    mod.build_bundle(Path(td))
