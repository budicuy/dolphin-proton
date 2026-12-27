"""Unit tests for wineserver protocol codegen and protocol_gen.rs sync."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_gen():
    path = REPO_ROOT / "scripts/gen-wineserver-protocol.py"
    spec = importlib.util.spec_from_file_location("gen_wineserver_protocol", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class WineserverProtocolTests(unittest.TestCase):
    def test_parser_and_generator_synthetic(self) -> None:
        mod = _load_gen()
        pdef = (
            "@REQ(new_process)\n"
            "    int x;\n"
            "@END\n"
            "@REQ(allocate_locally_unique_id)\n"
            "@REPLY\n"
            "@END\n"
        )
        hdr = """
        enum request {
            REQ_new_process,
            REQ_allocate_locally_unique_id,
            REQ_NB_REQUESTS
        };
        #define SERVER_PROTOCOL_VERSION 932
        """
        opcodes = mod.parse_protocol_def(pdef)
        self.assertEqual(opcodes, ["new_process", "allocate_locally_unique_id"])
        ver, hdr_ops = mod.parse_header(hdr)
        self.assertEqual(ver, 932)
        self.assertEqual(hdr_ops, opcodes)

        rust = mod.generate_rust(opcodes, ver)
        self.assertIn("pub const SERVER_PROTOCOL_VERSION: u32 = 932;", rust)
        self.assertIn("pub const REQ_NB_REQUESTS: usize = 2;", rust)
        self.assertIn("NewProcess = 0,", rust)
        self.assertIn("AllocateLocallyUniqueId = 1,", rust)
        self.assertIn('"allocate_locally_unique_id",', rust)

    def test_checked_in_protocol_gen_constants(self) -> None:
        gen_path = REPO_ROOT / "wineserver-rs/src/protocol_gen.rs"
        self.assertTrue(gen_path.is_file(), f"Missing {gen_path}")
        text = gen_path.read_text(encoding="utf-8")
        self.assertIn("pub const SERVER_PROTOCOL_VERSION: u32 = 932;", text)
        self.assertIn("pub const REQ_NB_REQUESTS: usize = 312;", text)
        self.assertIn("NewProcess = 0,", text)
        self.assertIn("InitFirstThread = 5,", text)
        self.assertIn("InitThread = 6,", text)
        self.assertIn("AllocateLocallyUniqueId = 254,", text)
        self.assertIn("GetInprocSyncFd = 301,", text)
        self.assertIn("FsyncFreeShmIdx = 311,", text)

    def test_matches_wine_cachyos_protocol_def_if_present(self) -> None:
        mod = _load_gen()
        wine_src = mod._discover_wine_src(REPO_ROOT)
        if wine_src is None:
            self.skipTest("wine-cachyos source checkout not present")
        pdef = wine_src / "server/protocol.def"
        hdr = wine_src / "include/wine/server_protocol.h"
        gen_path = REPO_ROOT / "wineserver-rs/src/protocol_gen.rs"
        args = [
            "--protocol-def",
            str(pdef),
            "--out",
            str(gen_path),
            "--check",
        ]
        if hdr.is_file():
            args.extend(["--header", str(hdr)])
        self.assertEqual(mod.main(args), 0)

        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "protocol_gen.rs"
            rc = mod.main(
                [
                    "--protocol-def",
                    str(pdef),
                    "--out",
                    str(out),
                    *(["--header", str(hdr)] if hdr.is_file() else []),
                ]
            )
            self.assertEqual(rc, 0)
            self.assertEqual(out.read_text(encoding="utf-8"), gen_path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
