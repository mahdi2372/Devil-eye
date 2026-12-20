"""Regression tests for v0.7.1 reliability, C#/.NET panel detection, and clean-PC FP fixes."""

from __future__ import annotations

import json
import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from devils_eye.collectors import helpers as col_helpers  # noqa: E402
from devils_eye.collectors.helpers import collect_user_binaries, powershell_json  # noqa: E402
from devils_eye.collectors.pe_inspect import inspect_pe  # noqa: E402
from devils_eye.collectors.services import ServiceCollector  # noqa: E402
from devils_eye.core.config import DEFAULT_POLICY, Policy  # noqa: E402
from devils_eye.core.models import Evidence  # noqa: E402
from devils_eye.core.platform_info import CmdResult, run_cmd  # noqa: E402
from devils_eye.detection.engine import DetectionEngine  # noqa: E402
from devils_eye.normalization.normalizer import Normalizer  # noqa: E402


def _build_dotnet_pe(path: Path, payload: bytes) -> None:
    """Create a minimal PE32+ image with a non-zero CLR DataDirectory and empty IAT."""
    pe_off = 0x80
    opt_size = 0xF0  # PE32+ optional header with 16 data directories
    sec_off = pe_off + 24 + opt_size
    header_end = sec_off + 40
    buf = bytearray(max(0x400, header_end) + len(payload) + 64)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, pe_off)
    buf[pe_off : pe_off + 4] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", buf, pe_off + 4, 0x8664, 1, 1700000000, 0, 0, opt_size, 0x0022)
    opt_off = pe_off + 24
    struct.pack_into("<H", buf, opt_off, 0x20B)  # PE32+
    struct.pack_into("<I", buf, opt_off + 108, 16)  # NumberOfRvaAndSizes
    # Data directory index 14 (CLR Runtime Header) -> offset 112 + 14*8
    struct.pack_into("<II", buf, opt_off + 112 + 14 * 8, 0x2000, 0x48)
    # Single .text section
    buf[sec_off : sec_off + 8] = b".text\x00\x00\x00"
    raw_ptr = 0x400
    struct.pack_into("<IIII", buf, sec_off + 8, len(payload), 0x1000, len(payload), raw_ptr)
    buf[raw_ptr : raw_ptr + len(payload)] = payload
    path.write_bytes(bytes(buf))


class V7ReliabilityFixTests(unittest.TestCase):
    def test_run_cmd_handles_raw_non_cp1252_bytes_cleanly(self):
        # 0x8d crashes cp1252's text=True reader thread; UTF-8 + errors='replace' never crashes
        res = run_cmd(
            [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'row:\\x8d\\xff:ok')"],
            timeout=10,
        )
        self.assertIsNotNone(res)
        self.assertTrue(res.ok)
        self.assertIn("row:", res.stdout)
        self.assertIn(":ok", res.stdout)

    def test_powershell_json_returns_empty_list_for_valid_zero_row_query(self):
        with mock.patch.object(col_helpers, "run_cmd", return_value=CmdResult(0, "[]\n", "")):
            self.assertEqual(powershell_json("Get-CimInstance __FilterToConsumerBinding"), [])
        with mock.patch.object(col_helpers, "run_cmd", return_value=CmdResult(0, "", "")):
            self.assertEqual(powershell_json("Get-CimInstance __FilterToConsumerBinding"), [])
        with mock.patch.object(col_helpers, "run_cmd", return_value=CmdResult(0, "null", "")):
            self.assertEqual(powershell_json("Get-CimInstance __FilterToConsumerBinding"), [])
        with mock.patch.object(col_helpers, "run_cmd", return_value=CmdResult(1, "", "err")):
            self.assertIsNone(powershell_json("Get-CimInstance __FilterToConsumerBinding"))

    def test_sig_bool_semantics(self):
        self.assertIs(Normalizer._sig_bool("Valid"), True)
        self.assertIs(Normalizer._sig_bool("NotSigned"), False)
        self.assertIs(Normalizer._sig_bool("HashMismatch"), False)
        self.assertIs(Normalizer._sig_bool("Revoked"), False)
        self.assertIs(Normalizer._sig_bool("UnknownError"), False)
        self.assertIsNone(Normalizer._sig_bool("Unchecked"))
        self.assertIsNone(Normalizer._sig_bool("FileMissing"))
        self.assertIsNone(Normalizer._sig_bool(""))

    def test_dotnet_csharp_panel_detection_without_native_iat(self):
        with tempfile.TemporaryDirectory() as td:
            pe_path = Path(td) / "PanelV2.exe"
            payload = (
                b"\x00kernel32.dll\x00OpenProcess\x00WriteProcessMemory\x00"
                b"VirtualProtectEx\x00ConfusedByAttribute\x00"
                b"costura.memory.dll.compressed\x00"
                + "HD-Player".encode("utf-16-le")
                + b"\x00\x00KeyAuthApp\x00"
            )
            _build_dotnet_pe(pe_path, payload)
            info = inspect_pe(str(pe_path), scan_strings=True)

        self.assertTrue(info["is_pe"])
        self.assertTrue(info["is_dotnet"])
        self.assertIn("OpenProcess", info["memory_rw_apis"])
        self.assertIn("WriteProcessMemory", info["memory_rw_apis"])
        self.assertIn("hd-player", info["cheat_keywords"])
        self.assertIn("memory_lib", info["cheat_keywords"])
        self.assertIn("ConfuserEx", info["packers"])
        self.assertIn("Costura.Fody", info["packers"])
        self.assertIn("keyauth_api", info["auth_sdk_hits"])

    def test_collect_user_binaries_prevents_appdata_starvation(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            discord_cache = root / "AppData" / "Discord" / "app-1.0"
            discord_cache.mkdir(parents=True)
            for i in range(90):
                (discord_cache / f"updater_{i}.dll").write_bytes(b"MZ" + b"\x00" * 64)

            desktop_panel = root / "Desktop" / "MyFolder" / "Sub" / "FF_Panel_VIP.exe"
            desktop_panel.parent.mkdir(parents=True)
            desktop_panel.write_bytes(b"MZ" + b"\x00" * 64)

            drive_panel = root / "D_Drive" / "Tools" / "xiter.dll"
            drive_panel.parent.mkdir(parents=True)
            drive_panel.write_bytes(b"MZ" + b"\x00" * 64)

            roots = [
                (root / "AppData", 3, True),
                (root / "Desktop", 3, False),
                (root / "D_Drive", 3, False),
            ]
            found = collect_user_binaries(roots=roots, per_root_cap=20, total_cap=50)
            names = {p.name for p in found}
            self.assertIn("FF_Panel_VIP.exe", names)
            self.assertIn("xiter.dll", names)
            # Discord inside AppData should be filtered out cleanly
            self.assertFalse(any(n.startswith("updater_") for n in names))

    def test_ntfs_mft_timestomp_skips_signed_program_files_and_flags_unsigned_user_binary(self):
        clean_ev = Evidence(
            kind="telemetry",
            source="Native:MFT_Timestomp",
            collector="deep_forensics",
            process_path=r"C:\Program Files\PowerShell\7\pwsh.EXE",
            data={
                "component": "ntfs_timestomp",
                "path": r"C:\Program Files\PowerShell\7\pwsh.EXE",
                "signed": True,
                "si_create_ft": 100,
                "fn_create_ft": 999999,
            },
        )
        msi_unverified_ev = Evidence(
            kind="telemetry",
            source="Native:MFT_Timestomp",
            collector="deep_forensics",
            process_path=r"C:\Program Files\WSL\wslservice.exe",
            data={
                "component": "ntfs_timestomp",
                "path": r"C:\Program Files\WSL\wslservice.exe",
                "si_create_ft": 100,
                "fn_create_ft": 999999,
            },
        )
        cheat_ev = Evidence(
            kind="telemetry",
            source="Native:MFT_Timestomp",
            collector="deep_forensics",
            process_path=r"C:\Users\player\Desktop\xiter.exe",
            data={
                "component": "ntfs_timestomp",
                "path": r"C:\Users\player\Desktop\xiter.exe",
                "signed": False,
                "si_create_ft": 100,
                "fn_create_ft": 999999,
            },
        )
        policy = Policy()
        snap = Normalizer().build([clean_ev, msi_unverified_ev, cheat_ev], policy.protected_names)
        indicators, _ = DetectionEngine(policy).run(snap)
        inds = [i for i in indicators if i.rule_id == "DE-FILE-003"]
        self.assertEqual(len(inds), 1)
        self.assertIn("xiter.exe", inds[0].location)

    def test_service_clean_path_with_spaces_and_hyphen(self):
        self.assertEqual(
            ServiceCollector._clean_path(r"C:\Program Files\My - Vendor\agent.exe -k netsvcs"),
            r"C:\Program Files\My - Vendor\agent.exe",
        )
        self.assertEqual(
            ServiceCollector._clean_path(r'"C:\Program Files\My - App\svc.exe" /run'),
            r"C:\Program Files\My - App\svc.exe",
        )

    def test_smartgaga_in_default_policies(self):
        cfg = json.loads((ROOT / "config" / "default_policy.json").read_text(encoding="utf-8"))
        default_names = {p["name"].lower() for p in DEFAULT_POLICY["protected_processes"]}
        file_names = {p["name"].lower() for p in cfg["protected_processes"]}
        for expected in ("projecttitan.exe", "androidprocess.exe", "hd-player.exe", "dnplayer.exe"):
            self.assertIn(expected, default_names)
            self.assertIn(expected, file_names)


if __name__ == "__main__":
    unittest.main()
