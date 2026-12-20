"""Regression tests for v0.7.1 reliability, C#/.NET panel detection, and clean-PC FP fixes."""

from __future__ import annotations

import json
import io
import os
import struct
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from devils_eye.collectors import helpers as col_helpers  # noqa: E402
from devils_eye.collectors.base import PipelineContext  # noqa: E402
from devils_eye.collectors.helpers import collect_user_binaries, powershell_json  # noqa: E402
from devils_eye.collectors.pe_inspect import inspect_pe  # noqa: E402
from devils_eye.collectors.processes import ProcessCollector  # noqa: E402
from devils_eye.collectors.services import ServiceCollector  # noqa: E402
from devils_eye.collectors import wmi_persist  # noqa: E402
from devils_eye.api.server import DashboardState  # noqa: E402
from devils_eye.cli_menu import _run_animated_scan  # noqa: E402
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
    def test_console_scan_animation_runs_and_clears_its_status_line(self):
        class TTY(io.StringIO):
            def isatty(self):
                return True

        class FakeOrchestrator:
            @staticmethod
            def run(mode, offline_root=None):
                time.sleep(0.16)
                return mode, offline_root

        output = TTY()
        with mock.patch("sys.stdout", output):
            result = _run_animated_scan(FakeOrchestrator(), "forensic")

        self.assertEqual(result, ("forensic", None))
        self.assertIn("DEVIL'S EYE", output.getvalue())
        self.assertIn("\r" + (" " * 80) + "\r", output.getvalue())

    def test_dashboard_exposes_live_scan_state_and_elapsed_start(self):
        started = threading.Event()
        release = threading.Event()

        class FakeOrchestrator:
            policy = Policy()

            def run(self, mode):
                started.set()
                release.wait(timeout=2)
                return SimpleNamespace(scan_id="scan-1", to_dict=lambda: {"scan_id": "scan-1"})

        state = DashboardState(FakeOrchestrator())
        worker = threading.Thread(target=state.run_scan, args=("forensic",))
        worker.start()
        try:
            self.assertTrue(started.wait(timeout=1))
            self.assertTrue(state.running)
            self.assertEqual(state.running_mode, "forensic")
            self.assertIsNotNone(state.started_at)
            self.assertEqual(state.last_error, "")
        finally:
            release.set()
            worker.join(timeout=2)
        self.assertFalse(worker.is_alive())
        self.assertFalse(state.running)
        self.assertEqual(state.sessions[0].scan_id, "scan-1")

    def test_dashboard_scan_failure_is_reported_and_clears_running_state(self):
        class FakeOrchestrator:
            policy = Policy()

            @staticmethod
            def run(mode):
                raise RuntimeError("telemetry source failed")

        state = DashboardState(FakeOrchestrator())
        with self.assertLogs("devils_eye.api", level="ERROR"):
            result = state.run_scan(mode="scan")
        self.assertIsNone(result)
        self.assertFalse(state.running)
        self.assertEqual(state.last_error, "telemetry source failed")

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

    def test_signature_batch_normalizes_status_for_all_callers(self):
        rows = [
            {"Path": r"C:\Apps\good.exe", "Status": "Valid", "Publisher": "Vendor"},
            {"Path": r"C:\Apps\missing-sig.exe", "Status": "NotSigned", "Publisher": ""},
        ]
        with mock.patch("devils_eye.native.native_available", return_value=False), mock.patch.object(
            col_helpers, "powershell_json", return_value=rows
        ):
            result, failed = col_helpers.verify_signatures_batch([r"C:\Apps\good.exe", r"C:\Apps\missing-sig.exe"])

        self.assertEqual(failed, 0)
        self.assertIs(result[r"c:\apps\good.exe"]["chain_valid"], True)
        self.assertEqual(result[r"c:\apps\good.exe"]["status"], "Valid")
        self.assertIs(result[r"c:\apps\missing-sig.exe"]["chain_valid"], False)

    def test_signature_unavailable_is_not_treated_as_unsigned(self):
        with mock.patch("devils_eye.native.native_available", return_value=False), mock.patch.object(
            col_helpers, "powershell_json", return_value=None
        ):
            result, failed = col_helpers.verify_signatures_batch([r"C:\Apps\unknown.exe"])

        self.assertEqual(failed, 1)
        self.assertNotIn(r"c:\apps\unknown.exe", result)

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

    def test_psutil_process_iter_rejects_invalid_sessionid_regression(self):
        allowed = {"pid", "ppid", "name", "exe", "cmdline", "username", "create_time"}

        class FakeProc:
            info = {
                "pid": 4242, "ppid": 100, "name": "panel.exe",
                "exe": r"C:\Temp\panel.exe", "cmdline": ["panel.exe"],
                "username": "user", "create_time": 1700000000.0,
            }

        class FakePsutil:
            NoSuchProcess = ProcessLookupError
            AccessDenied = PermissionError

            @staticmethod
            def process_iter(attrs=None):
                for a in attrs or []:
                    if a not in allowed:
                        raise ValueError(f"invalid attr name {a!r}")
                return [FakeProc()]

        with mock.patch.dict(sys.modules, {"psutil": FakePsutil}):
            rows = ProcessCollector()._via_psutil()
        self.assertIsNotNone(rows)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["pid"], 4242)

    def test_pe_rule_skips_benign_installer_and_go_runtime_catches_real_panel(self):
        go_runtime = Evidence(
            kind="signature", source="WinVerifyTrust/Authenticode", collector="signatures",
            process_path=r"C:\ProgramData\GitHub\primer\primer.exe",
            data={
                "path": r"C:\ProgramData\GitHub\primer\primer.exe",
                "status": "NotSigned", "chain_valid": False,
                "pe": {
                    "is_pe": True, "memory_rw_apis": ["VirtualAllocEx"],
                    "injection_apis": ["SetThreadContext"],
                    "input_hook_apis": [], "cheat_keywords": [], "masquerade_original": "",
                },
            },
        )
        inno_installer = Evidence(
            kind="signature", source="WinVerifyTrust/Authenticode", collector="signatures",
            process_path=r"C:\rtools45\unins000.exe",
            data={
                "path": r"C:\rtools45\unins000.exe",
                "status": "NotSigned", "chain_valid": False,
                "pe": {
                    "is_pe": True, "memory_rw_apis": [],
                    "injection_apis": [],
                    "input_hook_apis": ["SetWindowsHookExW"],
                    "cheat_keywords": [], "masquerade_original": "",
                },
            },
        )
        real_panel = Evidence(
            kind="signature", source="WinVerifyTrust/Authenticode", collector="signatures",
            process_path=r"C:\Users\player\Desktop\panel.exe",
            data={
                "path": r"C:\Users\player\Desktop\panel.exe",
                "status": "NotSigned", "chain_valid": False,
                "pe": {
                    "is_pe": True,
                    "memory_rw_apis": ["OpenProcess", "WriteProcessMemory"],
                    "injection_apis": ["CreateRemoteThread"],
                    "input_hook_apis": [], "cheat_keywords": [], "masquerade_original": "",
                },
            },
        )
        policy = Policy()
        snap = Normalizer().build([go_runtime, inno_installer, real_panel], policy.protected_names)
        inds, _ = DetectionEngine(policy).run(snap)
        pe2 = [i for i in inds if i.rule_id == "DE-PE-002"]
        self.assertEqual(len(pe2), 1)
        self.assertIn("panel.exe", pe2[0].location)

    def test_wmi_persistence_flat_consumer_and_binding(self):
        responses = [
            [{"Name": "Filt", "Query": "SELECT * FROM Win32_ProcessStartTrace"}],
            [{"Name": "Cons", "ConsumerType": "CommandLineEventConsumer", "CommandLineTemplate": r"C:\Temp\x.exe"}],
            [{"Filter": r'__EventFilter.Name="Filt"', "Consumer": r'CommandLineEventConsumer.Name="Cons"'}],
        ]
        with mock.patch.object(wmi_persist, "is_windows", return_value=True), \
             mock.patch.object(wmi_persist, "powershell_json", side_effect=responses):
            ctx = PipelineContext(policy=Policy(), mode="scan", workspace=Path("."))
            res = wmi_persist.WmiSubscriptionCollector().collect(ctx)
        self.assertEqual(res.errors, [])
        self.assertEqual(len(res.evidences), 3)
        self.assertEqual(res.evidences[1].data["consumer_type"], "CommandLineEventConsumer")

    def test_signature_unique_paths_skips_unprotected_system32_modules(self):
        from devils_eye.collectors.signatures import SignatureCollector

        ctx = PipelineContext(policy=Policy(), mode="scan", workspace=Path("."))
        ctx.shared["processes"] = [
            {"pid": 100, "name": "hd-player.exe", "path": r"C:\Program Files\BlueStacks\HD-Player.exe"},
            {"pid": 200, "name": "git.exe", "path": r"C:\Program Files\Git\cmd\git.exe"},
        ]
        ctx.shared["modules"] = [
            # Protected process OS DLL -> kept
            {"pid": 100, "module_path": r"C:\Windows\System32\protected_check.dll"},
            # Unprotected process OS DLL -> skipped (avoids 1000+ redundant WinVerifyTrust calls)
            {"pid": 200, "module_path": r"C:\Windows\System32\git_redundant.dll"},
            # Unprotected process 3rd-party DLL -> kept
            {"pid": 200, "module_path": r"C:\Users\player\Desktop\cheat_hook.dll"},
        ]
        paths = [p.lower() for p in SignatureCollector()._unique_paths(ctx)]
        self.assertIn(r"c:\windows\system32\protected_check.dll", paths)
        self.assertIn(r"c:\users\player\desktop\cheat_hook.dll", paths)
        self.assertNotIn(r"c:\windows\system32\git_redundant.dll", paths)

    def test_de_staged_001_catches_staged_panel_exe_even_before_launch(self):
        staged_ev = Evidence(
            kind="artifact",
            source="StagingSweep:Desktop",
            collector="artifacts",
            process_path=r"C:\Users\player\OneDrive\Desktop\FFH4X_Panel_VIP.exe",
            hash_sha256="aa" * 32,
            data={
                "artifact": "staged_binary",
                "path": r"C:\Users\player\OneDrive\Desktop\FFH4X_Panel_VIP.exe",
                "name": "FFH4X_Panel_VIP.exe",
                "ext": ".exe",
                "signed": False,
                "signature_status": "NotSigned",
                "publisher": "",
                "sha256": "aa" * 32,
                "pe": {
                    "is_pe": True,
                    "packers": ["ConfuserEx"],
                    "high_entropy_sections": [".text(7.5)"],
                    "cheat_keywords": ["hd-player", "aimbot"],
                    "auth_sdk_hits": ["keyauth_api"],
                    "memory_rw_apis": ["OpenProcess", "WriteProcessMemory"],
                    "injection_apis": [],
                    "input_hook_apis": [],
                },
            },
        )
        policy = Policy()
        snap = Normalizer().build([staged_ev], policy.protected_names)
        inds, _ = DetectionEngine(policy).run(snap)
        rids = {i.rule_id for i in inds}
        self.assertIn("DE-STAGED-001", rids)
        self.assertIn("DE-PE-002", rids)
        self.assertIn("DE-AUTH-001", rids)

    def test_dotnet8_singlefile_apphost_detection_without_clr_dir(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "SingleFilePanel.exe"
            pe_off = 0x80
            opt_size = 0xF0
            sec_off = pe_off + 24 + opt_size
            payload = (
                b"Microsoft.NETCore.App\x00System.Windows.Forms\x00"
                b"\x00kernel32.dll\x00OpenProcess\x00WriteProcessMemory\x00"
                b"aimbot\x00keyauth.win/api/1.2/\x00"
            )
            buf = bytearray(0x400 + len(payload) + 32)
            buf[0:2] = b"MZ"
            struct.pack_into("<I", buf, 0x3C, pe_off)
            buf[pe_off : pe_off + 4] = b"PE\x00\x00"
            struct.pack_into("<HHIIIHH", buf, pe_off + 4, 0x8664, 1, 1700000000, 0, 0, opt_size, 0x0022)
            opt_off = pe_off + 24
            struct.pack_into("<H", buf, opt_off, 0x20B)
            struct.pack_into("<I", buf, opt_off + 108, 16)
            # Deliberately CLR DataDirectory == (0, 0) just like .NET 8 single-file apphost
            buf[sec_off : sec_off + 8] = b".text\x00\x00\x00"
            struct.pack_into("<IIII", buf, sec_off + 8, len(payload), 0x1000, len(payload), 0x400)
            buf[0x400 : 0x400 + len(payload)] = payload
            p.write_bytes(bytes(buf))
            info = inspect_pe(str(p), scan_strings=True)

        self.assertTrue(info["is_dotnet"])
        self.assertIn("OpenProcess", info["memory_rw_apis"])
        self.assertIn("WriteProcessMemory", info["memory_rw_apis"])
        self.assertIn("aimbot", info["cheat_keywords"])
        self.assertIn("keyauth_domain", info["auth_sdk_hits"])

    def test_onedrive_desktop_discovered_in_default_scan_roots(self):
        from devils_eye.collectors.helpers import default_user_scan_roots

        with tempfile.TemporaryDirectory() as td:
            up = Path(td) / "User"
            od_desk = up / "OneDrive" / "Desktop"
            od_desk.mkdir(parents=True)
            with mock.patch.dict(os.environ, {"USERPROFILE": str(up), "OneDrive": str(up / "OneDrive")}, clear=False):
                roots = [str(p[0]).lower() for p in default_user_scan_roots(include_drives=False)]
            self.assertIn(str(od_desk.resolve()).lower(), roots)

    def test_signature_memo_avoids_duplicate_native_verification(self):
        from devils_eye.collectors.helpers import _SIG_MEMO, verify_signatures_batch

        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "sample.exe"
            f.write_bytes(b"MZ" + b"\x00" * 128)
            _SIG_MEMO.clear()
            fake_rows = [{"path": str(f), "status": "NotSigned", "publisher": ""}]
            with mock.patch("devils_eye.native.native_available", return_value=True), \
                 mock.patch("devils_eye.native.verify_signatures_native", return_value=fake_rows) as m_nat:
                res1, fb1 = verify_signatures_batch([str(f)])
                res2, fb2 = verify_signatures_batch([str(f)])
            self.assertEqual(fb1, 0)
            self.assertEqual(fb2, 0)
            self.assertFalse(res1[str(f).lower()]["chain_valid"])
            self.assertFalse(res2[str(f).lower()]["chain_valid"])
            self.assertEqual(m_nat.call_count, 1)


if __name__ == "__main__":
    unittest.main()
