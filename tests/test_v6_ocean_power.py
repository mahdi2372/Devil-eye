"""v0.6.0 test suite: Deep forensics, RAM strings, .text hooks, MFT/ADS, ETW health, Clock tamper & Seal verification."""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_freefire_panel import _build_minimal_pe  # noqa: E402
from devils_eye.collectors.deep_forensics import (
    parse_clock_jump,
    parse_pca_app_launch,
    parse_pca_general_db,
    parse_setupapi_usb,
    parse_srum_strings,
    parse_zone_identifier,
)
from devils_eye.core.config import Policy
from devils_eye.core.models import Evidence
from devils_eye.detection.engine import DetectionEngine
from devils_eye.normalization.normalizer import Normalizer
from devils_eye.pipeline.orchestrator import Orchestrator
from devils_eye.reporting.exporter import export_forensic_bundle, verify_forensic_bundle, verify_report_file


class V6OceanPowerTests(unittest.TestCase):
    def test_parsers_pca_setupapi_zone_clock_srum(self):
        pca = parse_pca_app_launch(
            r"C:\Users\player\Downloads\ffpanel.exe|2026-12-19 14:22:01.100" + "\n"
            r"C:\Windows\System32\notepad.exe|2026-12-19 10:00:00.000"
        )
        self.assertEqual(len(pca), 2)
        self.assertEqual(pca[0]["executable"], "ffpanel.exe")
        self.assertIsNotNone(pca[0]["ts"])

        pdb_raw = (r"Runtime|0|C:\Users\player\Desktop\xiter_aim.exe|2026-12-19 15:00:00").encode("utf-16-le")
        pdb = parse_pca_general_db(pdb_raw)
        self.assertEqual(len(pdb), 1)
        self.assertEqual(pdb[0]["executable"], "xiter_aim.exe")

        usb = parse_setupapi_usb(
            ">>>  [Device Install (Hardware initiated) - USB\\VID_0781&PID_5583\\12345]\n"
            ">>>  Section start 2026/12/19 18:10:05.123\n"
            ">>>  [Device Install (Hardware initiated) - PCI\\VEN_8086]\n"
            ">>>  Section start 2026/12/19 01:00:00.000\n"
        )
        self.assertEqual(len(usb), 1)
        self.assertIn("VID_0781", usb[0]["device"])

        zi = parse_zone_identifier("[ZoneTransfer]\nZoneId=3\nHostUrl=https://cdn.discordapp.com/attachments/1/panel.exe\n")
        self.assertEqual(zi.get("ZoneId"), "3")
        self.assertIn("discordapp.com", zi.get("HostUrl", ""))

        self.assertIsNone(parse_clock_jump("2026-12-19T10:00:00Z", "2026-12-19T10:00:04Z"))
        jump = parse_clock_jump("2026-12-19T12:00:00Z", "2026-12-19T08:00:00Z")
        self.assertIsNotNone(jump)
        self.assertEqual(jump["direction"], "backward")

        srum_raw = b"\x00\x00" + r"C:\Temp\kdmapper.exe".encode("utf-16-le") + b"\x00\x00C:\\Tools\\panel.exe\x00"
        srum = parse_srum_strings(srum_raw)
        self.assertTrue(any("kdmapper.exe" in p.lower() for p in srum))
        self.assertTrue(any("panel.exe" in p.lower() for p in srum))

    def test_v6_rules_ram_hooks_mft_ads_clock_input_etw_mitm(self):
        policy = Policy.load()
        evs = [
            Evidence(
                kind="process", source="psutil", collector="processes", pid=4400,
                process_path=r"C:\Program Files\BlueStacks_nxt\HD-Player.exe",
                data={
                    "pid": 4400, "ppid": 100, "name": "HD-Player.exe",
                    "path": r"C:\Program Files\BlueStacks_nxt\HD-Player.exe",
                    "signed": True, "signature_status": "Valid", "publisher": "BlueStack Systems",
                },
            ),
            Evidence(
                kind="telemetry", source="Native:RAM:PcaSvc", collector="handles_usn", pid=990,
                process_path=r"C:\Windows\System32\svchost.exe",
                data={
                    "component": "ram_string_hit", "pid": 990, "process_name": "svchost.exe",
                    "service_tag": "PcaSvc", "process_path": r"C:\Windows\System32\svchost.exe",
                    "pattern": "keyauth.win/api", "encoding": "utf16le",
                    "addr": "0x000001A40000", "context": "https://keyauth.win/api/1.2/",
                },
            ),
            Evidence(
                kind="telemetry", source="Native:ModuleHookIntegrity", collector="handles_usn", pid=4400,
                process_path=r"C:\Program Files\BlueStacks_nxt\HD-Player.exe",
                data={
                    "component": "module_hook_or_reflective", "pid": 4400, "process_name": "HD-Player.exe",
                    "process_path": r"C:\Program Files\BlueStacks_nxt\HD-Player.exe",
                    "module": "ws2_32.dll", "hook_kind": "inline_hook",
                    "detail": "Export WSASend patched with detour opcode (E9 4A vs disk 48 89)", "addr": "0x7FF80010",
                },
            ),
            Evidence(
                kind="telemetry", source="Native:MFT_Timestomp", collector="deep_forensics",
                process_path=r"C:\Users\p\Downloads\helper.exe",
                data={
                    "component": "ntfs_timestomp", "path": r"C:\Users\p\Downloads\helper.exe",
                    "timestomped": True, "si_create_ft": 132000000000000000, "fn_create_ft": 133900000000000000,
                },
            ),
            Evidence(
                kind="telemetry", source="Native:NTFS_ADS", collector="deep_forensics",
                process_path=r"C:\Users\p\Desktop\notes.txt",
                data={"component": "ntfs_ads", "path": r"C:\Users\p\Desktop\notes.txt", "streams": [":panel.exe:$DATA"]},
            ),
            Evidence(
                kind="artifact", source="NTFS:Zone.Identifier", collector="deep_forensics",
                process_path=r"C:\Users\p\Downloads\ffpanel.exe",
                data={
                    "artifact": "zone_identifier", "path": r"C:\Users\p\Downloads\ffpanel.exe",
                    "zone_id": "3", "host_url": "https://cdn.discordapp.com/attachments/x/ffpanel.exe",
                    "cheat_host_url": True,
                },
            ),
            Evidence(
                kind="telemetry", source="Kernel-General:EID1", collector="deep_forensics",
                data={"component": "clock_tamper", "direction": "backward", "delta_seconds": -7200.0,
                      "old_iso": "2026-12-19T12:00:00Z", "new_iso": "2026-12-19T10:00:00Z"},
            ),
            Evidence(
                kind="telemetry", source="Watchdog:Timing", collector="watchdog",
                data={"component": "scan_tamper_watchdog", "reason": "system wall-clock shifted during scan",
                      "wall_elapsed": 1.0, "mono_elapsed": 50.0, "drift_seconds": -49.0},
            ),
            Evidence(
                kind="registry", source="ClassFilter", collector="kernel_boot",
                data={
                    "hive": "HKLM", "key": r"SYSTEM\CurrentControlSet\Control\Class\{4d36e96f-e325-11ce-bfc1-08002be10318}",
                    "value": "UpperFilters", "data": "interception", "category": "class_filter",
                },
            ),
            Evidence(
                kind="registry", source="ClassFilter", collector="kernel_boot",
                data={
                    "hive": "HKLM", "key": r"SYSTEM\CurrentControlSet\Control\Class\{4d36e96f-e325-11ce-bfc1-08002be10318}",
                    "value": "UpperFilters", "data": "mouclass", "category": "class_filter",
                },
            ),
            Evidence(
                kind="telemetry", source="ETW:ActiveSessions", collector="etw",
                data={"component": "etw_session_health", "active_count": 10, "missing_expected": ["EventLog-Security"]},
            ),
            Evidence(
                kind="telemetry", source="CertStore:Root", collector="deep_forensics",
                data={"component": "mitm_cert", "subject": "CN=DO_NOT_TRUST_FiddlerRoot", "thumbprint": "ABCD"},
            ),
            Evidence(
                kind="artifact", source="USNJournal:C:", collector="handles_usn",
                data={"artifact": "usn_journal", "drive": "C", "name": "svchost.exe", "old_name": "ffpanel.exe",
                      "deleted": False, "created": False, "renamed": True, "truncated": False, "ts_iso": "2026-12-19T12:00:00Z"},
            ),
        ]

        snap = Normalizer().build(evs, policy.protected_names)
        indicators, _ = DetectionEngine(policy).run(snap)
        rids = {i.rule_id for i in indicators}
        for expected in (
            "DE-MEM-004", "DE-MEM-005", "DE-FILE-003", "DE-FILE-004",
            "DE-FOR-002", "DE-FOR-003", "DE-MAC-002", "DE-ETW-001", "DE-NET-002", "DE-USN-001",
        ):
            self.assertIn(expected, rids, f"Missing expected rule {expected}")

        # Verify built-in mouclass filter does NOT fire DE-MAC-002
        mac_titles = [i.title for i in indicators if i.rule_id == "DE-MAC-002"]
        self.assertFalse(any("mouclass" in t.lower() for t in mac_titles))

    def test_offline_pca_setupapi_and_srum(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "Windows" / "appcompat" / "pca").mkdir(parents=True)
            (root / "Windows" / "INF").mkdir(parents=True)
            (root / "Windows" / "System32" / "sru").mkdir(parents=True)

            (root / "Windows" / "appcompat" / "pca" / "PcaAppLaunchDic.txt").write_text(
                r"C:\Users\p\Downloads\ffpanel_aimbot.exe|2026-12-19 19:00:00.000", encoding="utf-8"
            )
            (root / "Windows" / "INF" / "setupapi.dev.log").write_text(
                ">>>  [Device Install (Hardware initiated) - USBSTOR\\Disk&Ven_SanDisk\\999]\n"
                ">>>  Section start 2026/12/19 18:55:00.000\n",
                encoding="utf-8",
            )
            (root / "Windows" / "System32" / "sru" / "SRUDB.dat").write_bytes(
                r"header C:\Temp\kdmapper.exe trailer".encode("utf-16-le")
            )

            ws = root / "ws"
            orch = Orchestrator(workspace=ws)
            try:
                sess = orch.run(mode="offline", offline_root=root)
                rids = {i["rule_id"] for i in orch.store.query("SELECT rule_id FROM indicators WHERE scan_id=?", (sess.scan_id,))}
                self.assertIn("DE-FILE-002", rids)
                self.assertIn("DE-HWID-001", rids)
                rep = json.loads((ws / "reports" / f"report-{sess.scan_id}.json").read_text(encoding="utf-8"))
                self.assertTrue(any("[SetupAPI]" in u["device"] for u in rep.get("usb_devices", [])))
            finally:
                orch.store.close()

    def test_report_seal_and_bundle_tamper_resistance(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "img"
            (root / "Users" / "Player" / "Downloads").mkdir(parents=True)
            _build_minimal_pe(
                root / "Users" / "Player" / "Downloads" / "FFPanel.exe",
                extra_strings=b"https://keyauth.win/api/1.2/ aimbot headshot",
            )
            ws = Path(td) / "ws"
            orch = Orchestrator(workspace=ws, tournament_secret="TOURNEY-2026")
            try:
                sess = orch.run(mode="offline", offline_root=root)
                self.assertGreater(sess.verdict.score, 0.0)
                rjson = ws / "reports" / f"report-{sess.scan_id}.json"
                rhtml = ws / "reports" / f"report-{sess.scan_id}.html"

                # Export bundle BEFORE closing store
                zpath = export_forensic_bundle(sess.scan_id, rjson, rhtml, orch.store, ws / "exports")
            finally:
                orch.store.close()

            # Valid verification with correct secret
            ok = verify_report_file(rjson, secret="TOURNEY-2026", db_path=ws / "evidence.db")
            self.assertTrue(ok["valid"], ok)
            self.assertEqual(ok["algorithm"], "HMAC-SHA256")

            # Missing/wrong secret fails verification
            bad_sec = verify_report_file(rjson, secret="WRONG", db_path=ws / "evidence.db")
            self.assertFalse(bad_sec["valid"])

            # Verify exported bundle valid
            vzip = verify_forensic_bundle(zpath, secret="TOURNEY-2026")
            self.assertTrue(vzip["valid"], vzip)
            self.assertTrue(vzip["chain_verification"]["valid"])

            # Tamper report.json AFTER export & verify report fails
            rep_obj = json.loads(rjson.read_text(encoding="utf-8"))
            rep_obj["verdict"]["score"] = 88.5
            rep_obj["verdict"]["level"] = "CRITICAL"
            rjson.write_text(json.dumps(rep_obj), encoding="utf-8")
            tampered_rep = verify_report_file(rjson, secret="TOURNEY-2026")
            self.assertFalse(tampered_rep["valid"])

            # Forge forensic_chain.jsonl inside ZIP AND update manifest_sha256.json (bypass attack!)
            forged_zip = ws / "forged.zip"
            with zipfile.ZipFile(zpath, "r") as zin, zipfile.ZipFile(forged_zip, "w") as zout:
                entries = {}
                for name in zin.namelist():
                    if name == "manifest_sha256.json":
                        continue
                    data = zin.read(name)
                    if name == "forensic_chain.jsonl":
                        data = data.replace(b"scan_begin", b"FORGERY!!!")
                    entries[name] = hashlib.sha256(data).hexdigest()
                    zout.writestr(name, data)
                man = json.loads(zin.read("manifest_sha256.json").decode("utf-8"))
                man["files"] = entries
                zout.writestr("manifest_sha256.json", json.dumps(man).encode("utf-8"))

            bypass_res = verify_forensic_bundle(forged_zip, secret="TOURNEY-2026")
            self.assertFalse(bypass_res["valid"])
            self.assertFalse(bypass_res["chain_verification"]["valid"])


if __name__ == "__main__":
    unittest.main()
