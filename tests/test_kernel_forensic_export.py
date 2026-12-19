"""Tests for Kernel/Boot/BYOVD/Cross-View rules, Tamper-Evident Logger,
Forensic Evidence Exporter, and Offline Forensic Image Scanner."""

import json
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import devils_eye.pipeline.orchestrator as orch_mod  # noqa: E402
from devils_eye.collectors import registry  # noqa: E402
from devils_eye.collectors.base import Collector, PipelineContext  # noqa: E402
from devils_eye.core.config import Policy  # noqa: E402
from devils_eye.core.models import CollectorResult, Evidence, TelemetryAvailability  # noqa: E402
from devils_eye.pipeline.orchestrator import Orchestrator  # noqa: E402
from devils_eye.reporting.exporter import export_forensic_bundle, verify_forensic_bundle  # noqa: E402
from test_freefire_panel import _build_minimal_pe  # noqa: E402

ORIGINAL_ALL = registry.all_collectors


class KernelAndRootkitFixture(Collector):
    name = "kernel_rootkit_fixture"
    requires_windows = False

    def __init__(self, include_threats: bool = True):
        super().__init__()
        self.include_threats = include_threats

    def collect(self, ctx: PipelineContext) -> CollectorResult:
        r = self._result()
        for src in ("processes", "modules", "signatures", "drivers", "kernel_boot", "eventlog", "persistence_registry"):
            r.availability.append(TelemetryAvailability(src, True, "fixture", 1.0, src))

        r.evidences.append(Evidence(
            kind="system", source="OS_Baseline", collector=self.name,
            data={"hostname": "KRN-TEST", "os": "Windows 11 Pro", "user": "Admin", "elevated": True},
        ))
        r.evidences.append(Evidence(
            kind="telemetry", source="UEFI_SecureBoot", collector=self.name,
            data={
                "component": "uefi_secure_boot", "firmware_type": "UEFI",
                "secure_boot_enabled": False,
                "uefi_chain_sizes": {"PK": 800, "KEK": 1500, "db": 3200, "dbx": 12000},
                "tpm": {"TpmPresent": True, "TpmReady": True},
            },
        ))
        r.evidences.append(Evidence(
            kind="telemetry", source="DeviceGuard_CI_ELAM", collector=self.name,
            data={
                "component": "code_integrity_hvci_elam",
                "vbs_running": False, "hvci_running": False,
                "vulnerable_driver_blocklist": False, "elam_drivers": ["WdBoot"], "elam_policy": 3,
            },
        ))
        if not self.include_threats:
            return r

        # Active boot tamper + BYOVD + Cross-View + Kernel Persistence + Telemetry
        r.evidences.append(Evidence(
            kind="telemetry", source="bcdedit", collector=self.name,
            data={"component": "boot_config", "testsigning": "Yes", "nointegritychecks": "Yes", "debug": "No"},
        ))
        r.evidences.append(Evidence(
            kind="driver", source="Win32_SystemDriver", collector=self.name,
            process_path=r"C:\Users\Public\Temp\iqvw64e.sys",
            data={
                "name": "iqvw64e", "image_path": r"C:\Users\Public\Temp\iqvw64e.sys",
                "state": "RUNNING", "start": "AUTO", "signed": True,
                "publisher": "Intel Corporation", "sha256": "aa" * 32,
            },
        ))
        r.evidences.append(Evidence(
            kind="driver", source="CrossView:EnumDeviceDrivers", collector=self.name,
            process_path=r"C:\Temp\ghostdrv.sys",
            data={
                "name": "ghostdrv", "image_path": r"C:\Temp\ghostdrv.sys",
                "state": "RUNNING", "start": "KERNEL_LOADED",
                "cross_view_hidden_wmi": True, "exists_on_disk": False,
                "signed": False, "publisher": "", "signature_status": "NotSigned",
            },
        ))
        r.evidences.append(Evidence(
            kind="telemetry", source="CrossView:ToolhelpVsWMI", collector=self.name,
            pid=7777, process_path="hidden_proc.exe",
            data={"component": "cross_view_process", "pid": 7777, "name": "hidden_proc.exe",
                  "reason": "present in Toolhelp32 snapshot but absent in Win32_Process"},
        ))
        r.evidences.append(Evidence(
            kind="registry", source="ServiceDll:FakeSvc", collector=self.name,
            process_path=r"C:\Users\Public\Temp\svcdll.dll",
            data={"hive": "HKLM", "key": r"SYSTEM\CurrentControlSet\Services\FakeSvc\Parameters",
                  "value": "ServiceDll", "data": r"C:\Users\Public\Temp\svcdll.dll",
                  "category": "service_dll", "service": "FakeSvc"},
        ))
        r.evidences.append(Evidence(
            kind="event", source="Microsoft-Windows-Sysmon/Operational", collector=self.name,
            data={"channel": "Microsoft-Windows-Sysmon/Operational", "event_id": 6,
                  "time_created": "2026-12-19T16:00:00Z",
                  "fields": {"ImageLoaded": r"C:\Temp\ghostdrv.sys", "Signed": "false", "SignatureStatus": "NotSigned"}},
        ))
        return r


class KernelForensicExportTests(unittest.TestCase):
    def tearDown(self):
        registry.all_collectors = ORIGINAL_ALL
        orch_mod.all_collectors = ORIGINAL_ALL

    def test_kernel_byovd_boot_crossview_and_exporter(self):
        col = KernelAndRootkitFixture(include_threats=True)
        registry.all_collectors = lambda: [col]
        orch_mod.all_collectors = registry.all_collectors
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            tmp_p = Path(tmp)
            orch = Orchestrator(policy=Policy.load(), workspace=tmp_p)
            session = orch.run(mode="forensic")

            rows = orch.store.query(
                "SELECT DISTINCT rule_id FROM indicators WHERE scan_id=? AND suppressed=0",
                (session.scan_id,),
            )
            fired = {r["rule_id"] for r in rows}
            for expected in ("DE-KRN-001", "DE-KRN-002", "DE-KRN-003", "DE-KRN-004",
                             "DE-KRN-005", "DE-KRN-006", "DE-KRN-007"):
                self.assertIn(expected, fired, f"{expected} should have fired")
            self.assertIn(session.verdict.level, ("HIGH RISK", "CRITICAL"))

            # Verify tamper-evident SQLite hash chain
            chain_ok = orch.store.verify_integrity_chain(session.scan_id)
            self.assertTrue(chain_ok["valid"])
            self.assertGreaterEqual(chain_ok["scan_entries"], 4)

            # Export forensic bundle ZIP and verify SHA-256 manifest
            rjson = Path(next(p for p in session.report_paths if p.endswith(".json")))
            rhtml = Path(next(p for p in session.report_paths if p.endswith(".html")))
            zpath = export_forensic_bundle(session.scan_id, rjson, rhtml, orch.store, tmp_p / "exports")
            self.assertTrue(zpath.exists())
            ver = verify_forensic_bundle(zpath)
            self.assertTrue(ver["valid"])
            self.assertEqual(ver["scan_id"], session.scan_id)

            # Tampering with bundle file breaks verification
            tampered = tmp_p / "tampered.zip"
            with zipfile.ZipFile(zpath, "r") as zin, zipfile.ZipFile(tampered, "w") as zout:
                for item in zin.infolist():
                    data = zin.read(item.filename)
                    if item.filename == "report.json":
                        data = data + b" "
                    zout.writestr(item, data)
            self.assertFalse(verify_forensic_bundle(tampered)["valid"])

            # Tampering with SQLite forensic_log breaks chain verification
            orch.store.conn.execute("UPDATE forensic_log SET payload_json='{}' WHERE seq=1")
            orch.store.conn.commit()
            self.assertFalse(orch.store.verify_integrity_chain()["valid"])
            orch.store.close()

    def test_posture_only_secureboot_hvci_off_stays_clean(self):
        col = KernelAndRootkitFixture(include_threats=False)
        registry.all_collectors = lambda: [col]
        orch_mod.all_collectors = registry.all_collectors
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            orch = Orchestrator(policy=Policy.load(), workspace=Path(tmp))
            session = orch.run(mode="scan")
            self.assertEqual(session.verdict.level, "CLEAN")
            self.assertLess(session.verdict.score, 10.0)
            orch.store.close()

    def test_offline_forensic_scanner_mounted_image(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            root = Path(tmp) / "mounted_win"
            (root / "Windows" / "Prefetch").mkdir(parents=True)
            (root / "Windows" / "System32" / "drivers" / "etc").mkdir(parents=True)
            (root / "Users" / "Player" / "Downloads").mkdir(parents=True)
            (root / "$Recycle.Bin" / "S-1-5-21").mkdir(parents=True)

            # 1) Offline BYOVD driver
            _build_minimal_pe(
                root / "Windows" / "System32" / "drivers" / "iqvw64e.sys",
                func_names=[b"MmMapIoSpace", b"IoCreateSymbolicLink"],
            )
            # 2) Offline KeyAuth panel EXE
            _build_minimal_pe(
                root / "Users" / "Player" / "Downloads" / "FFPanel.exe",
                extra_strings=b"https://keyauth.win/api/1.2/ aimbot headshot",
            )
            # 3) Offline Recycle Bin $I
            orig = r"C:\Users\Player\Downloads\Bypass.exe".encode("utf-16le")
            i_blob = struct.pack("<QqQI", 2, 12345, 133500000000000000, len(orig) // 2) + orig
            (root / "$Recycle.Bin" / "S-1-5-21" / "$I99999").write_bytes(i_blob)

            ws = Path(tmp) / "ws"
            orch = Orchestrator(policy=Policy.load(), workspace=ws)
            session = orch.run(mode="offline", offline_root=root)
            rows = orch.store.query(
                "SELECT DISTINCT rule_id FROM indicators WHERE scan_id=? AND suppressed=0",
                (session.scan_id,),
            )
            fired = {r["rule_id"] for r in rows}
            for expected in ("DE-KRN-004", "DE-AUTH-001", "DE-PE-002", "DE-FILE-002"):
                self.assertIn(expected, fired, f"Offline scan should fire {expected}")
            orch.store.close()


if __name__ == "__main__":
    unittest.main()
