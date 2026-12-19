"""Tests for Free Fire panel EXE/DLL detection, static PE analysis, forensic
artifacts, collector bug-fix regressions, and false-positive guards."""

import hashlib
import json
import os
import struct
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import devils_eye.pipeline.orchestrator as orch_mod  # noqa: E402
from devils_eye.allowlist.reputation import ReputationService  # noqa: E402
from devils_eye.collectors import registry  # noqa: E402
from devils_eye.collectors.artifacts import ArtifactCollector  # noqa: E402
from devils_eye.collectors.base import Collector, PipelineContext  # noqa: E402
from devils_eye.collectors.eventlog import EventLogCollector  # noqa: E402
from devils_eye.collectors.forensic_parsers import (  # noqa: E402
    filetime_to_unix,
    parse_lnk_target,
    parse_recycle_bin_i,
    parse_shimcache,
    webkit_to_unix,
)
from devils_eye.collectors.helpers import expand_windows_path, is_self_process, powershell_json  # noqa: E402
from devils_eye.collectors.pe_inspect import inspect_pe  # noqa: E402
from devils_eye.core.config import Policy  # noqa: E402
from devils_eye.core.models import (  # noqa: E402
    CollectorResult,
    Evidence,
    Indicator,
    TelemetryAvailability,
)
from devils_eye.core.platform_info import CmdResult  # noqa: E402
from devils_eye.pipeline.orchestrator import Orchestrator  # noqa: E402
from devils_eye.scoring.risk import ScoringEngine  # noqa: E402

ORIGINAL_ALL = registry.all_collectors


def _build_minimal_pe(
    path: Path,
    *,
    section_name: bytes = b".text\x00\x00\x00",
    dll_name: bytes = b"KERNEL32.dll",
    func_names: list[bytes] | None = None,
    extra_strings: bytes = b"",
    high_entropy: bool = False,
) -> None:
    """Create a valid minimal PE32+ executable with real section & import table."""
    func_names = func_names or [b"ExitProcess"]
    pe_off = 0x80
    opt_size = 0xF0
    sec_off = pe_off + 24 + opt_size
    sec_raw_ptr = 0x200
    sec_vaddr = 0x1000

    # Build import table inside section starting at RVA 0x1000
    # Layout inside section:
    # 0x000..0x028: Import descriptors (2 * 20 bytes: 1 entry + null terminator)
    # 0x030..     : ILT (8 bytes * (len(funcs)+1))
    # ...         : DLL name + Hint/Name entries + extra strings
    ilt_rel = 0x40
    cursor = ilt_rel + 8 * (len(func_names) + 1)
    dll_rva = sec_vaddr + cursor
    payload = bytearray(0x2000)
    payload[cursor:cursor + len(dll_name) + 1] = dll_name + b"\x00"
    cursor += len(dll_name) + 2

    hint_rvas = []
    for fn in func_names:
        hint_rvas.append(sec_vaddr + cursor)
        # 2-byte hint + function name + NUL
        payload[cursor:cursor + 2] = b"\x00\x00"
        payload[cursor + 2:cursor + 2 + len(fn) + 1] = fn + b"\x00"
        cursor += 2 + len(fn) + 2

    # Write ILT
    for idx, hrva in enumerate(hint_rvas):
        struct.pack_into("<Q", payload, ilt_rel + idx * 8, hrva)
    # Write Import Descriptor
    struct.pack_into("<IIIII", payload, 0, sec_vaddr + ilt_rel, 0, 0, dll_rva, sec_vaddr + ilt_rel)

    if extra_strings:
        payload[cursor:cursor + len(extra_strings)] = extra_strings
        cursor += len(extra_strings) + 4
    if high_entropy:
        # Fill remaining section bytes with deterministic SHA-256 stream (~7.95 bits/byte)
        pos = cursor
        counter = 0
        while pos < len(payload):
            block = hashlib.sha256(counter.to_bytes(4, "little")).digest()
            take = min(len(block), len(payload) - pos)
            payload[pos:pos + take] = block[:take]
            pos += take
            counter += 1

    buf = bytearray(sec_raw_ptr + len(payload))
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, pe_off)
    buf[pe_off:pe_off + 4] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", buf, pe_off + 4, 0x8664, 1, 0, 0, 0, opt_size, 0x0022)
    opt_off = pe_off + 24
    struct.pack_into("<H", buf, opt_off, 0x20B)  # PE32+
    # DataDirectory[1] = Import Table at opt_off + 112 + 8
    struct.pack_into("<II", buf, opt_off + 112 + 8, sec_vaddr, 40)
    # Section header
    buf[sec_off:sec_off + 8] = section_name[:8].ljust(8, b"\x00")
    struct.pack_into("<IIII", buf, sec_off + 8, len(payload), sec_vaddr, len(payload), sec_raw_ptr)
    buf[sec_raw_ptr:] = payload
    path.write_bytes(buf)


class StaticPEAndRegressionTests(unittest.TestCase):
    def test_pe_inspector_detects_ff_panel_and_benign(self):
        with tempfile.TemporaryDirectory() as tmp:
            panel = Path(tmp) / "MegaPanel.exe"
            ver_blob = (
                "OriginalFilename".encode("utf-16le") + b"\x00\x00"
                + "svchost.exe".encode("utf-16le") + b"\x00\x00"
            )
            _build_minimal_pe(
                panel,
                section_name=b"UPX0",
                func_names=[b"OpenProcess", b"VirtualAllocEx", b"WriteProcessMemory", b"CreateRemoteThread"],
                extra_strings=b"HD-Player.exe libil2cpp aimbot headshot " + ver_blob,
                high_entropy=True,
            )
            pe = inspect_pe(str(panel), scan_strings=True)
            self.assertTrue(pe["is_pe"])
            self.assertIn("UPX", pe["packers"])
            self.assertTrue(pe["high_entropy_sections"])
            self.assertIn("WriteProcessMemory", pe["memory_rw_apis"])
            self.assertIn("CreateRemoteThread", pe["injection_apis"])
            self.assertIn("hd-player", pe["cheat_keywords"])
            self.assertIn("aimbot", pe["cheat_keywords"])
            self.assertEqual(pe["masquerade_original"], "svchost.exe")

            benign = Path(tmp) / "notes.exe"
            _build_minimal_pe(benign, func_names=[b"ExitProcess"], extra_strings=b"Notepad clone v1.0")
            pe_ok = inspect_pe(str(benign), scan_strings=True)
            self.assertTrue(pe_ok["is_pe"])
            self.assertEqual(pe_ok["packers"], [])
            self.assertEqual(pe_ok["cheat_keywords"], [])
            self.assertEqual(pe_ok["injection_apis"], [])
            self.assertEqual(pe_ok["masquerade_original"], "")

    def test_powershell_json_handles_double_convert_and_trailing(self):
        with mock.patch("devils_eye.collectors.helpers.run_cmd") as m_run:
            m_run.return_value = CmdResult(0, '[{"Name":"HD-Player.exe"}]', "")
            rows = powershell_json("Get-CimInstance Win32_Process | ConvertTo-Json -Depth 4")
            self.assertEqual(rows, [{"Name": "HD-Player.exe"}])
            # Ensure trailing ConvertTo-Json was stripped before wrapping
            sent = m_run.call_args[0][0][0]
            self.assertEqual(sent.lower().count("convertto-json"), 1)

            # Defensive unwrap if PowerShell somehow returned stringified JSON
            m_run.return_value = CmdResult(0, '"[{\\"Name\\":\\"test.exe\\"}]"', "")
            self.assertEqual(powershell_json("Get-Process"), [{"Name": "test.exe"}])

    def test_collector_order_signatures_after_modules_services_drivers(self):
        names = [c.name for c in ORIGINAL_ALL()]
        sig_idx = names.index("signatures")
        for dep in ("processes", "modules", "services", "drivers", "overlays"):
            self.assertLess(names.index(dep), sig_idx, f"{dep} must run before signatures")
        self.assertLess(names.index("modules"), names.index("memory"))

    def test_prefetch_utf16le_parses_full_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            pf = Path(tmp) / "MEGAPNL.EXE-1234ABCD.pf"
            hdr = bytearray(216)
            struct.pack_into("<I", hdr, 0, 26)
            hdr[4:8] = b"SCCA"
            name_bytes = "MEGAPNL.EXE".encode("utf-16le")
            hdr[16:16 + len(name_bytes)] = name_bytes
            struct.pack_into("<Q", hdr, 128, 133000000000000000)
            struct.pack_into("<I", hdr, 208, 7)
            pf.write_bytes(hdr)
            parsed = ArtifactCollector._parse_prefetch(pf)
            self.assertIsNotNone(parsed)
            self.assertEqual(parsed["executable"], "MEGAPNL.EXE")
            self.assertEqual(parsed["run_count"], 7)

    def test_eventlog_message_field_parser(self):
        msg = (
            "Process accessed:\r\n"
            "SourceImage: C:\\Users\\Player\\Downloads\\Panel.exe\r\n"
            "TargetImage: C:\\Program Files\\BlueStacks_nxt\\HD-Player.exe\r\n"
            "GrantedAccess: 0x1FFFFF\r\n"
        )
        fields = EventLogCollector._parse_message_fields(msg)
        self.assertEqual(fields["SourceImage"], r"C:\Users\Player\Downloads\Panel.exe")
        self.assertEqual(fields["TargetImage"], r"C:\Program Files\BlueStacks_nxt\HD-Player.exe")
        self.assertEqual(fields["GrantedAccess"], "0x1FFFFF")

    def test_scoring_tie_includes_second_subject(self):
        engine = ScoringEngine(Policy.load())
        i1 = Indicator("R1", "r", "process_integrity", 6.0, 1.0, "t", "d",
                       subject_key="a", process_path="a", evidence_ids=["e1"])
        i2 = Indicator("R2", "r", "process_integrity", 6.0, 1.0, "t", "d",
                       subject_key="b", process_path="b", evidence_ids=["e2"])
        res = engine.score([i1, i2], {})
        self.assertAlmostEqual(res.subject_scores["a"], 6.0)
        self.assertAlmostEqual(res.subject_scores["b"], 6.0)
        self.assertAlmostEqual(res.global_score, 6.9)

    def test_expand_windows_path(self):
        self.assertEqual(
            expand_windows_path(r"\??\C:\Windows\System32\drivers\afd.sys", windir=r"C:\Windows"),
            r"C:\Windows\System32\drivers\afd.sys",
        )
        self.assertEqual(
            expand_windows_path(r"\SystemRoot\System32\drivers\tcpip.sys", windir=r"C:\Windows"),
            r"C:\Windows\System32\drivers\tcpip.sys",
        )

    def test_keyauth_detection_in_exe_and_dll(self):
        with tempfile.TemporaryDirectory() as tmp:
            ka_exe = Path(tmp) / "VIPPanel.exe"
            _build_minimal_pe(
                ka_exe,
                extra_strings="https://keyauth.win/api/1.2/ KeyAuthApp".encode("utf-16le"),
            )
            pe_exe = inspect_pe(str(ka_exe), scan_strings=True)
            self.assertIn("keyauth_domain", pe_exe["auth_sdk_hits"])
            self.assertIn("keyauth_api", pe_exe["auth_sdk_hits"])

            ka_dll = Path(tmp) / "KeyAuth.dll"
            _build_minimal_pe(ka_dll, extra_strings=b"auth.gg client")
            pe_dll = inspect_pe(str(ka_dll), scan_strings=True)
            self.assertIn("keyauth_dll", pe_dll["auth_sdk_hits"])
            self.assertIn("authgg", pe_dll["auth_sdk_hits"])

    def test_self_process_guard(self):
        self.assertTrue(is_self_process(os.getpid(), ""))
        self.assertFalse(is_self_process(999999, r"C:\Users\Player\Downloads\Panel.exe"))

    def test_forensic_binary_parsers_shimcache_recycle_lnk(self):
        # 1) ShimCache 10ts entry
        p_bytes = r"C:\Users\Player\Downloads\FFLoader.exe".encode("utf-16le")
        ft = 133500000000000000
        entry_body = struct.pack("<H", len(p_bytes)) + p_bytes + struct.pack("<QI", ft, 0)
        blob = b"\x00" * 48 + b"10ts" + struct.pack("<II", 0, len(entry_body)) + entry_body
        shim = parse_shimcache(blob)
        self.assertEqual(len(shim), 1)
        self.assertTrue(shim[0]["path"].endswith("FFLoader.exe"))
        self.assertIsNotNone(shim[0]["last_modified_ts"])

        # 2) Recycle Bin $I v2
        orig = r"C:\Users\Player\Desktop\KeyAuthPanel.exe".encode("utf-16le")
        i_blob = struct.pack("<QqQI", 2, 409600, ft, len(orig) // 2) + orig
        rec = parse_recycle_bin_i(i_blob)
        self.assertIsNotNone(rec)
        self.assertEqual(rec["executable"], "KeyAuthPanel.exe")
        self.assertEqual(rec["size"], 409600)
        self.assertTrue(rec["deleted_iso"])

        # 3) Minimal LNK with LinkInfo local path
        hdr = bytearray(76)
        struct.pack_into("<I", hdr, 0, 0x4C)
        struct.pack_into("<I", hdr, 20, 0x02)  # HasLinkInfo
        target_b = b"C:\\Temp\\xiter.exe\x00"
        li = bytearray(28 + len(target_b))
        struct.pack_into("<IIIIIII", li, 0, len(li), 28, 1, 0, 28, 0, 0)
        li[28:] = target_b
        self.assertEqual(parse_lnk_target(bytes(hdr) + bytes(li)), r"C:\Temp\xiter.exe")
        self.assertIsNotNone(filetime_to_unix(ft))
        self.assertIsNotNone(webkit_to_unix(13350000000000000))


class FreeFirePanelCollector(Collector):
    """Simulated Windows host running BlueStacks (Free Fire) + Panel EXE/DLL."""

    name = "ff_panel_fixture"
    requires_windows = False

    def __init__(self, include_panel: bool = True):
        super().__init__()
        self.include_panel = include_panel

    def collect(self, ctx: PipelineContext) -> CollectorResult:
        r = self._result()
        for src in ("processes", "modules", "signatures", "persistence_registry",
                    "services", "drivers", "network", "defender", "sysmon",
                    "eventlog", "memory", "artifacts", "overlays"):
            r.availability.append(TelemetryAvailability(src, True, "fixture", 1.0, src))

        now = time.time()
        hd_path = r"C:\Program Files\BlueStacks_nxt\HD-Player.exe"
        panel_path = r"C:\Users\Player\Downloads\MegaFFPanel.exe"
        proxy_dll = r"C:\Users\Player\Downloads\version.dll"
        portable_path = r"D:\Tools\notes.exe"

        r.evidences.append(Evidence(
            kind="system", source="OS_Baseline", collector=self.name,
            data={
                "hostname": "FF-PC-01", "os": "Windows 11 Pro", "user": "Player", "elevated": True,
                "product_name": "Windows 11 Pro", "display_version": "23H2", "build": "22631",
                "machine_guid": "1111-2222", "bios": "AMI (F10)",
                "install_ts": now - 90 * 86400, "install_iso": "2026-09-20 08:00:00 UTC",
                "days_since_install": 90.0, "last_boot_iso": "2026-12-19 10:00:00 UTC",
                "user_profiles": [{"user": "Player", "path": r"C:\Users\Player", "created_ts": now - 90 * 86400, "created_iso": "2026-09-20 08:05:00 UTC"}],
            },
        ))
        r.evidences.append(Evidence(
            kind="process", source="Win32_Process", collector=self.name, pid=4000,
            process_path=hd_path,
            data={
                "pid": 4000, "ppid": 1000, "name": "HD-Player.exe", "path": hd_path,
                "cmdline": f'"{hd_path}" --instance Nougat32', "created": now - 1200,
                "parent_path": r"C:\Windows\explorer.exe",
                "sha256": "11" * 32, "signed": True, "publisher": "BlueStack Systems, Inc.",
                "signature_status": "Valid",
            },
        ))
        # Benign unsigned portable app (should NOT escalate alone)
        r.evidences.append(Evidence(
            kind="process", source="Win32_Process", collector=self.name, pid=4100,
            process_path=portable_path,
            data={
                "pid": 4100, "ppid": 1000, "name": "notes.exe", "path": portable_path,
                "cmdline": f'"{portable_path}"', "created": now - 900,
                "parent_path": r"C:\Windows\explorer.exe",
                "sha256": "22" * 32, "signed": False, "publisher": "",
                "signature_status": "NotSigned",
            },
        ))
        if not self.include_panel:
            return r

        # --- Free Fire Panel EXE + DLL + Overlay + ADB + Forensic deleted trace ---
        r.evidences.append(Evidence(
            kind="process", source="Win32_Process", collector=self.name, pid=5100,
            process_path=panel_path,
            data={
                "pid": 5100, "ppid": 1000, "name": "MegaFFPanel.exe", "path": panel_path,
                "cmdline": f'"{panel_path}"', "created": now - 300,
                "parent_path": r"C:\Windows\explorer.exe",
                "sha256": "99" * 32, "signed": False, "publisher": "",
                "signature_status": "NotSigned",
            },
        ))
        r.evidences.append(Evidence(
            kind="module", source="EnumProcessModules", collector=self.name, pid=5100,
            process_path=panel_path,
            data={
                "pid": 5100, "process_path": panel_path, "module_path": proxy_dll,
                "name": "version.dll", "base": "0x7FF800010000", "size": 65536,
                "sha256": "88" * 32, "signed": False, "publisher": "",
                "signature_status": "NotSigned",
            },
        ))
        r.evidences.append(Evidence(
            kind="signature", source="Get-AuthenticodeSignature", collector=self.name,
            process_path=panel_path, hash_sha256="99" * 32,
            data={
                "path": panel_path, "status": "NotSigned", "publisher": "",
                "chain_valid": False, "sha256": "99" * 32, "exists": True,
                "pe": {
                    "is_pe": True, "is_dll": False, "packers": ["UPX"],
                    "high_entropy_sections": ["UPX1(7.65)"],
                    "memory_rw_apis": ["OpenProcess", "WriteProcessMemory"],
                    "injection_apis": ["CreateRemoteThread"],
                    "input_hook_apis": ["GetAsyncKeyState"],
                    "cheat_keywords": ["hd-player", "aimbot", "headshot", "libil2cpp"],
                    "auth_sdk_hits": ["keyauth_domain", "keyauth_api"],
                    "masquerade_original": "",
                },
            },
        ))
        r.evidences.append(Evidence(
            kind="network", source="Get-DnsClientCache", collector=self.name,
            data={"dns_entry": "keyauth.win", "dns_data": "104.21.10.10"},
        ))
        r.evidences.append(Evidence(
            kind="event", source="Security", collector=self.name,
            data={"channel": "Security", "event_id": 1102, "time_created": "2026-12-19T12:00:00Z",
                  "message": "The audit log was cleared.", "fields": {}},
        ))
        r.evidences.append(Evidence(
            kind="artifact", source="BrowserDownload:Chrome", collector=self.name,
            process_path=r"C:\Users\Player\Downloads\KeyAuthPanel.zip",
            data={"artifact": "browser_download", "browser": "Chrome",
                  "path": r"C:\Users\Player\Downloads\KeyAuthPanel.zip",
                  "executable": "KeyAuthPanel.zip", "url": "https://example.invalid/KeyAuthPanel.zip",
                  "size": 102400, "ts": now - 1800, "ts_iso": "2026-12-19 16:00:00 UTC",
                  "exists_on_disk": False},
        ))
        r.evidences.append(Evidence(
            kind="artifact", source="RecycleBin", collector=self.name,
            process_path=r"C:\Users\Player\Downloads\KeyAuthPanel.zip",
            data={"artifact": "recycle_bin", "path": r"C:\Users\Player\Downloads\KeyAuthPanel.zip",
                  "executable": "KeyAuthPanel.zip", "size": 102400,
                  "deleted_ts": now - 600, "deleted_iso": "2026-12-19 16:20:00 UTC",
                  "exists_on_disk": False},
        ))
        r.evidences.append(Evidence(
            kind="artifact", source="USBSTOR", collector=self.name,
            data={"artifact": "usb_device", "device": "SanDisk Ultra USB", "serial": "ABC123",
                  "last_seen_ts": now - 3600, "last_seen_iso": "2026-12-19 15:30:00 UTC"},
        ))
        r.evidences.append(Evidence(
            kind="overlay", source="user32:EnumWindows", collector=self.name, pid=5100,
            process_path=panel_path,
            data={
                "pid": 5100, "process_name": "MegaFFPanel.exe", "process_path": panel_path,
                "title": "FF Panel VIP - Aimbot", "exstyle": "0x80028",
                "topmost": True, "transparent_layered": True, "title_match": True,
            },
        ))
        r.evidences.append(Evidence(
            kind="network", source="Get-NetTCPConnection", collector=self.name, pid=5100,
            process_path=panel_path,
            data={
                "pid": 5100, "process_path": panel_path,
                "local": "127.0.0.1:50123", "remote": "127.0.0.1:5555",
                "state": "ESTABLISHED", "protocol": "TCP",
            },
        ))
        r.evidences.append(Evidence(
            kind="telemetry", source="Get-MpPreference", collector=self.name,
            process_path=r"C:\Users\Player\Downloads",
            data={
                "component": "defender_exclusion",
                "exclusion_kind": "path",
                "value": r"C:\Users\Player\Downloads",
            },
        ))
        r.evidences.append(Evidence(
            kind="artifact", source="BAM:S-1-5-21", collector=self.name,
            process_path=r"C:\Users\Player\Desktop\FFXiter.exe",
            data={
                "artifact": "bam", "path": r"C:\Users\Player\Desktop\FFXiter.exe",
                "executable": "FFXiter.exe", "exists_on_disk": False,
            },
        ))
        return r


class FreeFirePipelineTests(unittest.TestCase):
    def tearDown(self):
        registry.all_collectors = ORIGINAL_ALL
        orch_mod.all_collectors = ORIGINAL_ALL

    def test_freefire_panel_triggers_high_or_critical(self):
        col = FreeFirePanelCollector(include_panel=True)
        registry.all_collectors = lambda: [col]
        orch_mod.all_collectors = registry.all_collectors
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            orch = Orchestrator(policy=Policy.load(), workspace=Path(tmp))
            session = orch.run(mode="forensic")
            rows = orch.store.query(
                "SELECT DISTINCT rule_id FROM indicators WHERE scan_id=? AND suppressed=0",
                (session.scan_id,),
            )
            fired = {r["rule_id"] for r in rows}
            for expected in ("DE-PROC-003", "DE-MOD-004", "DE-PE-001", "DE-PE-002",
                             "DE-AUTH-001", "DE-TEL-004",
                             "DE-FF-001", "DE-FF-002", "DE-DEF-001", "DE-FILE-002"):
                self.assertIn(expected, fired, f"{expected} should have fired")
            self.assertIn(session.verdict.level, ("HIGH RISK", "CRITICAL"))
            # Check report JSON includes A-to-Z forensic timeline starting Day-1
            rep = json.loads(Path(session.report_paths[0]).read_text(encoding="utf-8"))
            self.assertTrue(rep["third_party_binaries"])
            self.assertTrue(rep["forensic_traces"])
            self.assertTrue(rep["forensic_timeline"])
            self.assertEqual(rep["forensic_timeline"][0]["category"], "Day-1 Baseline")
            self.assertTrue(rep["forensic_deleted"])
            self.assertTrue(rep["forensic_downloads"])
            self.assertTrue(rep["usb_devices"])
            # Regression check: EvidenceStore query matches SHA-256 and path LIKE (UI drill-down)
            like = "%megaffpanel%"
            ev_rows = orch.store.query(
                "SELECT * FROM evidence WHERE scan_id=? AND ("
                "lower(process_path)=? OR lower(hash_sha256)=? "
                "OR lower(process_path) LIKE ? OR lower(data_json) LIKE ?)",
                (session.scan_id, "99" * 32, "99" * 32, like, like),
            )
            self.assertTrue(ev_rows)
            orch.store.close()

    def test_clean_emulator_and_portable_tool_stays_clean(self):
        col = FreeFirePanelCollector(include_panel=False)
        registry.all_collectors = lambda: [col]
        orch_mod.all_collectors = registry.all_collectors
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            orch = Orchestrator(policy=Policy.load(), workspace=Path(tmp))
            session = orch.run(mode="scan")
            self.assertEqual(session.verdict.level, "CLEAN")
            self.assertLess(session.verdict.score, 10.0)
            orch.store.close()


if __name__ == "__main__":
    unittest.main()
