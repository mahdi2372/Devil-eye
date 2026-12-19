"""Tests for regf parser (Amcache/SYSTEM/SOFTWARE), custom YARA-lite AOB rules,
native handle/USN/macro/HWID/anti-cleaner rules, opt-in ADB & Threat-Intel."""

import io
import json
import struct
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import devils_eye.pipeline.orchestrator as orch_mod  # noqa: E402
from devils_eye.allowlist.threat_intel import ThreatIntelService  # noqa: E402
from devils_eye.collectors import registry  # noqa: E402
from devils_eye.collectors.adb_emulator import AdbEmulatorCollector  # noqa: E402
from devils_eye.collectors.base import Collector, PipelineContext  # noqa: E402
from devils_eye.collectors.pe_inspect import inspect_pe, match_hex_aob  # noqa: E402
from devils_eye.collectors.regf_parser import parse_amcache_entries, read_hive_values  # noqa: E402
from devils_eye.core.config import Policy  # noqa: E402
from devils_eye.core.models import CollectorResult, Evidence, TelemetryAvailability  # noqa: E402
from devils_eye.core.platform_info import CmdResult  # noqa: E402
from devils_eye.normalization.normalizer import HostSnapshot  # noqa: E402
from devils_eye.pipeline.orchestrator import Orchestrator  # noqa: E402
from test_freefire_panel import _build_minimal_pe  # noqa: E402

ORIGINAL_ALL = registry.all_collectors


def _build_synthetic_regf() -> bytes:
    """Construct a valid minimal Windows regf hive with InventoryApplicationFile."""
    hbin = bytearray(0x2000)
    hbin[0:4] = b"hbin"
    struct.pack_into("<II", hbin, 4, 0, 0x2000)

    pos = 0x20  # relative to hbin base (0x1000)

    def alloc_cell(payload: bytes) -> int:
        nonlocal pos
        total = ((4 + len(payload) + 7) // 8) * 8
        rel = pos
        struct.pack_into("<i", hbin, pos, -total)
        hbin[pos + 4:pos + 4 + len(payload)] = payload
        pos += total
        return rel

    def make_vk(name: str, vtype: int, value_bytes: bytes) -> int:
        nb = name.encode("latin-1")
        data_off = alloc_cell(value_bytes)
        vk = bytearray(20 + len(nb))
        vk[0:2] = b"vk"
        struct.pack_into("<HIIII", vk, 2, len(nb), len(value_bytes), data_off, vtype, 0x0001)
        vk[20:] = nb
        return alloc_cell(bytes(vk))

    def make_nk(name: str, sub_offs: list[int], vk_offs: list[int]) -> int:
        nb = name.encode("latin-1")
        sub_list_off = 0xFFFFFFFF
        if sub_offs:
            lf = bytearray(4 + 8 * len(sub_offs))
            lf[0:2] = b"lf"
            struct.pack_into("<H", lf, 2, len(sub_offs))
            for idx, soff in enumerate(sub_offs):
                struct.pack_into("<I4s", lf, 4 + idx * 8, soff, b"TEST")
            sub_list_off = alloc_cell(bytes(lf))
        val_list_off = 0xFFFFFFFF
        if vk_offs:
            vl = struct.pack(f"<{len(vk_offs)}I", *vk_offs)
            val_list_off = alloc_cell(vl)
        nk = bytearray(76 + len(nb))
        nk[0:2] = b"nk"
        struct.pack_into("<H", nk, 2, 0x0020)
        struct.pack_into("<I", nk, 20, len(sub_offs))
        struct.pack_into("<I", nk, 28, sub_list_off)
        struct.pack_into("<I", nk, 36, len(vk_offs))
        struct.pack_into("<I", nk, 40, val_list_off)
        struct.pack_into("<H", nk, 72, len(nb))
        nk[76:] = nb
        return alloc_cell(bytes(nk))

    vk_path = make_vk("LowerCaseLongPath", 1, r"c:\users\player\downloads\ffpanel.exe\x00".replace("\\x00", "\x00").encode("utf-16le"))
    vk_fid = make_vk("FileId", 1, ("0000" + "ab" * 20 + "\x00").encode("utf-16le"))
    vk_pub = make_vk("Publisher", 1, "Unknown\x00".encode("utf-16le"))
    entry_nk = make_nk("item0", [], [vk_path, vk_fid, vk_pub])
    iaf_nk = make_nk("InventoryApplicationFile", [entry_nk], [])
    root_nk = make_nk("Root", [iaf_nk], [])

    hdr = bytearray(0x1000)
    hdr[0:4] = b"regf"
    struct.pack_into("<I", hdr, 36, root_nk)
    return bytes(hdr) + bytes(hbin)


class V5FeatureTests(unittest.TestCase):
    def tearDown(self):
        registry.all_collectors = ORIGINAL_ALL
        orch_mod.all_collectors = ORIGINAL_ALL

    def test_regf_amcache_binary_parser(self):
        raw = _build_synthetic_regf()
        entries = parse_amcache_entries(raw)
        self.assertEqual(len(entries), 1)
        self.assertTrue(entries[0]["path"].endswith("ffpanel.exe"))
        self.assertEqual(entries[0]["sha1"], "ab" * 20)
        self.assertEqual(entries[0]["publisher"], "Unknown")
        self.assertEqual(read_hive_values(raw, r"InventoryApplicationFile\item0")["Publisher"], "Unknown")

    def test_custom_aob_wildcard_and_yara_lite(self):
        blob = b"\x90\x90\x48\x8b\x05\x12\x34\x56\x78\x48\x85\xc0\xc3"
        self.assertTrue(match_hex_aob(blob, "48 8B 05 ?? ?? ?? ?? 48 85 C0"))
        self.assertFalse(match_hex_aob(blob, "48 8B 05 ?? ?? ?? ?? 90 90"))

        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "CustomPanel.exe"
            _build_minimal_pe(exe, extra_strings=b"https://keyauth.win/api/1.2/ HD-Player.exe libil2cpp aimbot")
            pe = inspect_pe(str(exe), scan_strings=True)
            ids = {h["id"] for h in pe["custom_sig_hits"]}
            self.assertIn("YARA-FF-KEYAUTH-V1", ids)
            self.assertIn("YARA-FF-PANEL-AOB", ids)

    def test_opt_in_adb_and_threat_intel_mocked(self):
        pol = Policy.load()
        pol.raw["adb_check"] = True
        pol.raw["threat_intel_enabled"] = True

        # 1) ADB collector with mocked run_cmd
        ctx = PipelineContext(policy=pol)
        ctx.shared["processes"] = [{"pid": 100, "name": "HD-Player.exe", "path": r"C:\Program Files\BlueStacks_nxt\HD-Player.exe"}]
        with mock.patch("devils_eye.collectors.adb_emulator.is_windows", return_value=True), \
             mock.patch("devils_eye.collectors.adb_emulator.which", return_value="adb.exe"), \
             mock.patch("devils_eye.collectors.adb_emulator.run_cmd") as m_cmd:
            m_cmd.side_effect = [
                CmdResult(0, "List of devices attached\n127.0.0.1:5555\tdevice\n", ""),
                CmdResult(0, "root 900 1 0 0 S frida-server\n", ""),
                CmdResult(0, "-rwxr-xr-x root root 12345 libcheat.so\n", ""),
                CmdResult(0, "/system/xbin/su\n", ""),
            ]
            res = AdbEmulatorCollector().collect(ctx)
        comps = {e.data.get("component") for e in res.evidences}
        self.assertIn("adb_suspicious_proc", comps)
        self.assertIn("adb_tmp_artifact", comps)

        # 2) ThreatIntelService with mocked MalwareBazaar response
        snap = HostSnapshot()
        from devils_eye.normalization.normalizer import ProcessView
        snap.processes[500] = ProcessView(
            pid=500, name="BadPanel.exe", path=r"C:\Users\Player\Downloads\BadPanel.exe",
            sha256="cc" * 32, signed=False,
        )
        fake_resp = io.BytesIO(json.dumps({"query_status": "ok", "data": [{"signature": "AgentTesla", "tags": ["panel"]}]}).encode("utf-8"))
        with mock.patch("urllib.request.urlopen", return_value=mock.MagicMock(__enter__=lambda s: fake_resp, __exit__=lambda *a: False)):
            hits = ThreatIntelService(pol).enrich(snap)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].data["family"], "AgentTesla")

    def test_v5_rules_handle_usn_wipe_macro_hwid_custom_ti_adb(self):
        class V5Fixture(Collector):
            name = "v5_fixture"
            requires_windows = False

            def collect(self, ctx):
                r = self._result()
                for src in ("processes", "modules", "signatures", "handles_usn", "artifacts", "adb_emulator"):
                    r.availability.append(TelemetryAvailability(src, True, "fixture", 1.0, src))
                now = time.time()
                r.evidences.append(Evidence(
                    kind="system", source="OS_Baseline", collector=self.name,
                    data={"hostname": "FF-V5", "os": "Windows 11", "user": "Player", "elevated": True, "days_since_install": 30.0},
                ))
                r.evidences.append(Evidence(
                    kind="process", source="Win32_Process", collector=self.name, pid=2000,
                    process_path=r"C:\Program Files\BlueStacks_nxt\HD-Player.exe",
                    data={"pid": 2000, "name": "HD-Player.exe", "path": r"C:\Program Files\BlueStacks_nxt\HD-Player.exe",
                          "signed": True, "publisher": "BlueStack Systems, Inc.", "signature_status": "Valid"},
                ))
                panel = r"C:\Users\Player\Downloads\BrutalPanel.exe"
                r.evidences.append(Evidence(
                    kind="process", source="Win32_Process", collector=self.name, pid=2100,
                    process_path=panel,
                    data={"pid": 2100, "name": "BrutalPanel.exe", "path": panel, "sha256": "dd" * 32,
                          "signed": False, "publisher": "", "signature_status": "NotSigned"},
                ))
                r.evidences.append(Evidence(
                    kind="signature", source="Get-AuthenticodeSignature", collector=self.name,
                    process_path=panel, hash_sha256="dd" * 32,
                    data={
                        "path": panel, "status": "NotSigned", "chain_valid": False, "sha256": "dd" * 32,
                        "pe": {
                            "is_pe": True,
                            "custom_sig_hits": [{"id": "YARA-FF-KEYAUTH-V1", "name": "KeyAuth", "severity": 8.0, "confidence": 0.9, "matched": ["KeyAuthApp"]}],
                        },
                    },
                ))
                r.evidences.extend([
                    Evidence(kind="telemetry", source="Native", collector=self.name, pid=2100, process_path=panel,
                             data={"component": "live_handle_access", "source_pid": 2100, "source_path": panel,
                                   "source_name": "BrutalPanel.exe", "target_pid": 2000, "target_name": "HD-Player.exe", "granted_access": "0x001FFFFF"}),
                    Evidence(kind="artifact", source="USNJournal:C:", collector=self.name, process_path="ffh4x_panel.exe",
                             data={"artifact": "usn_journal", "drive": "C", "name": "ffh4x_panel.exe", "deleted": True, "created": False, "reason": 0x200, "ts": now - 60, "ts_iso": "2026-12-19 17:00:00 UTC"}),
                    Evidence(kind="telemetry", source="PrefetchHealth", collector=self.name,
                             data={"component": "prefetch_health", "pf_count": 3}),
                    Evidence(kind="telemetry", source="MacroDetector", collector=self.name,
                             data={"component": "macro_tool", "name": "AutoHotkey.exe", "path": r"C:\Users\Player\Desktop\recoil.ahk", "cmdline": "AutoHotkey.exe recoil.ahk"}),
                    Evidence(kind="artifact", source="BAM", collector=self.name, process_path=r"C:\Temp\hwid_spoofer.exe",
                             data={"artifact": "bam", "path": r"C:\Temp\hwid_spoofer.exe", "executable": "hwid_spoofer.exe", "exists_on_disk": False}),
                    Evidence(kind="telemetry", source="ADB:127.0.0.1:5555", collector=self.name,
                             data={"component": "adb_suspicious_proc", "device": "127.0.0.1:5555", "line": "frida-server"}),
                    Evidence(kind="telemetry", source="ThreatIntel:MalwareBazaar", collector=self.name, process_path=panel, hash_sha256="dd" * 32,
                             data={"component": "threat_intel_hit", "provider": "MalwareBazaar", "family": "PanelStealer", "path": panel, "sha256": "dd" * 32}),
                ])
                return r

        registry.all_collectors = lambda: [V5Fixture()]
        orch_mod.all_collectors = registry.all_collectors
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            orch = Orchestrator(policy=Policy.load(), workspace=Path(tmp))
            session = orch.run(mode="forensic")
            fired = {r["rule_id"] for r in orch.store.query(
                "SELECT DISTINCT rule_id FROM indicators WHERE scan_id=? AND suppressed=0", (session.scan_id,)
            )}
            for exp in ("DE-MEM-003", "DE-SIG-002", "DE-USN-001", "DE-FOR-001", "DE-MAC-001", "DE-HWID-001", "DE-ADB-001", "DE-TI-001"):
                self.assertIn(exp, fired, f"{exp} should have fired")
            rep = json.loads(Path(next(p for p in session.report_paths if p.endswith(".json"))).read_text(encoding="utf-8"))
            self.assertEqual(rep["tournament_summary"]["status"], "FAIL")
            self.assertIn("HD-Player.exe", rep["tournament_summary"]["running_emulators"])
            orch.store.close()


if __name__ == "__main__":
    unittest.main()
