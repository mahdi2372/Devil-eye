"""Regression tests for v0.8.0 fixes: PE injection hosts, erased headers,
innocent-named staged panels, scoring cap for clean PCs, browser history in
Quick Scan, dashboard race prevention, and red threat highlighting."""

import json
import sqlite3
import sys
import tempfile
import time
import threading
import unittest
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import devils_eye.pipeline.orchestrator as orch_mod  # noqa: E402
from devils_eye.api.server import DashboardState, make_handler  # noqa: E402
from devils_eye.collectors import registry  # noqa: E402
from devils_eye.collectors.adb_emulator import AdbEmulatorCollector  # noqa: E402
from devils_eye.collectors.base import Collector, PipelineContext  # noqa: E402
from devils_eye.collectors.forensics import ForensicTimelineCollector  # noqa: E402
from devils_eye.collectors.helpers import select_memory_inspection_targets  # noqa: E402
from devils_eye.core.config import Policy  # noqa: E402
from devils_eye.core.models import CollectorResult, CorrelationGroup, Evidence, Indicator, TelemetryAvailability  # noqa: E402
from devils_eye.pipeline.orchestrator import Orchestrator  # noqa: E402
from devils_eye.scoring.risk import ScoringEngine  # noqa: E402

ORIGINAL_ALL = registry.all_collectors


class V8DetectionAndUiFixTests(unittest.TestCase):
    def tearDown(self):
        registry.all_collectors = ORIGINAL_ALL
        orch_mod.all_collectors = ORIGINAL_ALL

    def test_select_memory_targets_includes_user_panels_and_injection_hosts(self):
        pol = Policy.load()
        procs = [
            {"pid": 100, "name": "chrome.exe", "path": r"C:\Program Files\Google\Chrome\Application\chrome.exe"},
            {"pid": 200, "name": "svchost.exe", "path": r"C:\Windows\System32\svchost.exe"},
            {"pid": 300, "name": "notepad.exe", "path": r"C:\Windows\System32\notepad.exe"},
            {"pid": 400, "name": "DiscordBoost.exe", "path": r"C:\Users\Player\Desktop\DiscordBoost.exe"},
            {"pid": 500, "name": "HD-Player.exe", "path": r"C:\Program Files\BlueStacks_nxt\HD-Player.exe"},
        ]
        targets = select_memory_inspection_targets(procs, pol, max_total=16)
        roles = {name.lower(): role for _pid, _path, name, role in targets}
        self.assertEqual(roles.get("hd-player.exe"), "protected")
        self.assertEqual(roles.get("discordboost.exe"), "user_3p")
        self.assertEqual(roles.get("notepad.exe"), "host_target")
        self.assertEqual(roles.get("svchost.exe"), "host_target")

    def test_pe_injection_erased_header_and_unlinked_image_on_non_emulator_host(self):
        class PeInjectFixture(Collector):
            name = "pe_inj_fixture"
            requires_windows = False

            def collect(self, ctx):
                r = self._result()
                for src in ("processes", "modules", "signatures", "memory", "handles_usn"):
                    r.availability.append(TelemetryAvailability(src, True, "fixture", 1.0, src))
                np = r"C:\Windows\System32\notepad.exe"
                r.evidences.append(Evidence(
                    kind="process", source="Win32_Process", collector=self.name, pid=4242, process_path=np,
                    data={"pid": 4242, "name": "notepad.exe", "path": np, "signed": True, "publisher": "Microsoft Windows", "signature_status": "Valid"},
                ))
                r.evidences.append(Evidence(
                    kind="memory", source="VirtualQueryEx", collector=self.name, pid=4242, process_path=np,
                    data={"pid": 4242, "base": "0x000018000000", "size": 65536, "state": "MEM_PRIVATE", "protect": "PAGE_EXECUTE_READWRITE", "suspicious": True, "target_role": "host_target"},
                ))
                r.evidences.append(Evidence(
                    kind="telemetry", source="Native:ModuleHookIntegrity", collector=self.name, pid=4242, process_path=np,
                    data={"component": "module_hook_or_reflective", "pid": 4242, "process_name": "notepad.exe", "process_path": np, "module": "MEM_PRIVATE", "hook_kind": "erased_pe_header", "detail": "Erased PE header stub", "addr": "0x000018000000"},
                ))
                r.evidences.append(Evidence(
                    kind="telemetry", source="Native:ModuleHookIntegrity", collector=self.name, pid=4242, process_path=np,
                    data={"component": "module_hook_or_reflective", "pid": 4242, "process_name": "notepad.exe", "process_path": np, "module": "MEM_IMAGE(unlinked)", "hook_kind": "unlinked_mem_image", "detail": "Hidden PEB DLL", "addr": "0x00007FF812340000"},
                ))
                return r

        registry.all_collectors = lambda: [PeInjectFixture()]
        orch_mod.all_collectors = registry.all_collectors
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            orch = Orchestrator(policy=Policy.load(), workspace=Path(tmp))
            session = orch.run(mode="scan")
            fired = {r["rule_id"] for r in orch.store.query(
                "SELECT DISTINCT rule_id FROM indicators WHERE scan_id=? AND suppressed=0", (session.scan_id,)
            )}
            self.assertIn("DE-MEM-001", fired)
            self.assertIn("DE-MEM-005", fired)
            self.assertGreaterEqual(session.verdict.score, 25.0, "PE injection into System32 host must not be dampened to CLEAN")
            self.assertIn(session.verdict.level, ("SUSPICIOUS", "HIGH RISK", "CRITICAL"))
            html_txt = Path(next(p for p in session.report_paths if p.endswith(".html"))).read_text(encoding="utf-8")
            self.assertIn("threat-row", html_txt)
            self.assertIn("threat-text", html_txt)
            self.assertIn("Erased Header Manual Map", html_txt)
            orch.store.close()

    def test_innocent_named_staged_panel_and_custom_drive_deleted_trace(self):
        class StagedAndDeletedFixture(Collector):
            name = "staged_del_fixture"
            requires_windows = False

            def collect(self, ctx):
                r = self._result()
                for src in ("processes", "modules", "signatures", "artifacts"):
                    r.availability.append(TelemetryAvailability(src, True, "fixture", 1.0, src))
                p = r"C:\Users\Player\Desktop\DiscordBoost.exe"
                r.evidences.append(Evidence(
                    kind="artifact", source="StagingSweep:Desktop", collector=self.name, process_path=p, hash_sha256="aa" * 32,
                    data={
                        "artifact": "staged_binary", "path": p, "name": "DiscordBoost.exe", "ext": ".exe",
                        "signed": False, "signature_status": "NotSigned", "sha256": "aa" * 32,
                        "pe": {"is_pe": True, "auth_sdk_hits": ["keyauth_api"], "cheat_keywords": ["hd-player"], "packers": [], "memory_rw_apis": ["OpenProcess", "WriteProcessMemory"]},
                    },
                ))
                r.evidences.append(Evidence(
                    kind="artifact", source="BAM", collector=self.name, process_path=r"D:\Games\HelperTool.exe",
                    data={"artifact": "bam", "path": r"D:\Games\HelperTool.exe", "executable": "HelperTool.exe", "exists_on_disk": False},
                ))
                return r

        registry.all_collectors = lambda: [StagedAndDeletedFixture()]
        orch_mod.all_collectors = registry.all_collectors
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            orch = Orchestrator(policy=Policy.load(), workspace=Path(tmp))
            session = orch.run(mode="scan")
            fired = {r["rule_id"] for r in orch.store.query(
                "SELECT DISTINCT rule_id FROM indicators WHERE scan_id=? AND suppressed=0", (session.scan_id,)
            )}
            self.assertIn("DE-STAGED-001", fired)
            self.assertIn("DE-FILE-002", fired)
            orch.store.close()

    def test_scoring_caps_many_weak_third_party_dlls_but_flags_real_threat(self):
        eng = ScoringEngine(Policy.load())
        weak_inds = [
            Indicator(
                rule_id="DE-MOD-004", rule_name="dll", category="module_integrity",
                severity=5.0, confidence=0.7, title=f"benign_{i}.dll", description="d",
                subject_key=rf"c:\users\player\appdata\local\app\bin_{i}.dll",
                process_path=rf"c:\users\player\appdata\local\app\bin_{i}.dll",
                location=rf"c:\users\player\appdata\local\app\bin_{i}.dll",
                evidence_ids=[f"e-{i}"],
            )
            for i in range(90)
        ]
        clean_score = eng.score(weak_inds, {})
        self.assertLess(clean_score.global_score, 20.0)

        # Adding one corroborated real PE-injection / cheat subject must score HIGH RISK / CRITICAL
        bad_key = r"c:\users\player\desktop\vip.exe"
        bad_inds = weak_inds + [
            Indicator(rule_id="DE-MEM-005", rule_name="pe", category="memory_integrity", severity=9.5, confidence=0.94, title="pe_inj", description="d", subject_key=bad_key, process_path=bad_key, location=bad_key, evidence_ids=["b1"]),
            Indicator(rule_id="DE-AUTH-001", rule_name="auth", category="file_integrity", severity=8.0, confidence=0.9, title="keyauth", description="d", subject_key=bad_key, process_path=bad_key, location=bad_key, evidence_ids=["b2"]),
            Indicator(rule_id="DE-PE-002", rule_name="pe", category="file_integrity", severity=8.5, confidence=0.9, title="cheat", description="d", subject_key=bad_key, process_path=bad_key, location=bad_key, evidence_ids=["b3"]),
            Indicator(rule_id="DE-STAGED-001", rule_name="staged", category="file_integrity", severity=7.5, confidence=0.85, title="staged", description="d", subject_key=bad_key, process_path=bad_key, location=bad_key, evidence_ids=["b4"]),
        ]
        grp = {bad_key: CorrelationGroup(subject_key=bad_key, corroboration_factor=1.6)}
        threat_score = eng.score(bad_inds, grp)
        self.assertGreaterEqual(threat_score.global_score, 50.0)

    def test_quick_scan_collects_chromium_and_firefox_downloads(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            root = Path(tmp)
            edge_hist = root / "Local" / "Microsoft" / "Edge" / "User Data" / "Profile 1" / "History"
            edge_hist.parent.mkdir(parents=True)
            conn = sqlite3.connect(str(edge_hist))
            conn.execute("CREATE TABLE downloads(id INT, target_path TEXT, total_bytes INT, start_time INT)")
            conn.execute("CREATE TABLE downloads_url_chains(id INT, url TEXT)")
            conn.execute("INSERT INTO downloads VALUES(1, 'C:\\Users\\Player\\Downloads\\FFPanel.exe', 1234, 13370000000000000)")
            conn.execute("INSERT INTO downloads_url_chains VALUES(1, 'https://keyauth.win/dl/FFPanel.exe')")
            conn.commit()
            conn.close()

            ff_db = root / "Roam" / "Mozilla" / "Firefox" / "Profiles" / "abc.default" / "places.sqlite"
            ff_db.parent.mkdir(parents=True)
            fconn = sqlite3.connect(str(ff_db))
            fconn.execute("CREATE TABLE moz_places(id INT, url TEXT)")
            fconn.execute("CREATE TABLE moz_annos(place_id INT, content TEXT, dateAdded INT)")
            fconn.execute("INSERT INTO moz_places VALUES(1, 'https://example.com/Injector.exe')")
            fconn.execute("INSERT INTO moz_annos VALUES(1, 'file:///C:/Users/Player/Downloads/Injector.exe', 1766000000000000)")
            fconn.commit()
            fconn.close()

            with mock.patch.dict("os.environ", {"LOCALAPPDATA": str(root / "Local"), "APPDATA": str(root / "Roam")}):
                res = self._collect_downloads_only()
            paths = {e.data.get("executable") for e in res.evidences}
            self.assertIn("FFPanel.exe", paths)
            self.assertIn("Injector.exe", paths)

    @staticmethod
    def _collect_downloads_only():
        from devils_eye.core.models import CollectorResult
        c = ForensicTimelineCollector()
        r = CollectorResult(collector=c.name)
        c._browser_downloads(r)
        return r

    def test_dashboard_post_scan_sets_running_sync_and_static_has_red_styling(self):
        repo_ui = Path(__file__).resolve().parents[1] / "src" / "devils_eye" / "ui" / "static"
        html_src = (repo_ui / "index.html").read_text(encoding="utf-8")
        js_src = (repo_ui / "app.js").read_text(encoding="utf-8")
        css_src = (repo_ui / "styles.css").read_text(encoding="utf-8")
        self.assertIn('id="btn-ultra"', html_src)
        self.assertIn("threat-row", js_src)
        self.assertIn("tr.threat-row", css_src)

        gate = threading.Event()
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            orch = Orchestrator(policy=Policy.load(), workspace=Path(tmp))
            state = DashboardState(orch)

            def slow_run(mode="scan"):
                gate.wait(timeout=2.0)
                return None

            orch.run = slow_run
            srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(state))
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                port = srv.server_address[1]
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/scan",
                    data=b'{"mode":"forensic"}',
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=3) as resp:
                    post_data = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(post_data["started"])
                self.assertIn("started_at", post_data)
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/status", timeout=3) as sresp:
                    st = json.loads(sresp.read().decode("utf-8"))
                self.assertTrue(st["running"], "running must already be True immediately after POST /api/scan returns")
            finally:
                gate.set()
                srv.shutdown()
                srv.server_close()
                orch.store.close()

    def test_adb_auto_mode_disabled_when_false(self):
        pol = Policy.load()
        pol.raw["adb_check"] = False
        ctx = PipelineContext(policy=pol)
        with mock.patch("devils_eye.collectors.adb_emulator.is_windows", return_value=True):
            res = AdbEmulatorCollector().collect(ctx)
        self.assertTrue(any(not a.available for a in res.availability))

    def test_memory_executable_protections_constants_exclude_rw_and_ro(self):
        from devils_eye.collectors.memory import EXECUTABLE_PROTECTIONS

        self.assertNotIn(0x02, EXECUTABLE_PROTECTIONS)  # PAGE_READONLY
        self.assertNotIn(0x04, EXECUTABLE_PROTECTIONS)  # PAGE_READWRITE
        self.assertNotIn(0x08, EXECUTABLE_PROTECTIONS)  # PAGE_WRITECOPY
        self.assertEqual(EXECUTABLE_PROTECTIONS, {0x10, 0x20, 0x40, 0x80})

    def test_crossview_rootkit_ignores_microsoft_signed_ntoskrnl_hal_but_flags_unsigned_hidden(self):
        from devils_eye.detection.rules import cross_view_rootkit
        from devils_eye.normalization.normalizer import HostSnapshot

        snap = HostSnapshot()
        for name, path in (
            ("ntoskrnl", r"C:\Windows\system32\ntoskrnl.exe"),
            ("hal", r"C:\Windows\system32\hal.dll"),
            ("tm", r"C:\Windows\System32\drivers\tm.sys"),
        ):
            snap.drivers.append(Evidence(
                kind="driver", source="CrossView:EnumDeviceDrivers", collector="kernel_boot",
                process_path=path,
                data={"name": name, "image_path": path, "state": "RUNNING", "cross_view_hidden_wmi": True,
                      "exists_on_disk": True, "signed": True, "publisher": "Microsoft Windows", "signature_status": "Valid"},
            ))
        snap.drivers.append(Evidence(
            kind="driver", source="CrossView:EnumDeviceDrivers", collector="kernel_boot",
            process_path=r"C:\Temp\ghost.sys",
            data={"name": "ghost", "image_path": r"C:\Temp\ghost.sys", "state": "RUNNING", "cross_view_hidden_wmi": True,
                  "exists_on_disk": False, "signed": False, "publisher": "", "signature_status": "NotSigned"},
        ))
        inds = cross_view_rootkit(snap, Policy.load())
        self.assertEqual(len(inds), 1)
        self.assertIn("ghost", inds[0].title.lower())

    def test_crossview_ignores_virtual_crashdump_with_signed_backing_driver(self):
        from devils_eye.detection.rules import bad_driver_signature, cross_view_rootkit
        from devils_eye.normalization.normalizer import HostSnapshot

        snap = HostSnapshot()
        backing = r"c:\windows\system32\drivers\diskdump.sys"
        snap.signatures[backing] = Evidence(
            kind="signature", source="WinVerifyTrust/Authenticode", collector="signatures",
            process_path=backing,
            data={"path": backing, "status": "Valid", "publisher": "Microsoft Windows", "chain_valid": True, "exists": True},
        )
        snap.drivers.append(Evidence(
            kind="driver", source="CrossView:EnumDeviceDrivers", collector="kernel_boot",
            process_path=r"C:\Windows\System32\Drivers\dump_diskdump.sys",
            data={
                "name": "dump_diskdump",
                "image_path": r"C:\Windows\System32\Drivers\dump_diskdump.sys",
                "state": "RUNNING",
                "cross_view_hidden_wmi": True,
                "exists_on_disk": False,
                "virtual_crashdump": True,
                "backing_image_path": r"C:\Windows\System32\Drivers\diskdump.sys",
                "signed": False,
                "publisher": "",
                "signature_status": "FileMissing",
            },
        ))
        self.assertEqual(cross_view_rootkit(snap, Policy.load()), [])
        self.assertEqual(bad_driver_signature(snap, Policy.load()), [])

    def test_ram_string_rule_ignores_lone_weak_library_word_but_flags_cheat_and_emulator(self):
        from devils_eye.detection.rules import process_ram_cheat_strings
        from devils_eye.normalization.normalizer import HostSnapshot, ProcessView

        snap = HostSnapshot()
        # Clean third-party tool holding a single generic library word ('kiero')
        snap.defender.append(Evidence(
            kind="telemetry", source="Native:RAM:provjobd.exe", collector="handles_usn", pid=3000,
            process_path=r"C:\WindowsAzure\provjobd.exe",
            data={
                "component": "ram_string_hit", "pid": 3000, "process_name": "provjobd.exe",
                "process_path": r"C:\WindowsAzure\provjobd.exe", "pattern": "kiero",
                "encoding": "ascii", "addr": "0x1000", "context": "kiero",
            },
        ))
        self.assertEqual(process_ram_cheat_strings(snap, Policy.load()), [])

        # Emulator holding even 'kiero' OR panel holding multiple cheat strings MUST fire
        emu_path = r"C:\Program Files\BlueStacks_nxt\HD-Player.exe"
        emu_view = ProcessView(
            pid=4400, name="HD-Player.exe", path=emu_path, protected=True,
        )
        snap.processes[4400] = emu_view
        snap.by_path[emu_path.lower()] = emu_view
        snap.defender.append(Evidence(
            kind="telemetry", source="Native:RAM:HD-Player.exe", collector="handles_usn", pid=4400,
            process_path=emu_path,
            data={
                "component": "ram_string_hit", "pid": 4400, "process_name": "HD-Player.exe",
                "process_path": emu_path, "pattern": "kiero", "encoding": "ascii", "addr": "0x2000", "context": "kiero",
            },
        ))
        inds = process_ram_cheat_strings(snap, Policy.load())
        self.assertEqual(len(inds), 1)
        self.assertIn("HD-Player.exe", inds[0].title)

        # Panel holding >= 2 library tokens (kiero + dear imgui) MUST fire even without emulator
        panel_path = r"C:\Users\p\Downloads\helper.exe"
        for tok in ("kiero", "dear imgui"):
            snap.defender.append(Evidence(
                kind="telemetry", source="Native:RAM:helper.exe", collector="handles_usn", pid=5510,
                process_path=panel_path,
                data={
                    "component": "ram_string_hit", "pid": 5510, "process_name": "helper.exe",
                    "process_path": panel_path, "pattern": tok, "encoding": "ascii", "addr": "0x3000", "context": tok,
                },
            ))
        inds2 = process_ram_cheat_strings(snap, Policy.load())
        self.assertEqual(len(inds2), 3)


if __name__ == "__main__":
    unittest.main()
