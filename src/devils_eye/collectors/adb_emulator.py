"""Opt-in read-only Android Emulator ADB container inspector.

Activated via ``--adb-check`` (or policy ``adb_check: true``). Only runs when
explicitly opted in and an emulator process is running. Inspects running
Android processes, ``/data/local/tmp``, root ``su`` binaries, and Free Fire
``libil2cpp.so`` metadata strictly read-only.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import List, Optional

from ..core.models import CollectorResult, Evidence, TelemetryAvailability
from ..core.platform_info import is_windows, run_cmd, which
from .base import Collector, PipelineContext

EMULATOR_NAMES = {
    "hd-player.exe", "hd-multiinstancemanager.exe", "dnplayer.exe", "dnconsole.exe",
    "ldconsole.exe", "memu.exe", "memuheadless.exe", "nox.exe", "androidemulatoren.exe",
    "mumuplayer.exe", "projecttitan.exe", "androidprocess.exe", "titanengine.exe",
}
SUSPICIOUS_ANDROID_PROCS = ("frida", "gameguardian", "magisk", "xposed", "lsposed", "cheat", "injector")


class AdbEmulatorCollector(Collector):
    name = "adb_emulator"
    description = "Opt-in read-only Android emulator container integrity check (ADB)"
    weight = 0.5
    sources = ["Emulator Android Container (ADB read-only)"]

    def collect(self, ctx: PipelineContext) -> CollectorResult:
        r = self._result()
        adb_cfg = ctx.policy.get("adb_check", "auto")
        if adb_cfg is False:
            r.availability.append(TelemetryAvailability("ADB Emulator Check", False, "disabled by policy", 0.3, "adb"))
            return r
        if not is_windows():
            return r

        procs = ctx.shared.get("processes") or []
        emu_procs = [p for p in procs if (p.get("name") or "").lower() in EMULATOR_NAMES]
        if not emu_procs:
            r.availability.append(TelemetryAvailability("ADB Emulator Check", False, "no emulator process running", 0.3, "adb"))
            return r

        adb = self._find_adb(emu_procs)
        if not adb:
            r.availability.append(TelemetryAvailability("ADB Emulator Check", False, "adb.exe not found", 0.3, "adb"))
            return r

        dev = self._find_device(adb)
        if not dev:
            r.availability.append(TelemetryAvailability("ADB Emulator Check", False, "no active ADB device (enable ADB in emulator settings)", 0.3, "adb"))
            return r

        ps_out = run_cmd([adb, "-s", dev, "shell", "ps -A 2>/dev/null || ps"], timeout=12)
        if ps_out and ps_out.ok:
            for line in ps_out.stdout.splitlines():
                low = line.lower()
                if any(tok in low for tok in SUSPICIOUS_ANDROID_PROCS):
                    r.evidences.append(
                        Evidence(
                            kind="telemetry", source=f"ADB:{dev}:ps", collector=self.name,
                            process_path=emu_procs[0].get("path") or "",
                            data={"component": "adb_suspicious_proc", "device": dev, "line": line.strip()[:240]},
                        )
                    )

        tmp_out = run_cmd([adb, "-s", dev, "shell", "ls -la /data/local/tmp"], timeout=10)
        if tmp_out and tmp_out.ok:
            for line in tmp_out.stdout.splitlines():
                low = line.lower()
                if any(ext in low for ext in (".so", "frida", "cheat", "inject", "panel", "mod")):
                    r.evidences.append(
                        Evidence(
                            kind="telemetry", source=f"ADB:{dev}:tmp", collector=self.name,
                            process_path=emu_procs[0].get("path") or "",
                            data={"component": "adb_tmp_artifact", "device": dev, "entry": line.strip()[:240]},
                        )
                    )

        su_out = run_cmd([adb, "-s", dev, "shell", "which su 2>/dev/null; ls -l /data/app/*/com.dts.freefire*/lib/arm*/libil2cpp.so 2>/dev/null"], timeout=10)
        if su_out and su_out.ok:
            out_txt = su_out.stdout.strip()
            has_su = "/su" in out_txt
            r.evidences.append(
                Evidence(
                    kind="telemetry", source=f"ADB:{dev}:env", collector=self.name,
                    process_path=emu_procs[0].get("path") or "",
                    data={"component": "adb_env", "device": dev, "rooted_su": has_su, "details": out_txt[:400]},
                )
            )

        r.availability.append(TelemetryAvailability("ADB Emulator Check", True, f"inspected {dev}", 0.5, "adb"))
        r.metrics = {"device": dev, "findings": len(r.evidences)}
        return r

    @staticmethod
    def _find_adb(emu_procs: List[dict]) -> Optional[str]:
        for ep in emu_procs:
            p = ep.get("path") or ""
            if p:
                for cand_name in ("HD-Adb.exe", "adb.exe"):
                    cand = Path(p).parent / cand_name
                    if cand.is_file():
                        return str(cand)
        return which("adb")

    @staticmethod
    def _find_device(adb: str) -> Optional[str]:
        res = run_cmd([adb, "devices"], timeout=8)
        if res and res.ok:
            for ln in res.stdout.splitlines()[1:]:
                parts = ln.split()
                if len(parts) >= 2 and parts[1] == "device":
                    return parts[0]
        return None
