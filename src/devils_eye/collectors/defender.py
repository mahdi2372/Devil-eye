"""Microsoft Defender status, threat detections, and exclusions (read-only)."""

from __future__ import annotations

from ..core.models import CollectorResult, Evidence, TelemetryAvailability
from ..core.platform_info import is_windows
from .base import Collector, PipelineContext
from .helpers import powershell_json

try:
    import winreg  # type: ignore
except ImportError:  # pragma: no cover
    winreg = None


class DefenderCollector(Collector):
    name = "defender"
    description = "Defender health, threat detections, and exclusions"
    weight = 0.8
    sources = [
        "Microsoft Defender Operational",
        "Defender Detection History",
        "Get-MpComputerStatus / Get-MpThreatDetection / Exclusions",
    ]

    def collect(self, ctx: PipelineContext) -> CollectorResult:
        r = self._result()
        if not is_windows():
            return r
        status = powershell_json(
            "Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled,"
            "AntivirusEnabled,BehaviorMonitorEnabled,AntivirusSignatureAge",
            timeout=30,
        )
        if status is None:
            r.availability.append(
                TelemetryAvailability("Defender cmdlets", False, "Defender not present or cmdlets blocked", self.weight, "defender")
            )
        else:
            s = status[0] if status else {}
            r.evidences.append(
                Evidence(
                    kind="telemetry", source="Get-MpComputerStatus", collector=self.name,
                    data={
                        "component": "defender_status",
                        "real_time_protection": bool(s.get("RealTimeProtectionEnabled")),
                        "antivirus_enabled": bool(s.get("AntivirusEnabled")),
                        "behavior_monitor": bool(s.get("BehaviorMonitorEnabled")),
                        "signature_age_hours": s.get("AntivirusSignatureAge"),
                    },
                )
            )
            threats = powershell_json(
                "Get-MpThreatDetection -ErrorAction SilentlyContinue | Select-Object -First 50 "
                "ThreatName,Resources,InitialDetectionTime,ActionSuccess",
                timeout=45,
            )
            if threats is not None:
                for t in threats:
                    r.evidences.append(
                        Evidence(
                            kind="telemetry", source="Get-MpThreatDetection", collector=self.name,
                            data={
                                "component": "defender_detection",
                                "threat": t.get("ThreatName") or "",
                                "path": "; ".join(t.get("Resources") or [])[:512],
                                "action": "success" if t.get("ActionSuccess") else "failed",
                                "initial_detection_time": t.get("InitialDetectionTime"),
                            },
                        )
                    )
        self._collect_exclusions(r)
        r.metrics = {
            "detections": len([e for e in r.evidences if e.data.get("component") == "defender_detection"]),
            "exclusions": len([e for e in r.evidences if e.data.get("component") == "defender_exclusion"]),
        }
        return r

    # ------------------------------------------------------------------
    def _collect_exclusions(self, r: CollectorResult) -> None:
        seen = set()
        prefs = powershell_json(
            "Get-MpPreference | Select-Object ExclusionPath,ExclusionProcess,ExclusionExtension",
            timeout=25,
        )
        if prefs:
            p0 = prefs[0]
            for kind, key in (("path", "ExclusionPath"), ("process", "ExclusionProcess"), ("extension", "ExclusionExtension")):
                vals = p0.get(key) or []
                if isinstance(vals, str):
                    vals = [vals]
                for val in vals:
                    v = str(val or "").strip()
                    if v and (kind, v.lower()) not in seen:
                        seen.add((kind, v.lower()))
                        r.evidences.append(
                            Evidence(
                                kind="telemetry", source="Get-MpPreference", collector=self.name,
                                process_path=v if kind in ("path", "process") else "",
                                data={"component": "defender_exclusion", "exclusion_kind": kind, "value": v},
                            )
                        )
        # Registry fallback if Get-MpPreference was blocked for non-admin
        if winreg is not None:
            reg_map = {
                "path": r"SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths",
                "process": r"SOFTWARE\Microsoft\Windows Defender\Exclusions\Processes",
                "extension": r"SOFTWARE\Microsoft\Windows Defender\Exclusions\Extensions",
            }
            for kind, subkey in reg_map.items():
                try:
                    h = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey, 0, winreg.KEY_READ)
                except OSError:
                    continue
                try:
                    i = 0
                    while True:
                        try:
                            val, _data, _tp = winreg.EnumValue(h, i)
                        except OSError:
                            break
                        i += 1
                        v = str(val or "").strip()
                        if v and (kind, v.lower()) not in seen:
                            seen.add((kind, v.lower()))
                            r.evidences.append(
                                Evidence(
                                    kind="telemetry", source=f"registry:HKLM\\{subkey}", collector=self.name,
                                    process_path=v if kind in ("path", "process") else "",
                                    data={"component": "defender_exclusion", "exclusion_kind": kind, "value": v},
                                )
                            )
                finally:
                    winreg.CloseKey(h)
