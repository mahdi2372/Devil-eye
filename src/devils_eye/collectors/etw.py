"""ETW session integrity check + real-time capture (--etw opt-in).

Two modes (both strictly read-only on target processes):
1. Always-on passive audit: queries active Windows trace sessions (via
   DevilsEyeNative.dll ``QueryAllTracesW`` or ``logman query -ets``) to detect
   ETW blinding where Security/System/Defender AutoLogger sessions were stopped.
2. Opt-in real-time capture (``--etw`` / policy ``etw_enabled: true``):
   captures a bounded 1.5s burst from ``Kernel-Process`` and ``DNS-Client``
   via ``DevilsEyeNative.dll`` (``StartTraceW``/``ProcessTrace``/``Stop``).
"""

from __future__ import annotations

from ..core.models import CollectorResult, Evidence, TelemetryAvailability
from ..core.platform_info import is_windows, run_cmd
from ..native import capture_etw_burst, native_available, query_active_etw
from .base import Collector, PipelineContext

INTERESTING_PROVIDERS = [
    "Microsoft-Windows-Kernel-Process",
    "Microsoft-Windows-Kernel-Thread",
    "Microsoft-Windows-Kernel-Image",
    "Microsoft-Windows-Kernel-File",
    "Microsoft-Windows-Kernel-Network",
    "Microsoft-Windows-Threat-Intelligence",
    "Microsoft-Windows-PowerShell",
    "Microsoft-Windows-CodeIntegrity",
    "Microsoft-Windows-DNS-Client",
]

EXPECTED_SECURITY_SESSIONS = (
    "EventLog-Security",
    "EventLog-System",
    "Circular Kernel Context Logger",
)


class EtwCollector(Collector):
    name = "etw"
    description = "ETW provider & AutoLogger session health (live capture opt-in via --etw)"
    weight = 0.65
    sources = [f"ETW provider: {p}" for p in INTERESTING_PROVIDERS]

    def collect(self, ctx: PipelineContext) -> CollectorResult:
        r = self._result()
        if not is_windows():
            return r

        res = run_cmd(["wevtutil", "ep"], timeout=8)
        if res is None or not res.ok:
            res = run_cmd(["logman", "query", "providers"], timeout=15)
        if res is None or not res.ok:
            r.availability.append(
                TelemetryAvailability("ETW provider list", False, "provider enumeration unavailable", self.weight, "etw")
            )
        else:
            text = res.stdout
            for provider in INTERESTING_PROVIDERS:
                present = provider.lower() in text.lower()
                r.availability.append(
                    TelemetryAvailability(
                        f"ETW provider: {provider}",
                        present,
                        "provider not registered" if not present else "",
                        0.4,
                        "etw",
                    )
                )

        # Always check active trace sessions (detect ETW AutoLogger stopping/blinding)
        active = query_active_etw() if native_available() else None
        if active is None:
            ets = run_cmd(["logman", "query", "-ets"], timeout=15)
            if ets and ets.ok:
                active = [line.split()[0] for line in ets.stdout.splitlines() if line.strip()]
        if active is not None:
            low_set = {s.lower() for s in active}
            missing = [sess for sess in EXPECTED_SECURITY_SESSIONS if sess.lower() not in low_set]
            r.evidences.append(
                Evidence(
                    kind="telemetry",
                    source="ETW:ActiveSessions",
                    collector=self.name,
                    data={
                        "component": "etw_session_health",
                        "active_count": len(active),
                        "active_sessions": active[:40],
                        "missing_expected": missing,
                    },
                )
            )
            r.availability.append(
                TelemetryAvailability(
                    "ETW Active AutoLoggers",
                    True,
                    f"{len(active)} running, {len(missing)} missing expected",
                    0.6,
                    "etw",
                )
            )

        enabled = bool(ctx.policy.get("etw_enabled", False))
        if enabled and native_available():
            captured = capture_etw_burst(1500)
            if captured is not None:
                for ev in captured:
                    r.evidences.append(
                        Evidence(
                            kind="event",
                            source=f"ETW:LiveNative:{ev.get('provider')}",
                            collector=self.name,
                            pid=int(ev.get("pid") or 0) or None,
                            data={
                                "channel": "ETW-RealTime",
                                "event_id": ev.get("event_id"),
                                "fields": {"Token": ev.get("token") or "", "Provider": ev.get("provider") or ""},
                            },
                        )
                    )
                r.availability.append(
                    TelemetryAvailability("ETW Live Capture (--etw)", True, f"{len(captured)} live events", 0.7, "etw")
                )
            else:
                r.availability.append(
                    TelemetryAvailability("ETW Live Capture (--etw)", False, "requires Administrator rights", 0.6, "etw")
                )
        elif enabled:
            r.availability.append(
                TelemetryAvailability("ETW Live Capture (--etw)", False, "DevilsEyeNative.dll unavailable", 0.6, "etw")
            )
        else:
            r.metrics = {"note": "trace capture disabled (opt-in via --etw)"}
        return r
