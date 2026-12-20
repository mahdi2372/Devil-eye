"""Windows Event Log collector (EVTX channels).

Reads recent events from a configurable channel list via ``Get-WinEvent``.
Channels that don't exist on this host produce availability records, not
errors — this is the 'No single-source dependency' rule in action.

Notable channels (from the 2000-source catalog): Security, System,
Application, Microsoft-Windows-PowerShell/Operational,
Microsoft-Windows-CodeIntegrity/Operational,
Microsoft-Windows-AppLocker/*, Microsoft-Windows-TaskScheduler/Operational,
Microsoft-Windows-WMI-Activity/Operational,
Microsoft-Windows-TerminalServices-LocalSessionManager/Operational,
Microsoft-Windows-WinRM/Operational, Microsoft-Windows-Sysmon/Operational.
"""

from __future__ import annotations

from typing import Dict, List

from ..core.models import CollectorResult, Evidence, TelemetryAvailability
from ..core.platform_info import is_windows
from .base import Collector, PipelineContext
from .helpers import powershell_json

DEFAULT_CHANNELS: List[str] = [
    "Security",
    "System",
    "Application",
    "Microsoft-Windows-PowerShell/Operational",
    "Microsoft-Windows-CodeIntegrity/Operational",
    "Microsoft-Windows-AppLocker/EXE and DLL",
    "Microsoft-Windows-AppLocker/MSI and Script",
    "Microsoft-Windows-TaskScheduler/Operational",
    "Microsoft-Windows-WMI-Activity/Operational",
    "Microsoft-Windows-Windows Defender/Operational",
    "Microsoft-Windows-Kernel-PnP/Configuration",
    "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
    "Microsoft-Windows-WinRM/Operational",
    "Microsoft-Windows-Sysmon/Operational",
]

# Events interesting for anti-cheat correlation (subset of the catalog).
EVENT_OF_INTEREST = {
    "Security": {1102, 4624, 4656, 4663, 4688, 4689, 4697, 4698, 4699, 4700, 4701, 4702, 4703, 4719},
    "System": {104, 1074, 6005, 6006, 6008, 7034, 7035, 7036, 7040, 7045},
    "Microsoft-Windows-PowerShell/Operational": {4103, 4104},
    "Microsoft-Windows-CodeIntegrity/Operational": {3001, 3002, 3004, 3023, 3033, 3034, 3076, 3077, 3089},
    "Microsoft-Windows-Kernel-PnP/Configuration": {400, 410, 420, 430},
    "Microsoft-Windows-TaskScheduler/Operational": {106, 129, 140, 141, 200, 201},
    "Microsoft-Windows-WMI-Activity/Operational": {5857, 5858, 5859, 5860, 5861},
    "Microsoft-Windows-Windows Defender/Operational": {1006, 1007, 1008, 1116, 1117, 1118, 1119, 5001, 5007},
    "Microsoft-Windows-Sysmon/Operational": set(range(1, 30)) | {255},
}


class EventLogCollector(Collector):
    name = "eventlog"
    description = "Recent events from configured EVTX channels"
    weight = 0.9
    sources = ["Windows Event Log channels (EVTX)", "Get-WinEvent query"]

    def __init__(self, channels: List[str] | None = None, max_per_channel: int = 200):
        super().__init__()
        self.channels = channels or DEFAULT_CHANNELS
        self.max_per_channel = max_per_channel

    def collect(self, ctx: PipelineContext) -> CollectorResult:
        r = self._result()
        if not is_windows():
            return r
        max_events = 1500 if ctx.mode == "forensic" else self.max_per_channel
        from .helpers import ps_quote

        specs = []
        for ch in self.channels:
            wanted = sorted(EVENT_OF_INTEREST.get(ch) or [])
            id_arr = "@(" + ",".join(str(x) for x in wanted) + ")" if wanted else "@()"
            specs.append(f"@{{ch={ps_quote(ch)};ids={id_arr}}}")
        ps = (
            "& { "
            "$specs = @(" + ",".join(specs) + "); "
            "foreach ($sp in $specs) { "
            "  $ch = $sp.ch; $ids = $sp.ids; "
            "  $ok = $false; "
            "  try { $li = Get-WinEvent -ListLog $ch -ErrorAction Stop; if ($li.IsEnabled) { $ok = $true } } catch {} "
            "  if (-not $ok) { [pscustomobject]@{ _meta='unavail'; Channel=$ch }; continue } "
            "  $evts = @(); "
            "  try { "
            "    if ($ids.Count -gt 0) { "
            f"      $evts = @(Get-WinEvent -FilterHashtable @{{LogName=$ch; Id=$ids}} -MaxEvents {max_events} -ErrorAction SilentlyContinue) "
            "    } else { "
            f"      $evts = @(Get-WinEvent -LogName $ch -MaxEvents {max_events} -ErrorAction SilentlyContinue) "
            "    } "
            "  } catch {} "
            "  [pscustomobject]@{ _meta='avail'; Channel=$ch }; "
            "  foreach ($e in $evts) { "
            "    $m = if ($e.Message) { $e.Message } else { '' }; "
            "    if ($m.Length -gt 2000) { $m = $m.Substring(0, 2000) }; "
            "    [pscustomobject]@{ _meta='evt'; Channel=$ch; Id=$e.Id; "
            "      TimeCreated=$e.TimeCreated.ToUniversalTime().ToString('o'); "
            "      ProviderName=$e.ProviderName; LevelDisplayName=$e.LevelDisplayName; Message=$m } "
            "  } "
            "} "
            "}"
        )
        rows = powershell_json(ps, timeout=90 if ctx.mode == "forensic" else 60)
        if rows is None:
            for channel in self.channels:
                r.availability.append(
                    TelemetryAvailability(
                        f"channel:{channel}", False,
                        "not present, not accessible, or empty", 0.6, "eventlog",
                    )
                )
            return r

        avail_seen: Dict[str, bool] = {}
        for row in rows:
            meta = row.get("_meta")
            ch = row.get("Channel") or ""
            if meta == "unavail":
                if ch and ch not in avail_seen:
                    avail_seen[ch] = False
                    r.availability.append(
                        TelemetryAvailability(
                            f"channel:{ch}", False,
                            "not present, not accessible, or empty", 0.6, "eventlog",
                        )
                    )
                continue
            if meta == "avail":
                if ch and ch not in avail_seen:
                    avail_seen[ch] = True
                    r.availability.append(TelemetryAvailability(f"channel:{ch}", True, "", 0.6, "eventlog"))
                continue
            if meta != "evt":
                continue
            eid = row.get("Id")
            wanted = EVENT_OF_INTEREST.get(ch)
            if wanted is not None and eid not in wanted:
                continue
            msg = (row.get("Message") or "")[:2000]
            fields = self._parse_message_fields(msg)
            r.evidences.append(
                Evidence(
                    kind="event",
                    source=ch,
                    collector=self.name,
                    process_path=fields.get("Image") or fields.get("SourceImage") or fields.get("NewProcessName") or "",
                    data={
                        "channel": ch,
                        "event_id": eid,
                        "time_created": row.get("TimeCreated") or "",
                        "task": row.get("LevelDisplayName") or "",
                        "provider": row.get("ProviderName") or "",
                        "message": msg,
                        "fields": fields,
                    },
                )
            )
        r.metrics = {"events": len(r.evidences)}
        return r

    @staticmethod
    def _parse_message_fields(message: str) -> Dict[str, str]:
        """Extract key: value pairs from Sysmon / Security / CodeIntegrity messages."""
        fields: Dict[str, str] = {}
        for line in message.splitlines():
            if ":" not in line:
                continue
            k, v = line.split(":", 1)
            key = k.strip().replace(" ", "")
            val = v.strip()
            if not key or not val:
                continue
            # Normalize Security 4688 / CodeIntegrity field names to common keys
            if key in ("NewProcessName", "ProcessName") and "NewProcessName" not in fields:
                fields["NewProcessName"] = val
            elif key in ("CreatorProcessName",) and "CreatorProcessName" not in fields:
                fields["CreatorProcessName"] = val
            elif key in ("ProcessCommandLine", "CommandLine") and "CommandLine" not in fields:
                fields["CommandLine"] = val
            elif key in ("FileName", "FilePath") and "FilePath" not in fields:
                fields["FilePath"] = val
            fields[k.strip()] = val
            fields[key] = val
        return fields
