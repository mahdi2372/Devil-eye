"""Native C++ Handle Scanner, NTFS USN Journal, Macro & HWID Spoofer Collector.

Strictly read-only:
* Enumerates live external handles (VM_READ/VM_WRITE/ALL_ACCESS) pointing into
  protected Free Fire emulators / games via DevilsEyeNative.dll (no Sysmon needed).
* Reads recent NTFS USN Journal records (creates/deletes/renames of .exe/.dll/.sys/.pf/.ahk)
  via DevilsEyeNative.dll (FSCTL_READ_USN_JOURNAL).
* Checks Prefetch / BAM wipe gaps (anti-cleaner), AutoHotkey/macro scripts, and
  disk serial / HWID spoofer artifacts.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Dict, List

from ..core.models import CollectorResult, Evidence, TelemetryAvailability
from ..core.platform_info import is_windows
from ..native import native_available, scan_process_handles, scan_usn_recent
from .base import Collector, PipelineContext
from .forensic_parsers import filetime_to_unix, format_iso
from .helpers import is_self_process, powershell_json

try:
    import winreg  # type: ignore
except ImportError:  # pragma: no cover
    winreg = None

WINDIR = os.environ.get("SystemRoot", r"C:\Windows")


class HandleAndUsnCollector(Collector):
    name = "handles_usn"
    description = "Live open-handle scanner, NTFS USN Journal, macro & HWID checks"
    weight = 0.85
    sources = [
        "Native Handle Table (NtQuerySystemInformation)",
        "NTFS USN Journal (FSCTL_READ_USN_JOURNAL)",
        "Macro / AutoHotkey & HWID Spoofer Indicators",
    ]

    def collect(self, ctx: PipelineContext) -> CollectorResult:
        r = self._result()
        if not is_windows():
            return r

        self._scan_handles(r, ctx)
        self._scan_usn(r, ctx)
        self._scan_macros(r, ctx)
        self._scan_hwid_and_wipe(r, ctx)
        r.metrics = {"records": len(r.evidences)}
        return r

    # ------------------------------------------------------------------
    def _scan_handles(self, r: CollectorResult, ctx: PipelineContext) -> None:
        procs = ctx.shared.get("processes") or []
        protected = [
            int(p["pid"]) for p in procs
            if p.get("pid") and ctx.policy.is_protected_name(p.get("name") or "")
        ]
        if not protected:
            r.availability.append(TelemetryAvailability("Native Handle Scanner", True, "no protected process running", 0.5, "handles_usn"))
            return
        if not native_available():
            r.availability.append(TelemetryAvailability("Native Handle Scanner", False, "DevilsEyeNative.dll not loaded", 0.5, "handles_usn"))
            return
        hits = scan_process_handles(protected)
        if hits is None:
            r.availability.append(TelemetryAvailability("Native Handle Scanner", False, "handle query denied (try running as Admin)", 0.5, "handles_usn"))
            return
        by_pid = {int(p["pid"]): p for p in procs if p.get("pid") is not None}
        extra = ctx.shared.setdefault("extra_binary_paths", [])
        for h in hits:
            spid = int(h.get("source_pid") or 0)
            tpid = int(h.get("target_pid") or 0)
            if is_self_process(spid):
                continue
            sproc = by_pid.get(spid) or {}
            tproc = by_pid.get(tpid) or {}
            spath = h.get("source_path") or sproc.get("path") or ""
            if spath:
                extra.append(spath)
            r.evidences.append(
                Evidence(
                    kind="telemetry",
                    source="Native:SystemExtendedHandleInformation",
                    collector=self.name,
                    pid=spid,
                    process_path=spath,
                    data={
                        "component": "live_handle_access",
                        "source_pid": spid,
                        "source_path": spath,
                        "source_name": sproc.get("name") or os.path.basename(spath),
                        "target_pid": tpid,
                        "target_path": tproc.get("path") or "",
                        "target_name": tproc.get("name") or "",
                        "granted_access": h.get("access") or "",
                    },
                )
            )
        r.availability.append(TelemetryAvailability("Native Handle Scanner", True, f"{len(hits)} open handles to protected targets", 0.7, "handles_usn"))

    # ------------------------------------------------------------------
    def _scan_usn(self, r: CollectorResult, ctx: PipelineContext) -> None:
        if not native_available():
            r.availability.append(TelemetryAvailability("NTFS USN Journal", False, "DevilsEyeNative.dll not loaded", 0.5, "handles_usn"))
            return
        sys_drive = os.environ.get("SystemDrive", "C:")[0].upper()
        drives = [sys_drive]
        if ctx.mode == "forensic":
            for letter in "DEFG":
                if letter != sys_drive and Path(f"{letter}:\\").is_dir():
                    drives.append(letter)
        total = 0
        for drv in drives:
            recs = scan_usn_recent(drv, max_records=300 if ctx.mode == "forensic" else 150)
            if recs is None:
                continue
            for item in recs:
                reason = int(item.get("reason") or 0)
                deleted = bool(reason & 0x00000200)  # USN_REASON_FILE_DELETE
                created = bool(reason & 0x00000100)  # USN_REASON_FILE_CREATE
                renamed = bool(reason & 0x00002000)  # USN_REASON_RENAME_NEW_NAME
                ts = filetime_to_unix(int(item.get("ft") or 0))
                total += 1
                r.evidences.append(
                    Evidence(
                        kind="artifact",
                        source=f"USNJournal:{drv}:",
                        collector=self.name,
                        process_path=item.get("name") or "",
                        data={
                            "artifact": "usn_journal",
                            "drive": drv,
                            "name": item.get("name") or "",
                            "deleted": deleted,
                            "created": created,
                            "renamed": renamed,
                            "reason": reason,
                            "ts": ts,
                            "ts_iso": format_iso(ts),
                        },
                    )
                )
        r.availability.append(
            TelemetryAvailability("NTFS USN Journal", total > 0, "" if total > 0 else "requires Admin rights on volume", 0.6, "handles_usn")
        )

    # ------------------------------------------------------------------
    def _scan_macros(self, r: CollectorResult, ctx: PipelineContext) -> None:
        procs = ctx.shared.get("processes") or []
        for p in procs:
            name = (p.get("name") or "").lower()
            cmd = (p.get("cmdline") or "").lower()
            if (
                "autohotkey" in name
                or ".ahk" in cmd
                or any(k in cmd for k in ("pynput", "pyautogui", "recoil", "tinytask", "macrogamer"))
            ):
                r.evidences.append(
                    Evidence(
                        kind="telemetry",
                        source="MacroDetector",
                        collector=self.name,
                        pid=p.get("pid"),
                        process_path=p.get("path") or "",
                        data={
                            "component": "macro_tool",
                            "name": p.get("name") or "",
                            "path": p.get("path") or "",
                            "cmdline": p.get("cmdline") or "",
                        },
                    )
                )
        # Check Downloads / Desktop for .ahk / .amc / .mgn macro scripts
        for env_key, sub in (("USERPROFILE", "Downloads"), ("USERPROFILE", "Desktop"), ("USERPROFILE", "Documents")):
            base = os.environ.get(env_key)
            if not base:
                continue
            cand = Path(base) / sub
            if not cand.is_dir():
                continue
            try:
                for f in cand.iterdir():
                    if f.is_file() and f.suffix.lower() in (".ahk", ".amc", ".mgn"):
                        r.evidences.append(
                            Evidence(
                                kind="artifact",
                                source=f"MacroFile:{sub}",
                                collector=self.name,
                                process_path=str(f),
                                data={"artifact": "macro_script", "path": str(f), "name": f.name},
                            )
                        )
            except OSError:
                continue

    # ------------------------------------------------------------------
    def _scan_hwid_and_wipe(self, r: CollectorResult, ctx: PipelineContext) -> None:
        # 1) Prefetch wipe anomaly check (Windows Prefetch normally has > 20 entries)
        pf_dir = Path(WINDIR) / "Prefetch"
        if pf_dir.is_dir():
            try:
                pf_count = sum(1 for _ in pf_dir.glob("*.pf"))
                r.evidences.append(
                    Evidence(
                        kind="telemetry",
                        source="PrefetchHealth",
                        collector=self.name,
                        data={"component": "prefetch_health", "pf_count": pf_count},
                    )
                )
            except OSError:
                pass

        # 2) Disk Serial / BIOS HWID Spoof anomaly check
        disks = powershell_json("Get-CimInstance Win32_DiskDrive | Select-Object Model,SerialNumber", timeout=20)
        if disks:
            for d in disks:
                sn = str(d.get("SerialNumber") or "").strip()
                if sn and any(bad in sn.lower() for bad in ("to be filled", "default string", "00000000", "12345678", "spoof")):
                    r.evidences.append(
                        Evidence(
                            kind="telemetry",
                            source="Win32_DiskDrive",
                            collector=self.name,
                            data={
                                "component": "hwid_anomaly",
                                "kind": "disk_serial",
                                "model": d.get("Model") or "",
                                "serial": sn,
                            },
                        )
                    )
