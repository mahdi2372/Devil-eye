"""Native C++ Handle Scanner, RAM String Scanner, Module Hook Checker, USN, Macro & HWID Collector.

Strictly read-only (v0.6.0):
* Enumerates live external handles (VM_READ/VM_WRITE/ALL_ACCESS) pointing into
  protected Free Fire emulators / games via DevilsEyeNative.dll (no Sysmon needed).
* Scans Windows service & system RAM (PcaSvc, DPS, DiagTrack, Dnscache, explorer.exe,
  dwm.exe, lsass.exe best-effort) + emulator processes for deleted/active cheat strings.
* Inspects protected process critical DLL export prologues (disk vs RAM) for inline
  hooks / detours and MEM_PRIVATE regions for reflective manual-mapped PEs.
* Reads recent NTFS USN Journal tail (ring-buffered) including rename old->new pairs
  and monotonic timestamp anomalies.
* Checks Prefetch wipe gaps (anti-cleaner), AutoHotkey/macro scripts, and disk HWID anomalies.
"""

from __future__ import annotations

import ntpath
import os
from pathlib import Path
from typing import Dict, List

from ..core.models import CollectorResult, Evidence, TelemetryAvailability
from ..core.platform_info import is_windows
from ..native import (
    check_module_integrity,
    native_available,
    scan_process_handles,
    scan_process_strings,
    scan_usn_recent,
)
from .base import Collector, PipelineContext
from .forensic_parsers import filetime_to_unix, format_iso
from .helpers import is_self_process, powershell_json, select_memory_inspection_targets
from .pe_inspect import load_custom_signatures

WINDIR = os.environ.get("SystemRoot", r"C:\Windows")

HIGH_SIGNAL_RAM_PATTERNS = [
    "keyauth.win",
    "keyauth.cc",
    "keyauth.com",
    "KeyAuthApp",
    "auth.gg/api",
    "ffpanel",
    "xpanel",
    "panel vip",
    "freefire panel",
    "magic bullet",
    "silent aim",
    "drag headshot",
    "aimfov",
    "norecoil",
    "speedhack",
    "aobscan",
    "emulator bypass",
    "uid bypass",
    "stream mode",
    "libil2cpp",
    "ffh4x",
    "xiter",
    "vamemory",
    "swed32",
    "swed64",
    "minhook",
    "kiero",
    "imgui.ini",
    "dear imgui",
    "costura.",
    "kdmapper",
    "iqvw64e.sys",
    "hwid spoofer",
    "interception.sys",
    "frida-agent",
    "gameguardian",
    "bypass_panel",
]

SAFE_SKIP_CUSTOM_TOKENS = {
    "hd-player.exe",
    "libil2cpp",
    "ntloaddriver",
    "allocatepool",
}


class HandleAndUsnCollector(Collector):
    name = "handles_usn"
    description = "Live handle scanner, RAM string scanner, .text hook check, NTFS USN Journal, macros & HWID"
    weight = 0.85
    sources = [
        "Native Handle Table (NtQuerySystemInformation)",
        "Native Process RAM String Scanner (ReadProcessMemory)",
        "Native Module .text / Reflective PE Integrity",
        "NTFS USN Journal (FSCTL_READ_USN_JOURNAL)",
        "Macro / AutoHotkey & HWID Spoofer Indicators",
    ]

    def collect(self, ctx: PipelineContext) -> CollectorResult:
        r = self._result()
        if not is_windows():
            return r

        self._scan_handles(r, ctx)
        self._scan_usn(r, ctx)
        self._scan_ram_strings(r, ctx)
        self._scan_module_integrity(r, ctx)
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
                        "source_name": sproc.get("name") or ntpath.basename(spath),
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
            recs = scan_usn_recent(drv, max_records=350 if ctx.mode == "forensic" else 200)
            if recs is None:
                continue
            prev_ts = 0.0
            back_jumps = 0
            for item in recs:
                reason = int(item.get("reason") or 0)
                deleted = bool(reason & 0x00000200)    # USN_REASON_FILE_DELETE
                created = bool(reason & 0x00000100)    # USN_REASON_FILE_CREATE
                truncated = bool(reason & 0x00000400)  # USN_REASON_DATA_TRUNCATION
                renamed = bool(reason & 0x00002000)    # USN_REASON_RENAME_NEW_NAME
                old_name = item.get("old_name") or ""
                ts = filetime_to_unix(int(item.get("ft") or 0))
                if prev_ts > 0 and ts > 0 and (prev_ts - ts) > 3600.0:
                    back_jumps += 1
                if ts > prev_ts:
                    prev_ts = ts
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
                            "old_name": old_name,
                            "deleted": deleted,
                            "created": created,
                            "truncated": truncated,
                            "renamed": renamed,
                            "reason": reason,
                            "ts": ts,
                            "ts_iso": format_iso(ts),
                        },
                    )
                )
            if back_jumps >= 2:
                r.evidences.append(
                    Evidence(
                        kind="telemetry",
                        source=f"USNJournal:{drv}:ClockCheck",
                        collector=self.name,
                        data={
                            "component": "clock_tamper",
                            "direction": "usn_non_monotonic",
                            "drive": drv,
                            "jumps": back_jumps,
                        },
                    )
                )
        r.availability.append(
            TelemetryAvailability("NTFS USN Journal", total > 0, "" if total > 0 else "requires Admin rights on volume", 0.6, "handles_usn")
        )

    # ------------------------------------------------------------------
    def _scan_ram_strings(self, r: CollectorResult, ctx: PipelineContext) -> None:
        if not native_available():
            r.availability.append(TelemetryAvailability("RAM String Scanner", False, "DevilsEyeNative.dll not loaded", 0.6, "handles_usn"))
            return
        procs = ctx.shared.get("processes") or []
        pids: List[int] = []
        seen_pids = set()

        # 1) Prioritize protected emulators + running 3rd-party/user EXEs + injection hosts
        #    so user-space panels & emulators are always scanned before OS service hosts.
        for pid, _ppath, _pname, _role in select_memory_inspection_targets(procs, ctx.policy, max_total=24):
            if pid not in seen_pids:
                seen_pids.add(pid)
                pids.append(pid)

        # 2) Resolve key service host PIDs (PcaSvc, DPS, DiagTrack, Dnscache)
        svcs = powershell_json(
            "Get-CimInstance Win32_Service -Filter \"Name='PcaSvc' OR Name='DPS' OR Name='DiagTrack' OR Name='Dnscache'\" "
            "| Select-Object Name,ProcessId",
            timeout=15,
        )
        svc_labels: Dict[int, str] = {}
        for s in svcs or []:
            pid = int(s.get("ProcessId") or 0)
            if pid > 4 and not is_self_process(pid):
                svc_labels[pid] = str(s.get("Name") or "svchost")
                if pid not in seen_pids and len(pids) < 36:
                    seen_pids.add(pid)
                    pids.append(pid)

        # 3) Core interactive Windows processes
        for p in procs:
            if len(pids) >= 36:
                break
            pid = int(p.get("pid") or 0)
            name = (p.get("name") or "").lower()
            if pid <= 4 or is_self_process(pid, p.get("path") or "") or pid in seen_pids:
                continue
            if name in ("explorer.exe", "dwm.exe", "searchindexer.exe"):
                seen_pids.add(pid)
                pids.append(pid)

        if not pids:
            r.availability.append(TelemetryAvailability("RAM String Scanner", True, "no target processes resolved", 0.6, "handles_usn"))
            return

        patterns = list(HIGH_SIGNAL_RAM_PATTERNS)
        for rule in load_custom_signatures():
            for s in rule.get("strings") or []:
                sl = str(s).strip()
                if len(sl) >= 5 and sl.lower() not in SAFE_SKIP_CUSTOM_TOKENS and sl not in patterns:
                    patterns.append(sl)

        res = scan_process_strings(pids, patterns[:96])
        if res is None:
            r.availability.append(TelemetryAvailability("RAM String Scanner", False, "native scan failed or denied", 0.6, "handles_usn"))
            return

        hits = res.get("hits") or []
        denied = res.get("denied") or []
        by_pid = {int(p["pid"]): p for p in procs if p.get("pid") is not None}
        for h in hits:
            pid = int(h.get("pid") or 0)
            proc = by_pid.get(pid) or {}
            ppath = h.get("process") or proc.get("path") or ""
            r.evidences.append(
                Evidence(
                    kind="telemetry",
                    source=f"Native:RAM:{svc_labels.get(pid) or proc.get('name') or pid}",
                    collector=self.name,
                    pid=pid,
                    process_path=ppath,
                    data={
                        "component": "ram_string_hit",
                        "pid": pid,
                        "service_tag": svc_labels.get(pid, ""),
                        "process_path": ppath,
                        "process_name": proc.get("name") or ntpath.basename(ppath),
                        "pattern": h.get("pattern") or "",
                        "encoding": h.get("encoding") or "",
                        "addr": h.get("addr") or "",
                        "context": h.get("context") or "",
                    },
                )
            )
        note = f"{len(pids)} targets scanned, {len(hits)} hits"
        if denied:
            note += f" ({len(denied)} PPL/protected PIDs denied)"
        r.availability.append(TelemetryAvailability("RAM String Scanner", True, note, 0.75, "handles_usn"))

    # ------------------------------------------------------------------
    def _scan_module_integrity(self, r: CollectorResult, ctx: PipelineContext) -> None:
        procs = ctx.shared.get("processes") or []
        targets = select_memory_inspection_targets(procs, ctx.policy, max_total=24)
        target_pids = [t[0] for t in targets]
        if not target_pids:
            r.availability.append(TelemetryAvailability("Module .text Hook Check", True, "no target processes selected", 0.5, "handles_usn"))
            return
        if not native_available():
            r.availability.append(TelemetryAvailability("Module .text Hook Check", False, "DevilsEyeNative.dll not loaded", 0.5, "handles_usn"))
            return
        findings = check_module_integrity(target_pids)
        if findings is None:
            r.availability.append(TelemetryAvailability("Module .text Hook Check", False, "inspection failed or access denied", 0.5, "handles_usn"))
            return
        by_pid = {int(p["pid"]): p for p in procs if p.get("pid") is not None}
        role_by_pid = {pid: role for pid, _pp, _pn, role in targets}
        for f in findings:
            pid = int(f.get("pid") or 0)
            proc = by_pid.get(pid) or {}
            r.evidences.append(
                Evidence(
                    kind="telemetry",
                    source="Native:ModuleHookIntegrity",
                    collector=self.name,
                    pid=pid,
                    process_path=proc.get("path") or "",
                    data={
                        "component": "module_hook_or_reflective",
                        "pid": pid,
                        "target_role": role_by_pid.get(pid, ""),
                        "process_name": proc.get("name") or "",
                        "process_path": proc.get("path") or "",
                        "module": f.get("module") or "",
                        "hook_kind": f.get("kind") or "",
                        "detail": f.get("detail") or "",
                        "addr": f.get("addr") or "",
                    },
                )
            )
        r.availability.append(TelemetryAvailability("Module .text Hook Check", True, f"{len(target_pids)} targets checked, {len(findings)} anomalies", 0.75, "handles_usn"))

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
