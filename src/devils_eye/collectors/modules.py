"""Module/DLL collector.

Enumerating modules of every process requires PROCESS_QUERY_INFORMATION +
PROCESS_VM_READ on each — expensive and rights-sensitive. Strategy:

* enumerate modules for *protected* processes (emulators/games), *staged*
  processes (Downloads/Desktop/Temp/AppData/_MEI), and *3rd-party non-OS*
  processes up to ``max_processes_deep``;
* PowerShell ``Get-Process -Module`` is the read-only backend.
"""

from __future__ import annotations

from typing import List

from ..core.models import CollectorResult, Evidence
from ..core.platform_info import is_windows
from .base import Collector, PipelineContext
from .helpers import expand_windows_path, is_self_process, powershell_json

# Kernel-provided modules that legitimately load from System32 — used by the
# masquerade rule; keep this list short and conservative.
KNOWN_SYSTEM_MODULES = {
    "ntdll.dll", "kernel32.dll", "kernelbase.dll", "user32.dll", "gdi32.dll",
    "advapi32.dll", "ole32.dll", "shell32.dll", "ws2_32.dll", "crypt32.dll",
}

STAGING_PATH_FRAGMENTS = (
    "\\temp\\", "\\users\\public\\", "\\appdata\\", "\\downloads\\",
    "\\desktop\\", "\\documents\\", "\\_mei", "\\programdata\\",
)


class ModuleCollector(Collector):
    name = "modules"
    description = "Loaded module inventory for protected/3rd-party processes"
    weight = 1.0
    sources = [
        "Process module list (EnumProcessModules)",
        "Sysmon Event ID 7 Image Loaded (correlation input)",
        "ETW Image Load Provider (opt-in)",
    ]

    def collect(self, ctx: PipelineContext) -> CollectorResult:
        r = self._result()
        if not is_windows():
            return r
        targets = self._select_targets(ctx)
        if not targets:
            r.metrics = {"note": "no protected/shortlisted processes running"}
            return r
        budget = int(ctx.policy.get("max_processes_deep", 50))
        for proc in targets[:budget]:
            rows = powershell_json(
                f"$p = Get-Process -Id {int(proc['pid'])} -ErrorAction SilentlyContinue; "
                "if ($p) { try { $p.Modules | ForEach-Object { "
                "[pscustomobject]@{ FileName=$_.FileName; ModuleName=$_.ModuleName; "
                "BaseAddress=('0x' + $_.BaseAddress.ToString('X')); "
                "ModuleMemorySize=[int64]$_.ModuleMemorySize } } } catch {} }",
                timeout=30,
            )
            if rows is None:
                continue
            for m in rows:
                mpath = expand_windows_path(m.get("FileName") or "")
                r.evidences.append(
                    Evidence(
                        kind="module",
                        source="EnumProcessModules",
                        collector=self.name,
                        pid=proc["pid"],
                        process_path=proc.get("path") or "",
                        data={
                            "pid": proc["pid"],
                            "process_path": proc.get("path") or "",
                            "module_path": mpath,
                            "name": m.get("ModuleName") or "",
                            "base": m.get("BaseAddress") or "",
                            "size": m.get("ModuleMemorySize"),
                            "sha256": "", "signed": None, "publisher": "",
                            "signature_status": "",
                        },
                    )
                )
        ctx.shared["modules"] = [e.data for e in r.evidences]
        r.metrics = {"targets": min(len(targets), budget), "modules": len(r.evidences)}
        return r

    # ------------------------------------------------------------------
    def _select_targets(self, ctx: PipelineContext) -> List[dict]:
        procs = ctx.shared.get("processes") or []
        targets, seen = [], set()
        # 1) protected processes (Free Fire emulators + games) always first
        for p in procs:
            if is_self_process(p.get("pid"), p.get("path") or ""):
                continue
            name = (p.get("name") or "").lower()
            if ctx.policy.is_protected_name(name) and p["pid"] not in seen:
                targets.append(p)
                seen.add(p["pid"])
        # 2) suspicious staging / user-directory executables
        for p in procs:
            if is_self_process(p.get("pid"), p.get("path") or ""):
                continue
            path = (p.get("path") or "").lower()
            if path and any(frag in path for frag in STAGING_PATH_FRAGMENTS) and p["pid"] not in seen:
                targets.append(p)
                seen.add(p["pid"])
        # 3) remaining 3rd-party non-OS executables
        if ctx.policy.get("third_party_deep_scan", True):
            for p in procs:
                if is_self_process(p.get("pid"), p.get("path") or ""):
                    continue
                path = (p.get("path") or "").lower()
                if not path or p["pid"] in seen:
                    continue
                if not path.startswith("c:\\windows\\"):
                    targets.append(p)
                    seen.add(p["pid"])
        return targets
