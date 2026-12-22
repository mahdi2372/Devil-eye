"""Memory-region and thread start-address collector — strictly READ-ONLY.

We only *query* virtual memory descriptors and thread start addresses of
protected processes (VirtualQueryEx + NtQueryInformationThread):

* MEM_PRIVATE + PAGE_EXECUTE_*      → shellcode/JIT-injection candidate
* thread start address outside any mapped module → injected-thread candidate

Devil's Eye never writes to another process, never allocates remotely, and
never opens handles with write access. ``PolicyViolation`` guards that.
"""

from __future__ import annotations

import ctypes
from typing import Dict, List, Tuple

from ..core.errors import PolicyViolation
from ..core.models import CollectorResult, Evidence, TelemetryAvailability
from ..core.platform_info import is_windows, python_bits
from .base import Collector, PipelineContext
from .helpers import select_memory_inspection_targets

# Allowed handle rights: query + read only. Anything else is a policy bug.
PROCESS_QUERY_LIMITED = 0x1000
PROCESS_VM_READ = 0x0010
ALLOWED_ACCESS = PROCESS_QUERY_LIMITED | PROCESS_VM_READ
THREAD_QUERY_LIMITED = 0x0800
THREAD_QUERY_INFO = 0x0040
TH32CS_SNAPTHREAD = 0x00000004
THREAD_QUERY_WIN32_START_ADDR = 9

MEM_IMAGE = 0x1000000
MEM_PRIVATE = 0x20000
EXECUTABLE_PROTECTIONS = {
    0x02,  # PAGE_EXECUTE
    0x04,  # PAGE_EXECUTE_READ
    0x08,  # PAGE_EXECUTE_READWRITE
    0x10,  # PAGE_EXECUTE_WRITECOPY
    0x40,  # PAGE_EXECUTE_READWRITE
}
PROT_NAMES = {
    0x01: "PAGE_NOACCESS", 0x02: "PAGE_READONLY", 0x04: "PAGE_READWRITE",
    0x08: "PAGE_WRITECOPY", 0x10: "PAGE_EXECUTE", 0x20: "PAGE_EXECUTE_READ",
    0x40: "PAGE_EXECUTE_READWRITE", 0x80: "PAGE_EXECUTE_WRITECOPY",
}


class MemoryCollector(Collector):
    name = "memory"
    description = "Read-only VAD/thread metadata inspection of protected processes"
    weight = 1.2
    sources = [
        "Virtual Address Descriptor (VirtualQueryEx)",
        "Thread start address metadata",
        "Sysmon Event ID 25 Process Tampering (correlation input)",
    ]

    def collect(self, ctx: PipelineContext) -> CollectorResult:
        r = self._result()
        mode = ctx.policy.get("memory_inspection", "protected")
        if mode == "none":
            r.availability.append(
                TelemetryAvailability(self.name, False, "disabled by policy", self.weight, "memory")
            )
            return r
        if not is_windows():
            return r
        targets = select_memory_inspection_targets(ctx.shared.get("processes") or [], ctx.policy, max_total=22)
        modules_by_pid: Dict[int, List[Tuple[int, int, str]]] = {}
        for mod in ctx.shared.get("modules") or []:
            pid = mod.get("pid")
            base_s = str(mod.get("base") or "")
            size = int(mod.get("size") or 0)
            if pid and base_s and size > 0:
                try:
                    base = int(base_s, 16) if base_s.lower().startswith("0x") else int(base_s)
                    modules_by_pid.setdefault(int(pid), []).append((base, base + size, mod.get("module_path") or ""))
                except ValueError:
                    pass

        denied_other = 0
        for pid, ppath, _pname, role in targets:
            regions = self._scan_process(pid)
            if regions is None:
                if role == "protected":
                    r.errors.append(f"memory scan denied for protected pid {pid}")
                else:
                    denied_other += 1
            else:
                for region in regions:
                    region.update({"pid": pid, "process_path": ppath, "target_role": role})
                    r.evidences.append(
                        Evidence(
                            kind="memory", source="VirtualQueryEx", collector=self.name,
                            pid=pid, process_path=ppath, data=region,
                        )
                    )
            mod_ranges = modules_by_pid.get(pid)
            if mod_ranges:
                for thr in self._scan_threads(pid, mod_ranges):
                    thr.update({"pid": pid, "process_path": ppath, "target_role": role})
                    r.evidences.append(
                        Evidence(
                            kind="thread", source="NtQueryInformationThread", collector=self.name,
                            pid=pid, process_path=ppath, data=thr,
                        )
                    )
        if denied_other:
            r.availability.append(
                TelemetryAvailability(
                    self.name,
                    True,
                    f"{len(targets)} targets scanned ({denied_other} PPL/protected PIDs skipped)",
                    self.weight,
                    "memory",
                )
            )
        ctx.shared["memory"] = [e.data for e in r.evidences if e.kind == "memory"]
        r.metrics = {
            "targets": len(targets),
            "regions_flagged": sum(1 for e in r.evidences if e.kind == "memory" and e.data.get("suspicious")),
            "threads_unbacked": sum(1 for e in r.evidences if e.kind == "thread" and e.data.get("backed_by_image") is False),
        }
        return r

    # ------------------------------------------------------------------
    def _scan_process(self, pid: int) -> List[Dict] | None:
        try:
            kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        except AttributeError:  # pragma: no cover
            return None
        handle = kernel32.OpenProcess(ALLOWED_ACCESS, False, pid)
        if not handle:
            return None
        try:
            # Paranoia guard: we must never hold a write-capable handle.
            if ALLOWED_ACCESS & 0x0020:  # PROCESS_VM_WRITE
                raise PolicyViolation("memory collector attempted write access")

            class MEMORY_BASIC_INFORMATION(ctypes.Structure):
                _fields_ = [
                    ("BaseAddress", ctypes.c_void_p),
                    ("AllocationBase", ctypes.c_void_p),
                    ("AllocationProtect", ctypes.c_uint32),
                    ("RegionSize", ctypes.c_size_t),
                    ("State", ctypes.c_uint32),
                    ("Protect", ctypes.c_uint32),
                    ("Type", ctypes.c_uint32),
                ]

            mbi = MEMORY_BASIC_INFORMATION()
            regions: List[Dict] = []
            address = 0
            max_address = 0x7FFFFFFEFFFF if python_bits() == 64 else 0x7FFEFFFF
            flagged = 0
            while address < max_address:
                ret = kernel32.VirtualQueryEx(handle, ctypes.c_void_p(address),
                                              ctypes.byref(mbi), ctypes.sizeof(mbi))
                if ret == 0:
                    break
                protect = mbi.Protect & 0xFF
                is_exec_private = (
                    mbi.State == 0x1000  # MEM_COMMIT
                    and mbi.Type == MEM_PRIVATE
                    and protect in EXECUTABLE_PROTECTIONS
                )
                if is_exec_private:
                    flagged += 1
                    regions.append(
                        {
                            "base": f"0x{mbi.BaseAddress or 0:012X}",
                            "size": mbi.RegionSize,
                            "state": "MEM_PRIVATE" if mbi.Type == MEM_PRIVATE else "MEM_IMAGE" if mbi.Type == MEM_IMAGE else hex(mbi.Type),
                            "protect": PROT_NAMES.get(protect, hex(protect)),
                            "note": "RWX/executable private region",
                            "suspicious": True,
                        }
                    )
                    if flagged >= 64:  # keep evidence volume sane
                        break
                step = mbi.RegionSize or 0x1000
                if step <= 0:
                    break
                address += step
            return regions
        finally:
            kernel32.CloseHandle(handle)

    @staticmethod
    def _scan_threads(pid: int, mod_ranges: List[Tuple[int, int, str]]) -> List[Dict]:
        try:
            kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
            ntdll = ctypes.windll.ntdll  # type: ignore[attr-defined]
        except AttributeError:
            return []

        class THREADENTRY32(ctypes.Structure):
            _fields_ = [
                ("dwSize", ctypes.c_uint32),
                ("cntUsage", ctypes.c_uint32),
                ("th32ThreadID", ctypes.c_uint32),
                ("th32OwnerProcessID", ctypes.c_uint32),
                ("tpBasePri", ctypes.c_int32),
                ("tpDeltaPri", ctypes.c_int32),
                ("dwFlags", ctypes.c_uint32),
            ]

        snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)
        if not snap or snap == ctypes.c_void_p(-1).value:
            return []
        threads: List[Dict] = []
        try:
            entry = THREADENTRY32()
            entry.dwSize = ctypes.sizeof(THREADENTRY32)
            ok = kernel32.Thread32First(snap, ctypes.byref(entry))
            while ok:
                if entry.th32OwnerProcessID == pid:
                    th = kernel32.OpenThread(THREAD_QUERY_LIMITED, False, entry.th32ThreadID)
                    if not th:
                        th = kernel32.OpenThread(THREAD_QUERY_INFO, False, entry.th32ThreadID)
                    if th:
                        try:
                            start_addr = ctypes.c_void_p(0)
                            ret_len = ctypes.c_uint32(0)
                            status = ntdll.NtQueryInformationThread(
                                th, THREAD_QUERY_WIN32_START_ADDR,
                                ctypes.byref(start_addr), ctypes.sizeof(start_addr),
                                ctypes.byref(ret_len),
                            )
                            if status == 0 and start_addr.value:
                                addr = int(start_addr.value)
                                backing = next((m[2] for m in mod_ranges if m[0] <= addr < m[1]), "")
                                threads.append(
                                    {
                                        "tid": int(entry.th32ThreadID),
                                        "start_address": f"0x{addr:012X}",
                                        "backed_by_image": bool(backing),
                                        "backing_module": backing,
                                        "note": "" if backing else "thread start outside mapped module",
                                    }
                                )
                        finally:
                            kernel32.CloseHandle(th)
                ok = kernel32.Thread32Next(snap, ctypes.byref(entry))
        finally:
            kernel32.CloseHandle(snap)
        return threads
