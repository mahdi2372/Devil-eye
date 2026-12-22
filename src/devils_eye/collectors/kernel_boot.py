"""Kernel, Boot, UEFI Secure Boot, HVCI, ELAM, BYOVD & Cross-View Collector.

Strictly read-only inspection from user-mode / elevated administrator:
* UEFI Firmware type, Secure Boot state & PK/KEK/db/dbx chain presence
* TPM 2.0 readiness & Measured Boot log inventory
* Boot Configuration Data (bcdedit: TESTSIGNING, NOINTEGRITYCHECKS, DEBUG)
* Windows Code Integrity, VBS/HVCI, Vulnerable Driver Blocklist & ELAM
* EFI System Partition (ESP) status & bootloader path verification
* Cross-view driver audit: Win32_SystemDriver vs psapi.EnumDeviceDrivers vs
  HKLM\\SYSTEM\\CurrentControlSet\\Services (Type 1/2) + disk existence
* Cross-view process audit: Win32_Process vs CreateToolhelp32Snapshot
* Minifilter drivers (fltmc filters) + Class UpperFilters/LowerFilters + ServiceDll
* Transparent limitation reporting for raw Ring-0 kernel callback pointer tables
  (which require a signed KMDF kernel driver).
"""

from __future__ import annotations

import ctypes
import json
import ntpath
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Set

from ..core.config import find_bundled
from ..core.models import CollectorResult, Evidence, TelemetryAvailability
from ..core.platform_info import is_windows, run_cmd
from .base import Collector, PipelineContext
from .helpers import expand_windows_path, powershell_json

try:
    import winreg  # type: ignore
except ImportError:  # pragma: no cover
    winreg = None

WINDIR = os.environ.get("SystemRoot", r"C:\Windows")


def load_byovd_catalog() -> tuple[Dict[str, dict], Dict[str, dict]]:
    """Load documented BYOVD driver filenames & SHA-256 hashes."""
    by_name: Dict[str, dict] = {}
    by_hash: Dict[str, dict] = {}
    path = find_bundled("config", "byovd_drivers.json")
    if not path:
        return by_name, by_hash
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        for item in raw.get("vulnerable_drivers", []):
            name = (item.get("name") or "").lower()
            if name:
                by_name[name] = item
        for h, meta in (raw.get("vulnerable_hashes") or {}).items():
            by_hash[h.lower()] = meta if isinstance(meta, dict) else {"name": str(meta)}
    except (OSError, json.JSONDecodeError):
        pass
    return by_name, by_hash


class KernelBootCollector(Collector):
    name = "kernel_boot"
    description = "UEFI Secure Boot, BCD, Code Integrity/HVCI/ELAM, ESP, BYOVD & Cross-View Kernel Audit"
    weight = 1.0
    sources = [
        "UEFI Secure Boot & Firmware Variables",
        "Boot Configuration (bcdedit)",
        "Code Integrity / VBS / HVCI / Driver Blocklist",
        "ELAM (Early Launch Anti-Malware)",
        "EFI System Partition (ESP)",
        "Live Loaded Kernel Modules (EnumDeviceDrivers)",
        "Minifilter Drivers (fltmc)",
        "Cross-View Process & Driver Integrity",
        "BYOVD Vulnerable Driver Catalog",
    ]

    def collect(self, ctx: PipelineContext) -> CollectorResult:
        r = self._result()
        if not is_windows():
            return r
        extra_paths: List[str] = []
        self._uefi_and_secure_boot(r)
        self._boot_config(r)
        self._code_integrity_hvci_elam(r)
        self._efi_partition(r, extra_paths)
        self._cross_view_drivers(r, ctx, extra_paths)
        self._cross_view_processes(r, ctx)
        self._minifilters(r)
        self._kernel_persistence(r, extra_paths)

        # Transparent Ring-0 kernel callback boundary (cannot read ntoskrnl callback arrays from user-mode)
        r.availability.append(
            TelemetryAvailability(
                "Kernel Callback Pointer Arrays (Ring-0)",
                False,
                "Direct ntoskrnl PspCreateProcessNotifyRoutine/ObRegisterCallbacks pointer inspection "
                "requires a signed KMDF kernel driver; minifilter altitudes & callback-importing drivers audited instead.",
                0.4,
                "kernel",
            )
        )
        ctx.shared["extra_binary_paths"] = list(dict.fromkeys(
            (ctx.shared.get("extra_binary_paths") or []) + extra_paths
        ))
        r.metrics = {"kernel_boot_evidences": len(r.evidences)}
        return r

    # ------------------------------------------------------------------
    def _uefi_and_secure_boot(self, r: CollectorResult) -> None:
        fw_type = "Unknown"
        sb_enabled: bool | None = None
        if winreg is not None:
            try:
                with winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE,
                    r"SYSTEM\CurrentControlSet\Control\SecureBoot\State", 0, winreg.KEY_READ,
                ) as h:
                    sb_enabled = bool(winreg.QueryValueEx(h, "UEFISecureBootEnabled")[0])
            except OSError:
                pass
            try:
                with winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE,
                    r"SYSTEM\CurrentControlSet\Control", 0, winreg.KEY_READ,
                ) as h:
                    # 1=BIOS, 2=UEFI (on Win10/11 via SystemStartOptions/PEFirmwareType or GetFirmwareType)
                    try:
                        opts = str(winreg.QueryValueEx(h, "SystemStartOptions")[0] or "")
                    except OSError:
                        opts = ""
                    r.evidences.append(
                        Evidence(
                            kind="telemetry", source="SystemStartOptions", collector=self.name,
                            data={"component": "start_options", "options": opts},
                        )
                    )
            except OSError:
                pass

        # Native GetFirmwareType (kernel32)
        try:
            kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
            ft = ctypes.c_uint32(0)
            if kernel32.GetFirmwareType(ctypes.byref(ft)):
                fw_type = {1: "Legacy BIOS", 2: "UEFI"}.get(int(ft.value), f"Unknown({ft.value})")
        except Exception:
            pass

        ps_sb = powershell_json(
            "$sb = $null; try { $sb = Confirm-SecureBootUEFI } catch {}; "
            "$tpm = $null; try { $tpm = Get-Tpm | Select-Object TpmPresent,TpmReady,TpmEnabled } catch {}; "
            "$vars = @{}; foreach ($n in 'PK','KEK','db','dbx') { "
            "try { $u = Get-SecureBootUEFI -Name $n -ErrorAction Stop; $vars[$n] = $u.Bytes.Length } catch { $vars[$n] = -1 } }; "
            "[pscustomobject]@{ SecureBoot=$sb; Tpm=$tpm; Chain=$vars }",
            timeout=25,
        )
        chain: Dict[str, Any] = {}
        tpm: Dict[str, Any] = {}
        if ps_sb:
            row = ps_sb[0]
            if row.get("SecureBoot") is not None:
                sb_enabled = bool(row.get("SecureBoot"))
            chain = row.get("Chain") or {}
            tpm = row.get("Tpm") or {}

        mb_logs = []
        mb_dir = Path(WINDIR) / "Logs" / "MeasuredBoot"
        if mb_dir.is_dir():
            try:
                mb_logs = [p.name for p in sorted(mb_dir.glob("*.log"))[-10:]]
            except OSError:
                pass

        r.evidences.append(
            Evidence(
                kind="telemetry",
                source="UEFI_SecureBoot",
                collector=self.name,
                data={
                    "component": "uefi_secure_boot",
                    "firmware_type": fw_type,
                    "secure_boot_enabled": sb_enabled,
                    "uefi_chain_sizes": chain,
                    "tpm": tpm,
                    "measured_boot_logs": mb_logs,
                },
            )
        )
        r.availability.append(
            TelemetryAvailability("UEFI Secure Boot", sb_enabled is not None, "" if sb_enabled is not None else "non-UEFI or unreadable", 0.7, "kernel")
        )

    # ------------------------------------------------------------------
    def _boot_config(self, r: CollectorResult) -> None:
        res = run_cmd(["bcdedit", "/enum", "{current}"], timeout=15)
        if res is None or not res.ok:
            r.availability.append(
                TelemetryAvailability("Boot Configuration (bcdedit)", False, "requires elevation or bcdedit unavailable", 0.7, "kernel")
            )
            return
        parsed: Dict[str, str] = {}
        for line in res.stdout.splitlines():
            parts = line.strip().split(None, 1)
            if len(parts) == 2:
                parsed[parts[0].lower()] = parts[1].strip()
        r.evidences.append(
            Evidence(
                kind="telemetry",
                source="bcdedit",
                collector=self.name,
                data={
                    "component": "boot_config",
                    "testsigning": parsed.get("testsigning", "No"),
                    "nointegritychecks": parsed.get("nointegritychecks", "No"),
                    "debug": parsed.get("debug", "No"),
                    "boot_path": parsed.get("path", ""),
                    "nx": parsed.get("nx", ""),
                    "hypervisorlaunchtype": parsed.get("hypervisorlaunchtype", ""),
                    "loadoptions": parsed.get("loadoptions", ""),
                    "raw": res.stdout[:2000],
                },
            )
        )
        r.availability.append(TelemetryAvailability("Boot Configuration (bcdedit)", True, "", 0.8, "kernel"))

    # ------------------------------------------------------------------
    def _code_integrity_hvci_elam(self, r: CollectorResult) -> None:
        hvci_reg: bool | None = None
        vbs_reg: bool | None = None
        blocklist_reg: bool | None = None
        elam_policy: int | None = None
        elam_drivers: List[str] = []

        if winreg is not None:
            for hive_path, val_name, target in (
                (r"SYSTEM\CurrentControlSet\Control\DeviceGuard", "EnableVirtualizationBasedSecurity", "vbs"),
                (r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity", "Enabled", "hvci"),
                (r"SYSTEM\CurrentControlSet\Control\CI\Config", "VulnerableDriverBlocklistEnable", "blk"),
                (r"SYSTEM\CurrentControlSet\Policies\EarlyLaunch", "DriverLoadPolicy", "elam"),
            ):
                try:
                    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, hive_path, 0, winreg.KEY_READ) as h:
                        v = int(winreg.QueryValueEx(h, val_name)[0])
                        if target == "vbs":
                            vbs_reg = bool(v)
                        elif target == "hvci":
                            hvci_reg = bool(v)
                        elif target == "blk":
                            blocklist_reg = bool(v)
                        elif target == "elam":
                            elam_policy = v
                except OSError:
                    pass

            # Find registered Early-Launch (ELAM) drivers in Services
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services", 0, winreg.KEY_READ) as h:
                    i = 0
                    while True:
                        try:
                            svc = winreg.EnumKey(h, i)
                        except OSError:
                            break
                        i += 1
                        try:
                            with winreg.OpenKey(h, svc, 0, winreg.KEY_READ) as sh:
                                grp = str(winreg.QueryValueEx(sh, "Group")[0] or "")
                                if grp.lower() == "early-launch":
                                    elam_drivers.append(svc)
                        except OSError:
                            pass
            except OSError:
                pass

        dg_rows = powershell_json(
            "Get-CimInstance -Namespace root\\Microsoft\\Windows\\DeviceGuard -ClassName Win32_DeviceGuard "
            "| Select-Object VirtualizationBasedSecurityStatus,SecurityServicesRunning,"
            "CodeIntegrityPolicyEnforcementStatus,UsermodeCodeIntegrityPolicyEnforcementStatus",
            timeout=20,
        )
        vbs_running = None
        hvci_running = None
        ci_enf = None
        if dg_rows:
            d0 = dg_rows[0]
            vbs_running = d0.get("VirtualizationBasedSecurityStatus") == 2
            running_list = d0.get("SecurityServicesRunning") or []
            if isinstance(running_list, int):
                running_list = [running_list]
            hvci_running = 2 in running_list
            ci_enf = d0.get("CodeIntegrityPolicyEnforcementStatus")

        r.evidences.append(
            Evidence(
                kind="telemetry",
                source="DeviceGuard_CI_ELAM",
                collector=self.name,
                data={
                    "component": "code_integrity_hvci_elam",
                    "vbs_enabled_reg": vbs_reg,
                    "vbs_running": vbs_running,
                    "hvci_enabled_reg": hvci_reg,
                    "hvci_running": hvci_running,
                    "ci_enforcement_status": ci_enf,
                    "vulnerable_driver_blocklist": blocklist_reg,
                    "elam_drivers": elam_drivers,
                    "elam_policy": elam_policy,
                },
            )
        )

    # ------------------------------------------------------------------
    def _efi_partition(self, r: CollectorResult, extra_paths: List[str]) -> None:
        parts = powershell_json(
            "Get-Partition | Where-Object { $_.GptType -eq '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}' } "
            "| Select-Object DiskNumber,PartitionNumber,DriveLetter,Size",
            timeout=20,
        )
        if not parts:
            r.availability.append(
                TelemetryAvailability("EFI System Partition (ESP)", False, "No GPT EFI partition detected or Get-Partition unavailable", 0.4, "kernel")
            )
            return
        p0 = parts[0]
        dl = str(p0.get("DriveLetter") or "").strip("\x00 ")
        efi_files: List[str] = []
        if dl and Path(f"{dl}:\\EFI").is_dir():
            try:
                for ef in Path(f"{dl}:\\EFI").rglob("*.efi"):
                    sp = str(ef)
                    efi_files.append(sp)
                    extra_paths.append(sp)
            except OSError:
                pass
            r.availability.append(TelemetryAvailability("EFI System Partition (ESP)", True, f"{len(efi_files)} EFI binaries on {dl}:", 0.5, "kernel"))
        else:
            r.availability.append(
                TelemetryAvailability(
                    "EFI System Partition (ESP)", False,
                    "ESP exists on GPT disk but has no mounted drive letter (read-only mode does not mount partitions)",
                    0.4, "kernel",
                )
            )
        r.evidences.append(
            Evidence(
                kind="telemetry",
                source="EFI_System_Partition",
                collector=self.name,
                data={
                    "component": "efi_partition",
                    "disk": p0.get("DiskNumber"),
                    "partition": p0.get("PartitionNumber"),
                    "size": p0.get("Size"),
                    "mounted_drive": dl,
                    "efi_files": efi_files[:100],
                },
            )
        )

    # ------------------------------------------------------------------
    def _cross_view_drivers(self, r: CollectorResult, ctx: PipelineContext, extra_paths: List[str]) -> None:
        wmi_drivers = ctx.shared.get("drivers") or []
        wmi_by_name = {(d.get("name") or "").lower(): d for d in wmi_drivers}
        wmi_paths = {(d.get("image_path") or "").lower() for d in wmi_drivers if d.get("image_path")}
        wmi_basenames = {ntpath.basename(p) for p in wmi_paths if p}

        # Collect Registry Services Type in (1=Kernel, 2=FileSystem) first so PnP/legacy
        # drivers whose Service name differs from .sys filename aren't mislabeled as hidden.
        reg_rows = []
        reg_names = set()
        reg_paths = set()
        reg_basenames = set()
        if winreg is not None:
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services", 0, winreg.KEY_READ) as h:
                    i = 0
                    while True:
                        try:
                            svc = winreg.EnumKey(h, i)
                        except OSError:
                            break
                        i += 1
                        try:
                            with winreg.OpenKey(h, svc, 0, winreg.KEY_READ) as sh:
                                typ = int(winreg.QueryValueEx(sh, "Type")[0])
                                if typ not in (1, 2):
                                    continue
                                start = int(winreg.QueryValueEx(sh, "Start")[0])
                                img = ""
                                try:
                                    img = expand_windows_path(str(winreg.QueryValueEx(sh, "ImagePath")[0] or ""))
                                except OSError:
                                    pass
                                reg_names.add(svc.lower())
                                if img:
                                    low_img = img.lower()
                                    reg_paths.add(low_img)
                                    reg_basenames.add(ntpath.basename(low_img))
                                    extra_paths.append(img)
                                reg_rows.append((svc, typ, start, img))
                        except OSError:
                            continue
            except OSError:
                pass

        # 1) EnumDeviceDrivers (live Ring-0 loaded kernel module list via psapi.dll)
        live_modules = self._enum_device_drivers()
        for mod_path, base_addr in live_modules:
            norm = expand_windows_path(mod_path)
            low = norm.lower()
            base_name = ntpath.basename(low)
            stem = os.path.splitext(base_name)[0]
            in_known = (
                low in wmi_paths
                or base_name in wmi_basenames
                or stem in wmi_by_name
                or low in reg_paths
                or base_name in reg_basenames
                or stem in reg_names
            )
            on_disk = Path(norm).is_file() if ":" in norm else None
            virtual_crashdump = False
            backing_path = ""
            if (
                on_disk is False
                and base_name.startswith("dump_")
                and base_name.endswith(".sys")
                and low.startswith(("c:\\windows\\system32\\drivers\\", "\\systemroot\\system32\\drivers\\"))
            ):
                candidate_backing = ntpath.join(ntpath.dirname(norm), base_name[5:])
                if Path(candidate_backing).is_file():
                    virtual_crashdump = True
                    backing_path = candidate_backing
                    extra_paths.append(backing_path)
            if norm:
                extra_paths.append(norm)
            if not in_known or on_disk is False:
                r.evidences.append(
                    Evidence(
                        kind="driver",
                        source="CrossView:EnumDeviceDrivers",
                        collector=self.name,
                        process_path=norm,
                        data={
                            "name": stem or base_name,
                            "image_path": norm,
                            "base": base_addr,
                            "state": "RUNNING",
                            "start": "KERNEL_LOADED",
                            "cross_view_hidden_wmi": not in_known,
                            "exists_on_disk": on_disk,
                            "virtual_crashdump": virtual_crashdump,
                            "backing_image_path": backing_path,
                            "signed": None, "publisher": "", "signature_status": "", "sha256": "",
                        },
                    )
                )

        # 2) Emit non-System32 / missing-on-disk / WMI-absent driver services for DE-KRN-006 / audit
        for svc, typ, start, img in reg_rows:
            low_img = img.lower()
            exists = Path(img).is_file() if (img and ":" in img) else None
            in_wmi = svc.lower() in wmi_by_name or (low_img and low_img in wmi_paths)
            if (not in_wmi) or (img and "\\system32\\drivers\\" not in low_img) or (exists is False and start in (0, 1, 2)):
                r.evidences.append(
                    Evidence(
                        kind="driver",
                        source="CrossView:RegistryServices",
                        collector=self.name,
                        process_path=img,
                        data={
                            "name": svc,
                            "image_path": img,
                            "state": "REGISTERED",
                            "start": {0: "BOOT", 1: "SYSTEM", 2: "AUTO", 3: "DEMAND", 4: "DISABLED"}.get(start, str(start)),
                            "driver_type": "Kernel" if typ == 1 else "FileSystem",
                            "cross_view_hidden_wmi": not in_wmi,
                            "exists_on_disk": exists,
                            "signed": None, "publisher": "", "signature_status": "", "sha256": "",
                        },
                    )
                )

    @staticmethod
    def _enum_device_drivers() -> List[tuple[str, str]]:
        """Query live Ring-0 loaded modules via psapi.EnumDeviceDrivers (read-only)."""
        try:
            psapi = ctypes.windll.psapi  # type: ignore[attr-defined]
        except AttributeError:
            return []
        needed = ctypes.c_uint32(0)
        arr = (ctypes.c_void_p * 1024)()
        if not psapi.EnumDeviceDrivers(arr, ctypes.sizeof(arr), ctypes.byref(needed)):
            return []
        count = min(1024, int(needed.value) // ctypes.sizeof(ctypes.c_void_p))
        out: List[tuple[str, str]] = []
        buf = ctypes.create_unicode_buffer(520)
        for i in range(count):
            base = arr[i]
            if not base:
                continue
            n = psapi.GetDeviceDriverFileNameW(ctypes.c_void_p(base), buf, 520)
            path = buf.value if n > 0 else ""
            out.append((path, f"0x{int(base):016X}"))
        return out

    # ------------------------------------------------------------------
    def _cross_view_processes(self, r: CollectorResult, ctx: PipelineContext) -> None:
        wmi_pids = {int(p["pid"]) for p in (ctx.shared.get("processes") or []) if p.get("pid") is not None}
        if not wmi_pids:
            return
        try:
            kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        except AttributeError:
            return

        class PROCESSENTRY32W(ctypes.Structure):
            _fields_ = [
                ("dwSize", ctypes.c_uint32),
                ("cntUsage", ctypes.c_uint32),
                ("th32ProcessID", ctypes.c_uint32),
                ("th32DefaultHeapID", ctypes.c_void_p),
                ("th32ModuleID", ctypes.c_uint32),
                ("cntThreads", ctypes.c_uint32),
                ("th32ParentProcessID", ctypes.c_uint32),
                ("pcPriClassBase", ctypes.c_int32),
                ("dwFlags", ctypes.c_uint32),
                ("szExeFile", ctypes.c_wchar * 260),
            ]

        snap = kernel32.CreateToolhelp32Snapshot(0x00000002, 0)
        if not snap or snap == ctypes.c_void_p(-1).value:
            return
        toolhelp: Dict[int, str] = {}
        try:
            pe = PROCESSENTRY32W()
            pe.dwSize = ctypes.sizeof(PROCESSENTRY32W)
            ok = kernel32.Process32FirstW(snap, ctypes.byref(pe))
            while ok:
                toolhelp[int(pe.th32ProcessID)] = pe.szExeFile
                ok = kernel32.Process32NextW(snap, ctypes.byref(pe))
        finally:
            kernel32.CloseHandle(snap)

        # Re-verify against a fresh Win32_Process query so normal short-lived or
        # newly spawned processes (e.g. svchost after ProcessCollector) don't FP.
        suspects = [(pid, exe) for pid, exe in toolhelp.items() if pid > 4 and pid not in wmi_pids]
        if suspects:
            fresh_rows = powershell_json(
                "Get-CimInstance Win32_Process -Property ProcessId | Select-Object ProcessId",
                timeout=20,
            )
            if fresh_rows is None:
                suspects = []
            else:
                fresh_pids = {int(row.get("ProcessId") or -1) for row in fresh_rows}
                still_missing = []
                for pid, exe in suspects:
                    if pid in fresh_pids:
                        continue
                    # Ensure PID is actually still alive (not a just-exited worker)
                    h = kernel32.OpenProcess(0x1000, False, int(pid))
                    if not h:
                        continue
                    try:
                        code = ctypes.c_uint32(0)
                        if kernel32.GetExitCodeProcess(h, ctypes.byref(code)) and code.value == 259:
                            still_missing.append((pid, exe))
                    finally:
                        kernel32.CloseHandle(h)
                suspects = still_missing

        for pid, exe in suspects:
            r.evidences.append(
                Evidence(
                    kind="telemetry", source="CrossView:ToolhelpVsWMI", collector=self.name,
                    pid=pid, process_path=exe,
                    data={"component": "cross_view_process", "pid": pid, "name": exe, "reason": "present in Toolhelp32 snapshot but absent in Win32_Process"},
                )
            )

    # ------------------------------------------------------------------
    def _minifilters(self, r: CollectorResult) -> None:
        res = run_cmd(["fltmc", "filters"], timeout=15)
        if res is None or not res.ok:
            r.availability.append(TelemetryAvailability("Minifilters (fltmc)", False, "requires elevation or fltmc failed", 0.5, "kernel"))
            return
        lines = [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]
        parsed = 0
        for ln in lines:
            if ln.startswith(("Filter Name", "---")):
                continue
            parts = re.split(r"\s{2,}", ln)
            if len(parts) >= 3:
                parsed += 1
                r.evidences.append(
                    Evidence(
                        kind="artifact", source="fltmc", collector=self.name,
                        data={
                            "artifact": "minifilter",
                            "name": parts[0],
                            "instances": parts[1] if len(parts) > 1 else "",
                            "altitude": parts[2] if len(parts) > 2 else "",
                            "frame": parts[3] if len(parts) > 3 else "",
                        },
                    )
                )
        r.availability.append(TelemetryAvailability("Minifilters (fltmc)", True, f"{parsed} filters", 0.6, "kernel"))

    # ------------------------------------------------------------------
    def _kernel_persistence(self, r: CollectorResult, extra_paths: List[str]) -> None:
        if winreg is None:
            return
        # 1) Control\Class UpperFilters / LowerFilters
        cls_key = r"SYSTEM\CurrentControlSet\Control\Class"
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, cls_key, 0, winreg.KEY_READ) as h:
                i = 0
                while True:
                    try:
                        sub = winreg.EnumKey(h, i)
                    except OSError:
                        break
                    i += 1
                    try:
                        with winreg.OpenKey(h, sub, 0, winreg.KEY_READ) as sh:
                            for fname in ("UpperFilters", "LowerFilters"):
                                try:
                                    vals, _ = winreg.QueryValueEx(sh, fname)
                                    if isinstance(vals, str):
                                        vals = [vals]
                                    for v in vals or []:
                                        if v:
                                            r.evidences.append(
                                                Evidence(
                                                    kind="registry", source=f"ClassFilter:{sub}", collector=self.name,
                                                    data={
                                                        "hive": "HKLM", "key": f"{cls_key}\\{sub}",
                                                        "value": fname, "data": str(v), "category": "class_filter",
                                                    },
                                                )
                                            )
                                except OSError:
                                    pass
                    except OSError:
                        continue
        except OSError:
            pass

        # 2) Svchost ServiceDll hijack checks in Services\*\Parameters
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services", 0, winreg.KEY_READ) as h:
                i = 0
                while True:
                    try:
                        svc = winreg.EnumKey(h, i)
                    except OSError:
                        break
                    i += 1
                    try:
                        with winreg.OpenKey(h, f"{svc}\\Parameters", 0, winreg.KEY_READ) as ph:
                            dll = expand_windows_path(str(winreg.QueryValueEx(ph, "ServiceDll")[0] or ""))
                            if dll and not dll.lower().startswith("c:\\windows\\system32\\"):
                                extra_paths.append(dll)
                                r.evidences.append(
                                    Evidence(
                                        kind="registry", source=f"ServiceDll:{svc}", collector=self.name,
                                        process_path=dll,
                                        data={
                                            "hive": "HKLM", "key": f"SYSTEM\\CurrentControlSet\\Services\\{svc}\\Parameters",
                                            "value": "ServiceDll", "data": dll, "category": "service_dll", "service": svc,
                                        },
                                    )
                                )
                    except OSError:
                        continue
        except OSError:
            pass
