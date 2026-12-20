"""Offline Forensic Image / Triage Directory Scanner (cross-platform).

Inspects a mounted offline Windows volume or triage directory read-only
(e.g. ``E:\\`` or ``/mnt/windows``) without booting the target OS:
* Windows\\Prefetch\\*.pf
* $Recycle.Bin\\*\\$I*
* Windows\\System32\\drivers\\*.sys (PE + BYOVD + kernel dangerous imports)
* Windows\\System32\\drivers\\etc\\hosts
* Users\\*\\Downloads, Desktop, Documents, AppData\\Local\\Temp (.exe/.dll PE + KeyAuth)
* Users\\*\\AppData\\Roaming\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt
* Windows\\appcompat\\Programs\\Amcache.hve & Registry hive metadata
"""

from __future__ import annotations

import ntpath
import os
from pathlib import Path
from typing import List

from ..core.models import CollectorResult, Evidence, TelemetryAvailability
from .artifacts import ArtifactCollector
from .base import Collector, PipelineContext
from .deep_forensics import (
    parse_pca_app_launch,
    parse_pca_general_db,
    parse_setupapi_usb,
    parse_srum_strings,
)
from .forensic_parsers import format_iso, parse_recycle_bin_i, parse_shimcache
from .helpers import expand_windows_path, hash_file
from .pe_inspect import inspect_pe
from .regf_parser import iter_hive_subkeys, parse_amcache_entries, read_hive_values


class OfflineImageCollector(Collector):
    name = "offline_forensics"
    description = "Offline mounted Windows root / triage directory forensic scanner"
    weight = 1.0
    requires_windows = False
    sources = [
        "Offline Prefetch (*.pf)",
        "Offline Recycle Bin ($I*)",
        "Offline Kernel Drivers (System32\\drivers\\*.sys)",
        "Offline User Binaries (Downloads/Desktop/Temp)",
        "Offline Hosts & PowerShell History",
        "Offline Registry/Amcache Hive Metadata",
    ]

    def __init__(self, root: Path):
        super().__init__()
        self.root = Path(root)

    def available(self, ctx: PipelineContext) -> TelemetryAvailability:
        if not self.root.exists() or not self.root.is_dir():
            return TelemetryAvailability(self.name, False, f"offline root not found: {self.root}", self.weight, "forensics")
        return TelemetryAvailability(self.name, True, f"scanning {self.root}", self.weight, "forensics")

    def collect(self, ctx: PipelineContext) -> CollectorResult:
        r = self._result()
        win = self._find_subdir(self.root, "Windows") or self.root
        r.evidences.append(
            Evidence(
                kind="system", source="OfflineImage", collector=self.name,
                data={
                    "hostname": f"OFFLINE:{self.root.name or self.root}",
                    "os": "Offline Windows Image",
                    "user": "offline-triage",
                    "elevated": False,
                    "product_name": f"Offline Root ({self.root})",
                },
            )
        )
        self._scan_prefetch(win, r)
        self._scan_recycle(self.root, r)
        self._scan_drivers(win, r)
        self._scan_hosts(win, r)
        self._scan_users(self.root, r)
        self._scan_hive_metadata(win, r)
        r.metrics = {"offline_evidences": len(r.evidences)}
        return r

    @staticmethod
    def _find_subdir(base: Path, name: str) -> Path | None:
        cand = base / name
        if cand.is_dir():
            return cand
        try:
            for item in base.iterdir():
                if item.is_dir() and item.name.lower() == name.lower():
                    return item
        except OSError:
            pass
        return None

    def _scan_prefetch(self, win: Path, r: CollectorResult) -> None:
        pf = self._find_subdir(win, "Prefetch")
        if not pf:
            return
        count = 0
        for entry in sorted(pf.glob("*.pf")):
            parsed = ArtifactCollector._parse_prefetch(entry)
            if not parsed:
                continue
            try:
                st = entry.stat()
                parsed["created_ts"] = st.st_ctime
                parsed["created_iso"] = format_iso(st.st_ctime)
            except OSError:
                pass
            count += 1
            r.evidences.append(
                Evidence(
                    kind="artifact", source=f"OfflinePrefetch:{entry.name}", collector=self.name,
                    process_path=parsed.get("executable") or "",
                    data={"artifact": "prefetch", **parsed},
                )
            )
        r.availability.append(TelemetryAvailability("Offline Prefetch", True, f"{count} entries", 0.7, "forensics"))

    def _scan_recycle(self, root: Path, r: CollectorResult) -> None:
        rb = self._find_subdir(root, "$Recycle.Bin")
        if not rb:
            return
        for item in rb.rglob("$I*"):
            if not item.is_file():
                continue
            try:
                parsed = parse_recycle_bin_i(item.read_bytes())
            except OSError:
                continue
            if not parsed:
                continue
            r.evidences.append(
                Evidence(
                    kind="artifact", source="OfflineRecycleBin", collector=self.name,
                    process_path=parsed["original_path"],
                    data={
                        "artifact": "recycle_bin", "path": parsed["original_path"],
                        "executable": parsed["executable"], "size": parsed["size"],
                        "deleted_ts": parsed["deleted_ts"], "deleted_iso": parsed["deleted_iso"],
                        "exists_on_disk": False,
                    },
                )
            )

    def _scan_drivers(self, win: Path, r: CollectorResult) -> None:
        sys32 = self._find_subdir(win, "System32")
        drv_dir = self._find_subdir(sys32, "drivers") if sys32 else None
        if not drv_dir:
            return
        for sysf in sorted(drv_dir.glob("*.sys"))[:250]:
            sp = str(sysf)
            pe = inspect_pe(sp, scan_strings=True)
            sha = hash_file(sp)
            r.evidences.append(
                Evidence(
                    kind="driver", source="OfflineDrivers", collector=self.name,
                    process_path=sp, hash_sha256=sha,
                    data={
                        "name": sysf.stem, "image_path": sp, "state": "OFFLINE",
                        "start": "UNKNOWN", "sha256": sha, "signed": None,
                        "publisher": "", "signature_status": "",
                    },
                )
            )
            if pe.get("is_pe"):
                r.evidences.append(
                    Evidence(
                        kind="signature", source="OfflinePE", collector=self.name,
                        process_path=sp, hash_sha256=sha,
                        data={"path": sp, "status": "OfflineUnverified", "publisher": "",
                              "chain_valid": None, "sha256": sha, "exists": True, "pe": pe},
                    )
                )

    def _scan_hosts(self, win: Path, r: CollectorResult) -> None:
        sys32 = self._find_subdir(win, "System32")
        drv = self._find_subdir(sys32, "drivers") if sys32 else None
        etc = self._find_subdir(drv, "etc") if drv else None
        hosts = (etc / "hosts") if etc else None
        if not hosts or not hosts.is_file():
            return
        try:
            for raw_line in hosts.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = raw_line.split("#", 1)[0].strip()
                if not line:
                    continue
                parts = line.split()
                if len(parts) >= 2 and parts[1].lower() not in ("localhost", "broadcasthost"):
                    r.evidences.append(
                        Evidence(
                            kind="artifact", source="OfflineHosts", collector=self.name,
                            data={"artifact": "hosts_entry", "ip": parts[0], "host": parts[1], "file": str(hosts)},
                        )
                    )
        except OSError:
            pass

    def _scan_users(self, root: Path, r: CollectorResult) -> None:
        users = self._find_subdir(root, "Users")
        if not users:
            return
        scanned = 0
        for udir in users.iterdir():
            if not udir.is_dir():
                continue
            ps_hist = udir / "AppData" / "Roaming" / "Microsoft" / "Windows" / "PowerShell" / "PSReadLine" / "ConsoleHost_history.txt"
            if ps_hist.is_file():
                try:
                    for line in ps_hist.read_text(encoding="utf-8", errors="ignore").splitlines()[-200:]:
                        if line.strip():
                            r.evidences.append(
                                Evidence(
                                    kind="artifact", source="OfflinePSHistory", collector=self.name,
                                    data={"artifact": "ps_history", "command": line.strip()[:400]},
                                )
                            )
                except OSError:
                    pass
            for sub in ("Downloads", "Desktop", "Documents", "AppData/Local/Temp"):
                target_dir = udir / sub
                if not target_dir.is_dir():
                    continue
                for p in target_dir.rglob("*"):
                    if scanned >= 150:
                        return
                    if not p.is_file() or p.suffix.lower() not in (".exe", ".dll", ".sys"):
                        continue
                    scanned += 1
                    sp = str(p)
                    sha = hash_file(sp)
                    pe = inspect_pe(sp, scan_strings=True)
                    r.evidences.append(
                        Evidence(
                            kind="artifact", source=f"OfflineSweep:{sub}", collector=self.name,
                            process_path=sp, hash_sha256=sha,
                            data={
                                "artifact": "staged_binary", "path": sp, "name": p.name,
                                "ext": p.suffix.lower(), "signed": None, "signature_status": "OfflineUnverified",
                                "publisher": "", "sha256": sha, "pe": pe,
                            },
                        )
                    )

    def _scan_hive_metadata(self, win: Path, r: CollectorResult) -> None:
        am_path = win / "appcompat" / "Programs" / "Amcache.hve"
        if am_path.is_file():
            try:
                for am in parse_amcache_entries(am_path.read_bytes(), max_entries=800):
                    r.evidences.append(
                        Evidence(
                            kind="artifact", source="OfflineAmcache", collector=self.name,
                            process_path=am["path"],
                            data={"artifact": "amcache", **am, "exists_on_disk": None},
                        )
                    )
            except OSError:
                pass

        sw_path = win / "System32" / "config" / "SOFTWARE"
        if sw_path.is_file():
            try:
                raw_sw = sw_path.read_bytes()
                cv = read_hive_values(raw_sw, r"Microsoft\Windows NT\CurrentVersion")
                if cv:
                    r.evidences.append(
                        Evidence(
                            kind="artifact", source="OfflineSOFTWARE", collector=self.name,
                            data={"artifact": "offline_os_info", "product": cv.get("ProductName", ""),
                                  "install_date": cv.get("InstallDate"), "owner": cv.get("RegisteredOwner", "")},
                        )
                    )
                for val, data in read_hive_values(raw_sw, r"Microsoft\Windows\CurrentVersion\Run").items():
                    r.evidences.append(
                        Evidence(
                            kind="registry", source="OfflineSOFTWARE:Run", collector=self.name,
                            process_path=expand_windows_path(str(data or "").strip().strip('"').split(" ")[0]),
                            data={"hive": "HKLM", "key": r"Software\Microsoft\Windows\CurrentVersion\Run",
                                  "value": val, "data": str(data), "category": "run_key"},
                        )
                    )
            except OSError:
                pass

        sys_path = win / "System32" / "config" / "SYSTEM"
        if sys_path.is_file():
            try:
                raw_sys = sys_path.read_bytes()
                ac = read_hive_values(raw_sys, r"ControlSet001\Control\Session Manager\AppCompatCache")
                if isinstance(ac.get("AppCompatCache"), bytes):
                    for item in parse_shimcache(ac["AppCompatCache"], max_entries=800):
                        r.evidences.append(
                            Evidence(
                                kind="artifact", source="OfflineShimCache", collector=self.name,
                                process_path=item["path"],
                                data={"artifact": "shimcache", **item, "exists_on_disk": None},
                            )
                        )
                for svc in iter_hive_subkeys(raw_sys, r"ControlSet001\Services"):
                    if svc.get("Type") in (1, 2):
                        img = expand_windows_path(str(svc.get("ImagePath") or ""))
                        if img and "\\system32\\drivers\\" not in img.lower():
                            r.evidences.append(
                                Evidence(
                                    kind="driver", source="OfflineServices", collector=self.name,
                                    process_path=img,
                                    data={"name": svc.get("_key", ""), "image_path": img,
                                          "state": "OFFLINE", "start": str(svc.get("Start", "")),
                                          "signed": None, "publisher": "", "signature_status": ""},
                                )
                            )
            except OSError:
                pass

        # Offline PCA, SetupAPI USB & SRUDB.dat
        pca_dic = win / "appcompat" / "pca" / "PcaAppLaunchDic.txt"
        if pca_dic.is_file():
            try:
                for row in parse_pca_app_launch(pca_dic.read_text(encoding="utf-8", errors="replace"))[-300:]:
                    r.evidences.append(
                        Evidence(kind="artifact", source="OfflinePCA", collector=self.name,
                                 process_path=row["path"], ts=row.get("ts") or 0.0, data=row)
                    )
            except OSError:
                pass
        pca_db = win / "appcompat" / "pca" / "PcaGeneralDb0.txt"
        if pca_db.is_file():
            try:
                for row in parse_pca_general_db(pca_db.read_bytes())[-200:]:
                    r.evidences.append(
                        Evidence(kind="artifact", source="OfflinePCA", collector=self.name,
                                 process_path=row["path"], ts=row.get("ts") or 0.0, data=row)
                    )
            except OSError:
                pass
        setupapi = win / "INF" / "setupapi.dev.log"
        if setupapi.is_file():
            try:
                for ev in parse_setupapi_usb(setupapi.read_text(encoding="utf-8", errors="replace")):
                    r.evidences.append(
                        Evidence(kind="artifact", source="OfflineSetupAPI", collector=self.name,
                                 ts=ev.get("ts") or 0.0, data=ev)
                    )
            except OSError:
                pass
        srum = win / "System32" / "sru" / "SRUDB.dat"
        if srum.is_file():
            try:
                for sp in parse_srum_strings(srum.read_bytes()[:12 * 1024 * 1024], limit=120):
                    r.evidences.append(
                        Evidence(kind="artifact", source="OfflineSRUM", collector=self.name,
                                 process_path=sp,
                                 data={"artifact": "srum", "path": sp, "executable": ntpath.basename(sp), "exists_on_disk": None})
                    )
            except OSError:
                pass

        for rel in (
            "appcompat/Programs/Amcache.hve",
            "System32/config/SYSTEM",
            "System32/config/SOFTWARE",
            "System32/config/SAM",
            "System32/sru/SRUDB.dat",
        ):
            p = win / rel
            if p.is_file():
                try:
                    st = p.stat()
                    r.evidences.append(
                        Evidence(
                            kind="artifact", source=f"OfflineHive:{p.name}", collector=self.name,
                            data={"artifact": "metadata_only", "label": p.name, "path": str(p),
                                  "size": st.st_size, "mtime": st.st_mtime},
                        )
                    )
                except OSError:
                    pass
