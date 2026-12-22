"""A-to-Z Windows Forensic Timeline & History Collector (100% real host data).

Collects genuine host baseline & historical execution/deletion/device records
from PC Day 1 (OS InstallDate) through the present, strictly read-only:
* OS Baseline (InstallDate, LastBoot, Build, MachineGuid, BIOS, User Profiles)
* ShimCache / AppCompatCache (binary parser)
* MUICache (launched GUI executables)
* Installed Programs (HKLM/HKCU Uninstall with InstallDate)
* Explorer Traces (RunMRU, RecentDocs, ComDlg32, .lnk Recent shortcuts, PSReadLine)
* Recycle Bin ``$I*`` metadata (deleted files + exact deletion timestamps)
* USB Storage device history (USBSTOR + last-write timestamps)
* Firewall rules for non-OS executables
* Forensic-only deep sweep: Chromium executable/archive download history +
  multi-drive user-space EXE/DLL/SYS inspection
"""

from __future__ import annotations

import ntpath
import os
import shutil
import sqlite3
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

from ..core.models import CollectorResult, Evidence, TelemetryAvailability
from ..core.platform_info import hostname, is_elevated, is_windows, os_description, username
from .base import Collector, PipelineContext
from .forensic_parsers import (
    extract_utf16_paths,
    filetime_to_unix,
    format_iso,
    parse_lnk_target,
    parse_recycle_bin_i,
    parse_shimcache,
    webkit_to_unix,
)
from .helpers import (
    SYSTEM_SKIP_DIRS,
    collect_user_binaries,
    default_user_scan_roots,
    expand_windows_path,
    hash_file,
    powershell_json,
    ps_quote,
    verify_signatures_batch,
)
from .pe_inspect import inspect_pe

try:
    import winreg  # type: ignore
except ImportError:  # pragma: no cover
    winreg = None

SKIP_DIRS = SYSTEM_SKIP_DIRS
INTERESTING_EXTS = (".exe", ".dll", ".sys", ".msi", ".zip", ".rar", ".7z", ".bat", ".ps1")


def _parse_install_date(val) -> Optional[float]:
    if isinstance(val, (int, float)) and val > 946684800:
        return float(val)
    s = str(val or "").strip()
    if s.isdigit() and len(s) >= 8:
        # YYYYMMDD or Unix epoch string
        if len(s) == 8:
            try:
                dt = datetime.strptime(s, "%Y%m%d").replace(tzinfo=timezone.utc)
                return dt.timestamp()
            except ValueError:
                return None
        try:
            return float(s)
        except ValueError:
            return None
    return None


class ForensicTimelineCollector(Collector):
    name = "forensics"
    description = "OS Day-1 baseline + full Windows forensic history (ShimCache/MUI/RecycleBin/USB/Downloads)"
    weight = 0.9
    sources = [
        "OS Day-1 InstallDate & Hardware Baseline",
        "AppCompatCache (ShimCache)",
        "MUICache Execution History",
        "Installed Programs History",
        "Recycle Bin ($I Metadata)",
        "Explorer MRU / Recent / PSReadLine",
        "USB Storage History (USBSTOR)",
        "Windows Firewall Rules",
        "Browser Executable Download History",
    ]

    def collect(self, ctx: PipelineContext) -> CollectorResult:
        r = self._result()
        if not is_windows():
            return r
        forensic = ctx.mode == "forensic"
        self._system_baseline(r)
        self._shimcache(r, limit=2000 if forensic else 250)
        self._muicache(r, limit=500 if forensic else 150)
        self._installed_software(r)
        self._recycle_bin(r)
        self._explorer_traces(r, limit=300 if forensic else 100)
        self._usb_history(r)
        self._firewall_rules(r)
        self._browser_downloads(r)
        if forensic:
            self._deep_disk_sweep(r, ctx)
        r.metrics = {"forensic_records": len(r.evidences), "mode": ctx.mode}
        return r

    # ------------------------------------------------------------------
    def _system_baseline(self, r: CollectorResult) -> None:
        install_ts: Optional[float] = None
        product = ""
        build = ""
        display_ver = ""
        owner = ""
        machine_guid = ""
        if winreg is not None:
            try:
                with winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE,
                    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", 0, winreg.KEY_READ,
                ) as h:
                    for name, target in (
                        ("InstallDate", "install"), ("ProductName", "product"),
                        ("DisplayVersion", "disp"), ("CurrentBuildNumber", "build"),
                        ("RegisteredOwner", "owner"),
                    ):
                        try:
                            val, _ = winreg.QueryValueEx(h, name)
                            if target == "install":
                                install_ts = _parse_install_date(val)
                            elif target == "product":
                                product = str(val or "")
                            elif target == "disp":
                                display_ver = str(val or "")
                            elif target == "build":
                                build = str(val or "")
                            elif target == "owner":
                                owner = str(val or "")
                        except OSError:
                            pass
            except OSError:
                pass
            try:
                with winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE,
                    r"SOFTWARE\Microsoft\Cryptography", 0, winreg.KEY_READ,
                ) as h:
                    machine_guid = str(winreg.QueryValueEx(h, "MachineGuid")[0] or "")
            except OSError:
                pass

        bios_info = ""
        last_boot_iso = ""
        os_rows = powershell_json(
            "Get-CimInstance Win32_OperatingSystem | Select-Object Caption,"
            "@{n='InstallDateIso';e={if($_.InstallDate){$_.InstallDate.ToUniversalTime().ToString('o')}else{''}}},"
            "@{n='LastBootIso';e={if($_.LastBootUpTime){$_.LastBootUpTime.ToUniversalTime().ToString('o')}else{''}}},"
            "OSArchitecture",
            timeout=25,
        )
        if os_rows:
            o0 = os_rows[0]
            if not product:
                product = str(o0.get("Caption") or "")
            last_boot_iso = str(o0.get("LastBootIso") or "")
            if not install_ts and o0.get("InstallDateIso"):
                try:
                    install_ts = datetime.fromisoformat(
                        str(o0["InstallDateIso"]).replace("Z", "+00:00")
                    ).timestamp()
                except ValueError:
                    pass
        bios_rows = powershell_json(
            "Get-CimInstance Win32_BIOS | Select-Object Manufacturer,SMBIOSBIOSVersion",
            timeout=20,
        )
        if bios_rows:
            b0 = bios_rows[0]
            bios_info = f"{b0.get('Manufacturer', '')} ({b0.get('SMBIOSBIOSVersion', '')})".strip()

        profiles: List[Dict] = []
        users_dir = Path(os.environ.get("SystemDrive", "C:") + "\\Users")
        if users_dir.is_dir():
            try:
                for p in sorted(users_dir.iterdir()):
                    if p.is_dir() and p.name.lower() not in ("default", "default user", "all users", "public"):
                        try:
                            st = p.stat()
                            profiles.append({
                                "user": p.name,
                                "path": str(p),
                                "created_ts": st.st_ctime,
                                "created_iso": format_iso(st.st_ctime),
                            })
                        except OSError:
                            pass
            except OSError:
                pass

        days_since_install = round((time.time() - install_ts) / 86400.0, 1) if install_ts else None
        r.evidences.append(
            Evidence(
                kind="system",
                source="OS_Baseline",
                collector=self.name,
                data={
                    "hostname": hostname(),
                    "os": os_description(),
                    "product_name": product,
                    "display_version": display_ver,
                    "build": build,
                    "registered_owner": owner,
                    "user": username(),
                    "elevated": is_elevated(),
                    "machine_guid": machine_guid,
                    "bios": bios_info,
                    "install_ts": install_ts,
                    "install_iso": format_iso(install_ts),
                    "days_since_install": days_since_install,
                    "last_boot_iso": last_boot_iso,
                    "user_profiles": profiles,
                },
            )
        )

    # ------------------------------------------------------------------
    def _shimcache(self, r: CollectorResult, limit: int = 250) -> None:
        if winreg is None:
            return
        key = r"SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache"
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key, 0, winreg.KEY_READ) as h:
                raw, _tp = winreg.QueryValueEx(h, "AppCompatCache")
        except OSError:
            r.availability.append(
                TelemetryAvailability("ShimCache", False, "AppCompatCache unreadable", 0.7, "forensics")
            )
            return
        if not isinstance(raw, bytes):
            return
        parsed = parse_shimcache(raw, max_entries=limit)
        for item in parsed:
            p = item["path"]
            low = p.lower()
            exists = Path(p).exists() if (":" in p and not low.startswith("c:\\windows\\")) else None
            r.evidences.append(
                Evidence(
                    kind="artifact",
                    source="ShimCache",
                    collector=self.name,
                    process_path=p,
                    data={
                        "artifact": "shimcache",
                        "path": p,
                        "executable": item["executable"],
                        "last_modified_ts": item.get("last_modified_ts"),
                        "last_modified_iso": item.get("last_modified_iso") or "",
                        "exists_on_disk": exists,
                    },
                )
            )
        r.availability.append(
            TelemetryAvailability("ShimCache", True, f"{len(parsed)} entries parsed", 0.7, "forensics")
        )

    # ------------------------------------------------------------------
    def _muicache(self, r: CollectorResult, limit: int = 150) -> None:
        if winreg is None:
            return
        key = r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache"
        try:
            h = winreg.OpenKey(winreg.HKEY_CURRENT_USER, key, 0, winreg.KEY_READ)
        except OSError:
            return
        count = 0
        try:
            i = 0
            while count < limit:
                try:
                    val, data, _tp = winreg.EnumValue(h, i)
                except OSError:
                    break
                i += 1
                if not isinstance(val, str) or ":" not in val:
                    continue
                path = expand_windows_path(val.split(".FriendlyAppName", 1)[0].split(".ApplicationCompany", 1)[0])
                if not path.lower().endswith(".exe"):
                    continue
                exists = Path(path).exists() if not path.lower().startswith("c:\\windows\\") else None
                count += 1
                r.evidences.append(
                    Evidence(
                        kind="artifact",
                        source="MUICache",
                        collector=self.name,
                        process_path=path,
                        data={
                            "artifact": "muicache",
                            "path": path,
                            "executable": ntpath.basename(path),
                            "label": str(data or "")[:200],
                            "exists_on_disk": exists,
                        },
                    )
                )
        finally:
            winreg.CloseKey(h)

    # ------------------------------------------------------------------
    def _installed_software(self, r: CollectorResult) -> None:
        if winreg is None:
            return
        roots = [
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
        ]
        seen = set()
        for hive, base in roots:
            try:
                h = winreg.OpenKey(hive, base, 0, winreg.KEY_READ)
            except OSError:
                continue
            try:
                i = 0
                while True:
                    try:
                        sub = winreg.EnumKey(h, i)
                    except OSError:
                        break
                    i += 1
                    try:
                        with winreg.OpenKey(h, sub, 0, winreg.KEY_READ) as sh:
                            vals = {}
                            for field in ("DisplayName", "DisplayVersion", "Publisher", "InstallDate", "InstallLocation"):
                                try:
                                    vals[field] = str(winreg.QueryValueEx(sh, field)[0] or "")
                                except OSError:
                                    vals[field] = ""
                            name = vals["DisplayName"].strip()
                            if not name or name.lower() in seen:
                                continue
                            seen.add(name.lower())
                            ts = _parse_install_date(vals["InstallDate"])
                            r.evidences.append(
                                Evidence(
                                    kind="artifact",
                                    source="InstalledSoftware",
                                    collector=self.name,
                                    process_path=vals["InstallLocation"],
                                    data={
                                        "artifact": "installed_app",
                                        "name": name,
                                        "version": vals["DisplayVersion"],
                                        "publisher": vals["Publisher"],
                                        "install_date": vals["InstallDate"],
                                        "install_ts": ts,
                                        "install_iso": format_iso(ts),
                                        "location": vals["InstallLocation"],
                                    },
                                )
                            )
                    except OSError:
                        continue
            finally:
                winreg.CloseKey(h)

    # ------------------------------------------------------------------
    def _recycle_bin(self, r: CollectorResult) -> None:
        count = 0
        for letter in "CDEFGHIJKLMNOPQRSTUVWXYZ":
            rb = Path(f"{letter}:\\$Recycle.Bin")
            if not rb.is_dir():
                continue
            try:
                for sid_dir in rb.iterdir():
                    if not sid_dir.is_dir():
                        continue
                    try:
                        for item in sid_dir.iterdir():
                            if not item.name.startswith("$I") or not item.is_file():
                                continue
                            parsed = parse_recycle_bin_i(item.read_bytes())
                            if not parsed:
                                continue
                            count += 1
                            r.evidences.append(
                                Evidence(
                                    kind="artifact",
                                    source="RecycleBin",
                                    collector=self.name,
                                    process_path=parsed["original_path"],
                                    data={
                                        "artifact": "recycle_bin",
                                        "path": parsed["original_path"],
                                        "executable": parsed["executable"],
                                        "size": parsed["size"],
                                        "deleted_ts": parsed["deleted_ts"],
                                        "deleted_iso": parsed["deleted_iso"],
                                        "exists_on_disk": False,
                                    },
                                )
                            )
                    except OSError:
                        continue
            except OSError:
                continue
        r.availability.append(
            TelemetryAvailability("Recycle Bin ($I metadata)", True, f"{count} deleted items", 0.5, "forensics")
        )

    # ------------------------------------------------------------------
    def _explorer_traces(self, r: CollectorResult, limit: int = 100) -> None:
        if winreg is not None:
            # 1) RunMRU
            try:
                with winreg.OpenKey(
                    winreg.HKEY_CURRENT_USER,
                    r"Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU", 0, winreg.KEY_READ,
                ) as h:
                    i = 0
                    while True:
                        try:
                            val, data, _ = winreg.EnumValue(h, i)
                        except OSError:
                            break
                        i += 1
                        if val == "MRUList":
                            continue
                        cmd = str(data or "").rstrip("\\1").strip()
                        if cmd:
                            r.evidences.append(
                                Evidence(
                                    kind="artifact", source="RunMRU", collector=self.name,
                                    process_path=cmd.split(" ")[0],
                                    data={"artifact": "run_mru", "command": cmd, "executable": cmd.split(" ")[0]},
                                )
                            )
            except OSError:
                pass
            # 2) ComDlg32 OpenSavePidlMRU & LastVisitedPidlMRU
            for sub in ("OpenSavePidlMRU", "LastVisitedPidlMRU"):
                base = rf"Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\{sub}"
                try:
                    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, base, 0, winreg.KEY_READ) as h:
                        i = 0
                        seen = set()
                        while len(seen) < limit:
                            try:
                                ext = winreg.EnumKey(h, i)
                            except OSError:
                                break
                            i += 1
                            try:
                                with winreg.OpenKey(h, ext, 0, winreg.KEY_READ) as eh:
                                    j = 0
                                    while True:
                                        try:
                                            _v, raw, _t = winreg.EnumValue(eh, j)
                                        except OSError:
                                            break
                                        j += 1
                                        if not isinstance(raw, bytes):
                                            continue
                                        for p in extract_utf16_paths(raw):
                                            low = p.lower()
                                            if low in seen or not low.endswith(INTERESTING_EXTS):
                                                continue
                                            seen.add(low)
                                            r.evidences.append(
                                                Evidence(
                                                    kind="artifact", source=sub, collector=self.name,
                                                    process_path=p,
                                                    data={
                                                        "artifact": "comdlg_mru",
                                                        "subsource": sub,
                                                        "path": p,
                                                        "executable": ntpath.basename(p),
                                                        "exists_on_disk": Path(p).exists(),
                                                    },
                                                )
                                            )
                            except OSError:
                                continue
                except OSError:
                    pass

        # 3) Recent .lnk shortcuts
        appdata = os.environ.get("APPDATA")
        if appdata:
            rec_dir = Path(appdata) / "Microsoft" / "Windows" / "Recent"
            if rec_dir.is_dir():
                try:
                    links = sorted(rec_dir.glob("*.lnk"), key=lambda p: p.stat().st_mtime, reverse=True)
                    for lnk in links[:limit]:
                        try:
                            target = parse_lnk_target(lnk.read_bytes())
                        except OSError:
                            continue
                        if not target or not target.lower().endswith(INTERESTING_EXTS):
                            continue
                        st = lnk.stat()
                        r.evidences.append(
                            Evidence(
                                kind="artifact", source="RecentShortcut", collector=self.name,
                                process_path=target,
                                data={
                                    "artifact": "recent_lnk",
                                    "path": target,
                                    "executable": ntpath.basename(target),
                                    "ts": st.st_mtime,
                                    "ts_iso": format_iso(st.st_mtime),
                                    "exists_on_disk": Path(target).exists(),
                                },
                            )
                        )
                except OSError:
                    pass

            # 4) PowerShell ConsoleHost_history.txt
            ps_hist = Path(appdata) / "Microsoft" / "Windows" / "PowerShell" / "PSReadLine" / "ConsoleHost_history.txt"
            if ps_hist.is_file():
                try:
                    lines = ps_hist.read_text(encoding="utf-8", errors="ignore").splitlines()[-200:]
                    for line in lines:
                        s = line.strip()
                        if s:
                            r.evidences.append(
                                Evidence(
                                    kind="artifact", source="PSReadLineHistory", collector=self.name,
                                    data={"artifact": "ps_history", "command": s[:400]},
                                )
                            )
                except OSError:
                    pass

    # ------------------------------------------------------------------
    def _usb_history(self, r: CollectorResult) -> None:
        if winreg is None:
            return
        base = r"SYSTEM\CurrentControlSet\Enum\USBSTOR"
        try:
            h = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base, 0, winreg.KEY_READ)
        except OSError:
            return
        try:
            i = 0
            while True:
                try:
                    dev_cls = winreg.EnumKey(h, i)
                except OSError:
                    break
                i += 1
                try:
                    with winreg.OpenKey(h, dev_cls, 0, winreg.KEY_READ) as dh:
                        j = 0
                        while True:
                            try:
                                serial = winreg.EnumKey(dh, j)
                            except OSError:
                                break
                            j += 1
                            try:
                                with winreg.OpenKey(dh, serial, 0, winreg.KEY_READ) as sh:
                                    _nsub, _nval, mod_ft = winreg.QueryInfoKey(sh)
                                    ts = filetime_to_unix(mod_ft)
                                    friendly = ""
                                    try:
                                        friendly = str(winreg.QueryValueEx(sh, "FriendlyName")[0] or "")
                                    except OSError:
                                        friendly = dev_cls
                                    r.evidences.append(
                                        Evidence(
                                            kind="artifact", source="USBSTOR", collector=self.name,
                                            data={
                                                "artifact": "usb_device",
                                                "device": friendly,
                                                "serial": serial,
                                                "last_seen_ts": ts,
                                                "last_seen_iso": format_iso(ts),
                                            },
                                        )
                                    )
                            except OSError:
                                continue
                except OSError:
                    continue
        finally:
            winreg.CloseKey(h)

    # ------------------------------------------------------------------
    def _firewall_rules(self, r: CollectorResult) -> None:
        if winreg is None:
            return
        key = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules"
        try:
            h = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key, 0, winreg.KEY_READ)
        except OSError:
            return
        try:
            i = 0
            seen = set()
            while len(seen) < 200:
                try:
                    _val, data, _ = winreg.EnumValue(h, i)
                except OSError:
                    break
                i += 1
                s = str(data or "")
                if "App=" not in s:
                    continue
                parts = dict(p.split("=", 1) for p in s.split("|") if "=" in p)
                app = expand_windows_path(parts.get("App", ""))
                if not app or app.lower().startswith("c:\\windows\\") or app.lower() in seen:
                    continue
                seen.add(app.lower())
                r.evidences.append(
                    Evidence(
                        kind="artifact", source="FirewallRules", collector=self.name,
                        process_path=app,
                        data={
                            "artifact": "firewall_rule",
                            "path": app,
                            "executable": ntpath.basename(app),
                            "name": parts.get("Name", ""),
                            "action": parts.get("Action", ""),
                            "dir": parts.get("Dir", ""),
                            "exists_on_disk": Path(app).exists(),
                        },
                    )
                )
        finally:
            winreg.CloseKey(h)

    # ------------------------------------------------------------------
    def _browser_downloads(self, r: CollectorResult) -> None:
        """Read-only snapshot of Chromium & Firefox executable/archive download rows."""
        local = os.environ.get("LOCALAPPDATA")
        roam = os.environ.get("APPDATA")
        db_candidates = []
        if local:
            for browser, ud_dir in (
                ("Edge", Path(local) / "Microsoft" / "Edge" / "User Data"),
                ("Chrome", Path(local) / "Google" / "Chrome" / "User Data"),
                ("Brave", Path(local) / "BraveSoftware" / "Brave-Browser" / "User Data"),
                ("Vivaldi", Path(local) / "Vivaldi" / "User Data"),
            ):
                if ud_dir.is_dir():
                    for prof in ("Default", "Profile 1", "Profile 2", "Profile 3"):
                        cand = ud_dir / prof / "History"
                        if cand.is_file():
                            db_candidates.append((f"{browser}:{prof}", "chromium", cand))
        if roam:
            for browser, op_dir in (
                ("Opera GX", Path(roam) / "Opera Software" / "Opera GX Stable"),
                ("Opera", Path(roam) / "Opera Software" / "Opera Stable"),
            ):
                cand = op_dir / "History"
                if cand.is_file():
                    db_candidates.append((browser, "chromium", cand))
            ff_root = Path(roam) / "Mozilla" / "Firefox" / "Profiles"
            if ff_root.is_dir():
                try:
                    for pdir in ff_root.iterdir():
                        cand = pdir / "places.sqlite"
                        if cand.is_file():
                            db_candidates.append((f"Firefox:{pdir.name[:16]}", "firefox", cand))
                except OSError:
                    pass

        for browser, kind, db_path in db_candidates:
            try:
                with tempfile.TemporaryDirectory(prefix="de_hist_") as tdir:
                    dst = Path(tdir) / db_path.name
                    shutil.copy2(db_path, dst)
                    for ext in ("-wal", "-shm"):
                        comp = Path(str(db_path) + ext)
                        if comp.is_file():
                            try:
                                shutil.copy2(comp, Path(str(dst) + ext))
                            except OSError:
                                pass
                    conn = sqlite3.connect(str(dst))
                    try:
                        if kind == "chromium":
                            rows = conn.execute(
                                "SELECT d.target_path, d.total_bytes, d.start_time, u.url "
                                "FROM downloads d LEFT JOIN downloads_url_chains u ON d.id = u.id "
                                "ORDER BY d.start_time DESC LIMIT 400"
                            ).fetchall()
                            for tpath, tbytes, stime, url in rows:
                                tstr = str(tpath or "")
                                if not tstr.lower().endswith(INTERESTING_EXTS):
                                    continue
                                ts = webkit_to_unix(int(stime or 0))
                                r.evidences.append(
                                    Evidence(
                                        kind="artifact", source=f"BrowserDownload:{browser}", collector=self.name,
                                        process_path=tstr,
                                        data={
                                            "artifact": "browser_download",
                                            "browser": browser,
                                            "path": tstr,
                                            "executable": ntpath.basename(tstr),
                                            "url": str(url or "")[:300],
                                            "size": int(tbytes or 0),
                                            "ts": ts,
                                            "ts_iso": format_iso(ts),
                                            "exists_on_disk": Path(tstr).exists(),
                                        },
                                    )
                                )
                        else:
                            rows = conn.execute(
                                "SELECT a.content, p.url, a.dateAdded FROM moz_annos a "
                                "JOIN moz_places p ON a.place_id = p.id "
                                "ORDER BY a.dateAdded DESC LIMIT 300"
                            ).fetchall()
                            for content, url, d_us in rows:
                                tstr = str(content or "")
                                if tstr.startswith("file:///"):
                                    tstr = tstr[8:].replace("/", "\\")
                                if not tstr.lower().endswith(INTERESTING_EXTS):
                                    continue
                                ts = float(d_us or 0) / 1_000_000.0 if d_us else 0.0
                                r.evidences.append(
                                    Evidence(
                                        kind="artifact", source=f"BrowserDownload:{browser}", collector=self.name,
                                        process_path=tstr,
                                        data={
                                            "artifact": "browser_download",
                                            "browser": browser,
                                            "path": tstr,
                                            "executable": ntpath.basename(tstr),
                                            "url": str(url or "")[:300],
                                            "size": 0,
                                            "ts": ts,
                                            "ts_iso": format_iso(ts),
                                            "exists_on_disk": Path(tstr).exists(),
                                        },
                                    )
                                )
                    finally:
                        conn.close()
            except (OSError, sqlite3.Error):
                continue

    # ------------------------------------------------------------------
    def _deep_disk_sweep(self, r: CollectorResult, ctx: PipelineContext) -> None:
        """Bounded multi-drive user-space scan for 3rd-party EXEs/DLLs/SYS."""
        roots = default_user_scan_roots(
            include_drives=True, user_depth=4, appdata_depth=3, drive_depth=4
        )
        found = collect_user_binaries(
            roots=roots,
            exts=(".exe", ".dll", ".sys"),
            per_root_cap=50,
            total_cap=320,
        )
        sigs = ctx.shared.get("signatures") or {}
        staged_seen = ctx.shared.get("staged_binary_paths") or set()
        already_seen = set(staged_seen)
        unique_paths: List[Path] = []
        need_sig: List[str] = []
        for p in found:
            sp = str(p)
            low = sp.lower()
            if low in already_seen:
                continue
            already_seen.add(low)
            unique_paths.append(p)
            if low not in sigs:
                need_sig.append(sp)

        extra_sigs, _failed_batches = verify_signatures_batch(need_sig) if need_sig else ({}, 0)
        do_pe = bool(ctx.policy.get("pe_inspection", True))
        for p in unique_paths:
            sp = str(p)
            low = sp.lower()
            sig = sigs.get(low) or extra_sigs.get(low) or {}
            chain_valid = sig.get("chain_valid")
            if chain_valid is True:
                continue  # skip legitimately signed vendor installers/apps in disk sweep
            pe_info = sig.get("pe") or (inspect_pe(sp, scan_strings=True) if do_pe else {})
            sha = sig.get("sha256") or ""
            if not sha:
                try:
                    if p.stat().st_size <= 25 * 1024 * 1024:
                        sha = hash_file(sp)
                except OSError:
                    sha = ""
            r.evidences.append(
                Evidence(
                    kind="artifact",
                    source=f"DeepDiskSweep:{p.parent.name}",
                    collector=self.name,
                    process_path=sp,
                    hash_sha256=sha,
                    data={
                        "artifact": "staged_binary",
                        "path": sp,
                        "name": p.name,
                        "ext": p.suffix.lower(),
                        "signed": chain_valid,
                        "signature_status": sig.get("status") or "",
                        "publisher": sig.get("publisher") or "",
                        "sha256": sha,
                        "pe": pe_info,
                    },
                )
            )
