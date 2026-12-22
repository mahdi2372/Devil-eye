"""Deep Windows Forensic Collector (v0.6.0) — strictly READ-ONLY.

Covers hidden execution & anti-tamper artifacts beyond basic Prefetch/BAM:
* Windows 10/11 PCA (PcaAppLaunchDic.txt & PcaGeneralDb0.txt)
* SetupAPI USB plug-in timeline (C:\\Windows\\INF\\setupapi.dev.log)
* NTFS Alternate Data Streams (Zone.Identifier download URLs + hidden streams)
* NTFS $MFT $STANDARD_INFORMATION vs $FILE_NAME timestomping (via C++ helper)
* System Clock backdating / time-tamper jumps (Kernel-General Event ID 1)
* SRUM (SRUDB.dat) path strings when unlocked / offline
* Hardware macro suites (Logitech/Razer/Bloody/ReWASD) & MitM KeyAuth proxy/certs
"""

from __future__ import annotations

import ntpath
import os
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..core.models import CollectorResult, Evidence, TelemetryAvailability
from ..core.platform_info import is_windows
from ..native import inspect_file_ntfs, native_available
from .base import Collector, PipelineContext
from .forensic_parsers import format_iso
from .helpers import powershell_json, verify_signatures_batch

try:
    import winreg  # type: ignore
except ImportError:  # pragma: no cover
    winreg = None

WINDIR = os.environ.get("SystemRoot", r"C:\Windows")

SETUPAPI_START_RE = re.compile(r">>>\s+\[(Device Install[^\]]+)\]\s*\n(?:>>>\s+Section start\s+([^\r\n]+))?", re.I)
EXE_PATH_ASCII_RE = re.compile(rb"[A-Za-z]:\\(?:[A-Za-z0-9 _.\-\(\)\\]{3,200})\.(?:exe|dll|sys|ahk)", re.I)
EXE_PATH_UTF16_RE = re.compile(rb"(?:[A-Za-z]\x00:\x00\\\x00(?:[A-Za-z0-9 _.\-\(\)\\]\x00){3,200}\.\x00(?:e\x00x\x00e\x00|d\x00l\x00l\x00|s\x00y\x00s\x00|a\x00h\x00k\x00))", re.I)
MITM_CA_RE = re.compile(r"fiddler|mitmproxy|charles\s+proxy|portswigger|burp\s*suite|httpdebugger", re.I)
CHEAT_URL_RE = re.compile(r"discord(app)?\.com|cdn\.discordapp|mega\.nz|mediafire|anonfiles|gofile|t\.me|github|keyauth|panel|cheat|bypass|spoofer", re.I)


def _parse_iso_ts(val: str) -> Optional[float]:
    s = (val or "").strip()
    if not s:
        return None
    s = s.replace("Z", "+00:00")
    for fmt in (
        None,
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%d %H:%M:%S",
        "%Y/%m/%d %H:%M:%S.%f",
        "%Y/%m/%d %H:%M:%S",
        "%m/%d/%Y %H:%M:%S.%f",
        "%m/%d/%Y %H:%M:%S",
    ):
        try:
            if fmt is None:
                dt = datetime.fromisoformat(s)
            else:
                dt = datetime.strptime(s, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.timestamp()
        except ValueError:
            continue
    return None


def parse_pca_app_launch(text: str) -> List[Dict[str, Any]]:
    """Parse C:\\Windows\\appcompat\\pca\\PcaAppLaunchDic.txt lines."""
    rows: List[Dict[str, Any]] = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or "|" not in line:
            continue
        parts = [p.strip() for p in line.split("|") if p.strip()]
        if len(parts) < 2:
            continue
        path = parts[0]
        ts = _parse_iso_ts(parts[1]) or _parse_iso_ts(parts[-1])
        rows.append({
            "artifact": "pca",
            "source_file": "PcaAppLaunchDic.txt",
            "path": path,
            "executable": ntpath.basename(path),
            "ts": ts,
            "ts_iso": format_iso(ts) if ts else parts[1],
        })
    return rows


def parse_pca_general_db(raw: bytes) -> List[Dict[str, Any]]:
    """Parse PcaGeneralDb0.txt (UTF-16LE or UTF-8 pipe-delimited database)."""
    if not raw:
        return []
    text = ""
    if b"\x00" in raw[:64]:
        text = raw.decode("utf-16-le", "replace")
    else:
        text = raw.decode("utf-8", "replace")
    rows: List[Dict[str, Any]] = []
    for line in text.splitlines():
        if "|" not in line:
            continue
        cols = [c.strip() for c in line.split("|")]
        path = ""
        ts = None
        for c in cols:
            if re.match(r"^[A-Za-z]:\\", c):
                path = c
            elif re.match(r"^\d{4}[-/]\d{2}[-/]\d{2}", c):
                ts = ts or _parse_iso_ts(c)
        if path:
            rows.append({
                "artifact": "pca",
                "source_file": "PcaGeneralDb0.txt",
                "path": path,
                "executable": ntpath.basename(path),
                "ts": ts,
                "ts_iso": format_iso(ts) if ts else "",
            })
    return rows


def parse_setupapi_usb(text: str, limit: int = 80) -> List[Dict[str, Any]]:
    """Extract USB / USBSTOR plug-in timestamps from setupapi.dev.log."""
    events: List[Dict[str, Any]] = []
    for m in SETUPAPI_START_RE.finditer(text or ""):
        header = m.group(1) or ""
        if "usb" not in header.lower():
            continue
        start_str = (m.group(2) or "").strip()
        ts = _parse_iso_ts(start_str)
        dev_id = header.split(" - ", 1)[-1] if " - " in header else header
        events.append({
            "artifact": "setupapi_usb",
            "device": dev_id.strip(),
            "ts": ts,
            "ts_iso": format_iso(ts) if ts else start_str,
        })
    return events[-limit:]


def parse_zone_identifier(text: str) -> Dict[str, str]:
    """Parse NTFS Zone.Identifier stream fields."""
    out: Dict[str, str] = {}
    for line in (text or "").splitlines():
        line = line.strip()
        if "=" in line and not line.startswith("["):
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def parse_clock_jump(old_iso: str, new_iso: str) -> Optional[Dict[str, Any]]:
    """Return jump info if system time shifted > 10 min backward or > 60 min forward."""
    old_ts = _parse_iso_ts(old_iso)
    new_ts = _parse_iso_ts(new_iso)
    if old_ts is None or new_ts is None:
        return None
    delta = new_ts - old_ts
    if delta < -600.0 or delta > 3600.0:
        return {
            "old_iso": format_iso(old_ts),
            "new_iso": format_iso(new_ts),
            "old_ts": old_ts,
            "new_ts": new_ts,
            "delta_seconds": round(delta, 1),
            "direction": "backward" if delta < 0 else "forward",
        }
    return None


def parse_srum_strings(raw: bytes, limit: int = 120) -> List[str]:
    """Extract executable paths from unlocked/offline SRUDB.dat bytes."""
    if not raw:
        return []
    found: List[str] = []
    seen = set()
    for m in EXE_PATH_UTF16_RE.finditer(raw):
        p = m.group(0).decode("utf-16-le", "ignore").strip()
        low = p.lower()
        if low not in seen:
            seen.add(low)
            found.append(p)
            if len(found) >= limit:
                return found
    for m in EXE_PATH_ASCII_RE.finditer(raw):
        p = m.group(0).decode("ascii", "ignore").strip()
        low = p.lower()
        if low not in seen:
            seen.add(low)
            found.append(p)
            if len(found) >= limit:
                break
    return found


class DeepForensicsCollector(Collector):
    name = "deep_forensics"
    description = "PCA launch logs, SetupAPI USB history, Clock tamper, NTFS ADS/MFT timestomping, SRUM & MitM proxy"
    weight = 0.85
    sources = [
        "Windows PCA (PcaAppLaunchDic / PcaGeneralDb0)",
        "SetupAPI USB Device Log (setupapi.dev.log)",
        "Kernel-General Clock Tampering (Event ID 1)",
        "NTFS ADS / Zone.Identifier & MFT Timestomping",
        "SRUM (SRUDB.dat) & MitM/Proxy Inspection",
    ]

    def collect(self, ctx: PipelineContext) -> CollectorResult:
        r = self._result()
        if not is_windows():
            return r

        extra = ctx.shared.setdefault("extra_binary_paths", [])
        self._pca_logs(r, ctx, extra)
        self._setupapi_usb(r)
        self._clock_tamper(r)
        self._srum_probe(r, extra)
        self._ntfs_ads_and_mft(r, ctx)
        self._macro_profiles_and_mitm(r)
        r.metrics = {"records": len(r.evidences)}
        return r

    # ------------------------------------------------------------------
    def _pca_logs(self, r: CollectorResult, ctx: PipelineContext, extra: List[str]) -> None:
        pca_dir = Path(WINDIR) / "appcompat" / "pca"
        hits = 0
        dic = pca_dir / "PcaAppLaunchDic.txt"
        if dic.is_file():
            try:
                rows = parse_pca_app_launch(dic.read_text(encoding="utf-8", errors="replace"))
                for row in rows[-(250 if ctx.mode == "forensic" else 120):]:
                    row["exists_on_disk"] = Path(row["path"]).exists()
                    if row["exists_on_disk"]:
                        extra.append(row["path"])
                    r.evidences.append(
                        Evidence(
                            kind="artifact", source="PCA:AppLaunchDic", collector=self.name,
                            ts=row.get("ts") or time.time(), process_path=row["path"], data=row,
                        )
                    )
                    hits += 1
            except OSError:
                pass

        gdb = pca_dir / "PcaGeneralDb0.txt"
        if gdb.is_file():
            try:
                rows = parse_pca_general_db(gdb.read_bytes())
                for row in rows[-(200 if ctx.mode == "forensic" else 80):]:
                    row["exists_on_disk"] = Path(row["path"]).exists()
                    if row["exists_on_disk"]:
                        extra.append(row["path"])
                    r.evidences.append(
                        Evidence(
                            kind="artifact", source="PCA:GeneralDb0", collector=self.name,
                            ts=row.get("ts") or time.time(), process_path=row["path"], data=row,
                        )
                    )
                    hits += 1
            except OSError:
                pass
        r.availability.append(TelemetryAvailability("Windows PCA Logs", hits > 0, "" if hits > 0 else "PCA files empty or unavailable", 0.65, "forensics"))

    # ------------------------------------------------------------------
    def _setupapi_usb(self, r: CollectorResult) -> None:
        log_path = Path(WINDIR) / "INF" / "setupapi.dev.log"
        if not log_path.is_file():
            r.availability.append(TelemetryAvailability("SetupAPI USB Log", False, "setupapi.dev.log missing", 0.5, "forensics"))
            return
        try:
            text = log_path.read_text(encoding="utf-8", errors="replace")
            events = parse_setupapi_usb(text)
            for ev in events:
                r.evidences.append(
                    Evidence(
                        kind="artifact", source="SetupAPI:USB", collector=self.name,
                        ts=ev.get("ts") or time.time(), data=ev,
                    )
                )
            r.availability.append(TelemetryAvailability("SetupAPI USB Log", True, f"{len(events)} USB events", 0.6, "forensics"))
        except OSError as exc:
            r.availability.append(TelemetryAvailability("SetupAPI USB Log", False, str(exc), 0.5, "forensics"))

    # ------------------------------------------------------------------
    def _clock_tamper(self, r: CollectorResult) -> None:
        ps = (
            "Get-WinEvent -FilterHashtable @{LogName='System';"
            "ProviderName='Microsoft-Windows-Kernel-General';Id=1} -MaxEvents 30 -ErrorAction SilentlyContinue "
            "| ForEach-Object { $x=[xml]$_.ToXml(); "
            "$old=($x.Event.EventData.Data | Where-Object {$_.Name -eq 'OldTime'}).'#text'; "
            "$new=($x.Event.EventData.Data | Where-Object {$_.Name -eq 'NewTime'}).'#text'; "
            "[pscustomobject]@{old=$old;new=$new;ts=$_.TimeCreated.ToUniversalTime().ToString('o')} }"
        )
        rows = powershell_json(ps, timeout=20)
        if rows is None:
            r.availability.append(TelemetryAvailability("System Clock Audit (EID 1)", False, "Kernel-General query unavailable", 0.5, "telemetry"))
            return
        jumps = 0
        for row in rows:
            jump = parse_clock_jump(str(row.get("old") or ""), str(row.get("new") or ""))
            if jump:
                jumps += 1
                r.evidences.append(
                    Evidence(
                        kind="telemetry", source="Kernel-General:EID1", collector=self.name,
                        ts=jump.get("new_ts") or time.time(),
                        data={"component": "clock_tamper", **jump},
                    )
                )
        r.availability.append(TelemetryAvailability("System Clock Audit (EID 1)", True, f"{jumps} large clock shifts", 0.6, "telemetry"))

    # ------------------------------------------------------------------
    def _srum_probe(self, r: CollectorResult, extra: List[str]) -> None:
        srum = Path(WINDIR) / "System32" / "sru" / "SRUDB.dat"
        if not srum.is_file():
            r.availability.append(TelemetryAvailability("SRUM (SRUDB.dat)", False, "SRUDB.dat not present", 0.5, "forensics"))
            return
        try:
            with open(srum, "rb") as fh:
                raw = fh.read(8 * 1024 * 1024)
            paths = parse_srum_strings(raw, limit=80)
            for p in paths:
                exists = Path(p).exists()
                if exists:
                    extra.append(p)
                r.evidences.append(
                    Evidence(
                        kind="artifact", source="SRUM:SRUDB", collector=self.name,
                        process_path=p,
                        data={"artifact": "srum", "path": p, "executable": ntpath.basename(p), "exists_on_disk": exists},
                    )
                )
            r.availability.append(TelemetryAvailability("SRUM (SRUDB.dat)", True, f"{len(paths)} SRUM paths", 0.65, "forensics"))
        except OSError:
            r.availability.append(TelemetryAvailability("SRUM (SRUDB.dat)", False, "locked by active DPS service (readable in offline mode)", 0.5, "forensics"))

    # ------------------------------------------------------------------
    def _ntfs_ads_and_mft(self, r: CollectorResult, ctx: PipelineContext) -> None:
        cands: List[str] = []
        seen = set()
        for p in ctx.shared.get("extra_binary_paths") or []:
            if p and p.lower() not in seen and not p.lower().startswith(WINDIR.lower()):
                seen.add(p.lower())
                cands.append(p)
        for p in ctx.shared.get("processes") or []:
            pp = p.get("path") or ""
            if pp and pp.lower() not in seen and not pp.lower().startswith(WINDIR.lower()):
                seen.add(pp.lower())
                cands.append(pp)

        # Skip signed OS / Program Files binaries from noisy MFT build-vs-install skew
        sigs = ctx.shared.get("signatures") or {}
        need_sig = [p for p in cands[:25] if Path(p).is_file() and p.lower() not in sigs]
        extra_sigs, _failed_batches = verify_signatures_batch(need_sig) if need_sig else ({}, 0)

        checked = 0
        for p in cands[:25]:
            fp = Path(p)
            if not fp.is_file():
                continue
            checked += 1
            sig = sigs.get(p.lower()) or extra_sigs.get(p.lower()) or {}
            chain_valid = sig.get("chain_valid")
            # 1) Read Zone.Identifier directly on Windows NTFS
            zi_path = f"{p}:Zone.Identifier"
            try:
                if os.path.exists(zi_path):
                    with open(zi_path, "r", encoding="utf-8", errors="replace") as fh:
                        zdata = parse_zone_identifier(fh.read(4096))
                    host = zdata.get("HostUrl") or ""
                    ref = zdata.get("ReferrerUrl") or ""
                    if host or ref or zdata.get("ZoneId") in ("3", "4"):
                        r.evidences.append(
                            Evidence(
                                kind="artifact", source="NTFS:Zone.Identifier", collector=self.name,
                                process_path=p,
                                data={
                                    "artifact": "zone_identifier", "path": p,
                                    "executable": ntpath.basename(p),
                                    "zone_id": zdata.get("ZoneId") or "",
                                    "host_url": host, "referrer_url": ref,
                                    "cheat_host_url": bool(CHEAT_URL_RE.search(f"{host} {ref}")),
                                },
                            )
                        )
            except OSError:
                pass

            # 2) C++ NTFS ADS stream enumeration + MFT $SI vs $FN Timestomping
            if native_available():
                ntfs_info = inspect_file_ntfs(p)
                if ntfs_info:
                    streams = [
                        s for s in (ntfs_info.get("streams") or [])
                        if not s.lower().startswith(":zone.identifier")
                    ]
                    if streams:
                        r.evidences.append(
                            Evidence(
                                kind="telemetry", source="Native:NTFS_ADS", collector=self.name,
                                process_path=p,
                                data={"component": "ntfs_ads", "path": p, "streams": streams},
                            )
                        )
                    if ntfs_info.get("timestomped") and chain_valid is not True:
                        low_p = p.lower()
                        in_pf = "\\program files\\" in low_p or "\\program files (x86)\\" in low_p
                        if not (in_pf and chain_valid is not False):
                            r.evidences.append(
                                Evidence(
                                    kind="telemetry", source="Native:MFT_Timestomp", collector=self.name,
                                    process_path=p,
                                    data={
                                        "component": "ntfs_timestomp",
                                        "path": p,
                                        "signed": chain_valid,
                                        "publisher": sig.get("publisher") or "",
                                        **ntfs_info,
                                    },
                                )
                            )

        r.availability.append(TelemetryAvailability("NTFS ADS / MFT Inspect", checked > 0, f"{checked} user binaries inspected", 0.65, "forensics"))

    # ------------------------------------------------------------------
    def _macro_profiles_and_mitm(self, r: CollectorResult) -> None:
        # Check hardware macro software profile folders (Bloody / Logitech / Razer / ReWASD / Interception)
        local_app = os.environ.get("LOCALAPPDATA", "")
        roam_app = os.environ.get("APPDATA", "")
        macro_dirs = [
            ("Logitech G HUB", Path(local_app) / "LGHUB"),
            ("Razer Synapse", Path(local_app) / "Razer" / "Synapse3"),
            ("reWASD", Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "Disc-Soft" / "reWASD"),
            ("Bloody Macro", Path(roam_app) / "Bloody7"),
        ]
        for label, dpath in macro_dirs:
            if dpath.is_dir():
                r.evidences.append(
                    Evidence(
                        kind="artifact", source="MacroSuiteDir", collector=self.name,
                        process_path=str(dpath),
                        data={"artifact": "macro_suite_dir", "suite": label, "path": str(dpath)},
                    )
                )

        # Check Windows HTTP Proxy (used by KeyAuth emulators / Fiddler / mitmproxy)
        if winreg is not None:
            try:
                with winreg.OpenKey(
                    winreg.HKEY_CURRENT_USER,
                    r"Software\Microsoft\Windows\CurrentVersion\Internet Settings", 0, winreg.KEY_READ,
                ) as k:
                    enabled = int(winreg.QueryValueEx(k, "ProxyEnable")[0] or 0)
                    server = str(winreg.QueryValueEx(k, "ProxyServer")[0] or "")
                    if enabled and server:
                        r.evidences.append(
                            Evidence(
                                kind="telemetry", source="WinInet:Proxy", collector=self.name,
                                data={"component": "mitm_proxy", "proxy_server": server, "enabled": True},
                            )
                        )
            except OSError:
                pass

        # Check CurrentUser Trusted Root Certs for Fiddler / mitmproxy / Charles / Burp
        certs = powershell_json(
            "Get-ChildItem Cert:\\CurrentUser\\Root -ErrorAction SilentlyContinue | "
            "Select-Object Subject,Thumbprint,NotAfter",
            timeout=15,
        )
        if certs:
            for c in certs:
                subj = str(c.get("Subject") or "")
                if MITM_CA_RE.search(subj):
                    r.evidences.append(
                        Evidence(
                            kind="telemetry", source="CertStore:Root", collector=self.name,
                            data={"component": "mitm_cert", "subject": subj, "thumbprint": c.get("Thumbprint") or ""},
                        )
                    )
