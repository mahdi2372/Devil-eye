"""Forensic artifact collector (offline & post-execution friendly).

Captures read-only execution traces even if a Free Fire panel / 3rd-party tool
was closed or deleted before the scan:
* **Prefetch** (``C:\\Windows\\Prefetch/*.pf``), including Windows 10/11
  ``MAM\\x04`` Xpress-Huffman decompression via ``ntdll.RtlDecompressBufferEx``.
* **BAM / DAM** (Background Activity Moderator registry paths + last-run times).
* **UserAssist** (ROT13-decoded GUI execution history under HKCU).
* **Staging binary sweep** (recent `.exe`/`.dll` files sitting in Temp,
  Downloads, Desktop, Public, or PyInstaller `_MEI*` dirs with SHA-256 + static
  PE inspection).
* **Hosts file entries** (non-default mappings).
* **Metadata-only hives** (Amcache.hve, SRUDB.dat, etc.).
"""

from __future__ import annotations

import codecs
import ctypes
import glob
import ntpath
import os
import struct
from pathlib import Path
from typing import Dict, List

from ..core.models import CollectorResult, Evidence, TelemetryAvailability
from ..core.platform_info import is_windows
from .base import Collector, PipelineContext
from .forensic_parsers import filetime_to_unix, format_iso
from .helpers import expand_windows_path, hash_file, is_self_meipass, powershell_json, ps_quote
from .pe_inspect import inspect_pe
from .regf_parser import parse_amcache_entries

WINDIR = os.environ.get("SystemRoot", r"C:\Windows")

METADATA_TARGETS = [
    ("Amcache.hve", r"appcompat\Programs\Amcache.hve"),
    ("RecentFileCache.bcf", r"appcompat\Programs\RecentFileCache.bcf"),
    ("SYSTEM hive", r"System32\config\SYSTEM"),
    ("SOFTWARE hive", r"System32\config\SOFTWARE"),
    ("SAM hive", r"System32\config\SAM"),
    ("SECURITY hive", r"System32\config\SECURITY"),
    ("SRUDB.dat", r"System32\sru\SRUDB.dat"),
    ("ActivitiesCache.db", r"Users\*\AppData\Local\ConnectedDevicesPlatform\*\ActivitiesCache.db"),
    ("Windows.edb", r"ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.edb"),
]

try:
    import winreg  # type: ignore
except ImportError:  # pragma: no cover
    winreg = None


def _decompress_mam(raw: bytes) -> bytes | None:
    """Decompress Windows 10/11 ``MAM\\x04`` Prefetch payload via ntdll."""
    if len(raw) < 12 or raw[:4] != b"MAM\x04":
        return None
    uncompressed_size = struct.unpack_from("<I", raw, 4)[0]
    if uncompressed_size == 0 or uncompressed_size > 16 * 1024 * 1024:
        return None
    try:
        ntdll = ctypes.windll.ntdll  # type: ignore[attr-defined]
    except AttributeError:
        return None
    # COMPRESSION_FORMAT_XPRESS_HUFF = 4
    fmt = 4
    ws_buf_size = ctypes.c_uint32(0)
    ws_frag_size = ctypes.c_uint32(0)
    status = ntdll.RtlGetCompressionWorkSpaceSize(
        ctypes.c_uint16(fmt), ctypes.byref(ws_buf_size), ctypes.byref(ws_frag_size)
    )
    if status != 0:
        return None
    workspace = (ctypes.c_ubyte * max(1, ws_buf_size.value))()
    src = raw[8:]
    src_buf = (ctypes.c_ubyte * len(src)).from_buffer_copy(src)
    dst_buf = (ctypes.c_ubyte * uncompressed_size)()
    final_size = ctypes.c_uint32(0)
    status = ntdll.RtlDecompressBufferEx(
        ctypes.c_uint16(fmt),
        dst_buf, uncompressed_size,
        src_buf, len(src),
        ctypes.byref(final_size),
        workspace,
    )
    if status != 0:
        return None
    return bytes(dst_buf[:final_size.value])


class ArtifactCollector(Collector):
    name = "artifacts"
    description = "Prefetch, BAM, UserAssist, staged binary sweep, hosts & hives"
    weight = 0.8
    sources = [
        "Prefetch (C:\\Windows\\Prefetch)",
        "BAM / DAM Execution History",
        "UserAssist Execution History",
        "Staging Directory Binary Sweep",
        "Hosts File",
        "Amcache.hve",
        "RecentFileCache.bcf",
        "Registry hives (SYSTEM/SOFTWARE/SAM/SECURITY)",
        "SRUM / SRUDB.dat",
        "ActivitiesCache.db",
        "Windows Search index (Windows.edb)",
    ]

    def collect(self, ctx: PipelineContext) -> CollectorResult:
        r = self._result()
        if not is_windows():
            return r
        forensic = ctx.mode == "forensic"
        self._prefetch(r, limit=0 if forensic else 300)
        self._bam_dam(r)
        self._userassist(r)
        self._staged_binaries(r, ctx, limit=250 if forensic else 80)
        self._hosts(r)
        self._metadata_targets(r)
        r.metrics = {"artifacts": len(r.evidences)}
        return r

    # ------------------------------------------------------------------
    def _prefetch(self, r: CollectorResult, limit: int = 300) -> None:
        pf_dir = Path(WINDIR) / "Prefetch"
        if not pf_dir.is_dir():
            r.availability.append(
                TelemetryAvailability("Prefetch", False, "Prefetch directory missing or unreadable", self.weight, "artifacts")
            )
            return
        count = 0
        try:
            entries = sorted(pf_dir.glob("*.pf"), key=lambda p: p.stat().st_mtime, reverse=True)
        except OSError:
            r.availability.append(TelemetryAvailability("Prefetch", False, "access denied", self.weight, "artifacts"))
            return
        selected = entries if limit <= 0 else entries[:limit]
        for entry in selected:
            parsed = self._parse_prefetch(entry)
            if parsed is None:
                continue
            try:
                st = entry.stat()
                parsed.setdefault("created_ts", st.st_ctime)
                parsed.setdefault("created_iso", format_iso(st.st_ctime))
            except OSError:
                pass
            count += 1
            r.evidences.append(
                Evidence(
                    kind="artifact", source=f"Prefetch:{entry.name}", collector=self.name,
                    data={"artifact": "prefetch", **parsed},
                    process_path=parsed.get("executable") or "",
                )
            )
        r.availability.append(
            TelemetryAvailability("Prefetch", True, f"{count} entries parsed", self.weight, "artifacts")
        )

    @staticmethod
    def _parse_prefetch(path: Path) -> Dict | None:
        """Parse uncompressed (SCCA) and Windows 10/11 MAM\\x04 Prefetch files."""
        try:
            raw = path.read_bytes()
        except OSError:
            return None
        data = raw
        if raw[:4] == b"MAM\x04":
            decompressed = _decompress_mam(raw)
            if decompressed is not None:
                data = decompressed
            else:
                # Fallback: filename format <EXENAME>-<8HEX>.pf
                stem = path.stem.rsplit("-", 1)[0]
                return {
                    "executable": stem,
                    "run_count": 1,
                    "version": 30,
                    "file": str(path),
                    "compressed": True,
                }
        if len(data) < 84 or data[4:8] != b"SCCA":
            return None
        try:
            version = struct.unpack_from("<I", data, 0)[0]
            name = data[16:76].decode("utf-16le", "replace").split("\x00", 1)[0].strip()
            if not name:
                name = path.stem.rsplit("-", 1)[0]
            run_count = 0
            last_run = 0
            if version == 17 and len(data) >= 148:
                last_run = struct.unpack_from("<Q", data, 120)[0]
                run_count = struct.unpack_from("<I", data, 144)[0]
            elif version == 23 and len(data) >= 156:
                last_run = struct.unpack_from("<Q", data, 128)[0]
                run_count = struct.unpack_from("<I", data, 152)[0]
            elif version in (26, 30) and len(data) >= 212:
                last_run = struct.unpack_from("<Q", data, 128)[0]
                # Win10 1903+ shifted run_count to 0xC8; older uses 0xD0
                rc_d0 = struct.unpack_from("<I", data, 208)[0]
                rc_c8 = struct.unpack_from("<I", data, 200)[0]
                run_count = rc_c8 if (version == 30 and rc_c8 and rc_d0 == 0) else rc_d0
            last_ts = filetime_to_unix(last_run)
            return {
                "executable": name,
                "run_count": run_count,
                "version": version,
                "last_run_filetime": last_run,
                "last_run_ts": last_ts,
                "last_run_iso": format_iso(last_ts),
                "file": str(path),
            }
        except (struct.error, UnicodeDecodeError):
            return None

    # ------------------------------------------------------------------
    def _bam_dam(self, r: CollectorResult) -> None:
        if winreg is None:
            return
        roots = (
            ("bam", r"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings"),
            ("dam", r"SYSTEM\CurrentControlSet\Services\dam\State\UserSettings"),
        )
        found = 0
        for label, base_key in roots:
            try:
                h = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base_key, 0, winreg.KEY_READ)
            except OSError:
                continue
            try:
                i = 0
                while True:
                    try:
                        sid = winreg.EnumKey(h, i)
                    except OSError:
                        break
                    i += 1
                    try:
                        sh = winreg.OpenKey(h, sid, 0, winreg.KEY_READ)
                    except OSError:
                        continue
                    try:
                        j = 0
                        while True:
                            try:
                                val, raw, _tp = winreg.EnumValue(sh, j)
                            except OSError:
                                break
                            j += 1
                            if not isinstance(val, str) or "\\" not in val:
                                continue
                            norm_path = self._device_path_to_dos(val)
                            exists = Path(norm_path).exists() if ":" in norm_path else None
                            last_ft = struct.unpack_from("<Q", raw, 0)[0] if isinstance(raw, bytes) and len(raw) >= 8 else 0
                            last_ts = filetime_to_unix(last_ft)
                            found += 1
                            r.evidences.append(
                                Evidence(
                                    kind="artifact",
                                    source=f"{label.upper()}:{sid}",
                                    collector=self.name,
                                    process_path=norm_path,
                                    data={
                                        "artifact": "bam",
                                        "subsource": label,
                                        "path": norm_path,
                                        "raw_path": val,
                                        "executable": ntpath.basename(norm_path),
                                        "last_run_filetime": last_ft,
                                        "last_run_ts": last_ts,
                                        "last_run_iso": format_iso(last_ts),
                                        "exists_on_disk": exists,
                                    },
                                )
                            )
                    finally:
                        winreg.CloseKey(sh)
            finally:
                winreg.CloseKey(h)
        r.availability.append(
            TelemetryAvailability("BAM/DAM execution history", found > 0, "" if found else "unreadable or empty", 0.7, "artifacts")
        )

    @staticmethod
    def _device_path_to_dos(val: str) -> str:
        # e.g. \Device\HarddiskVolume3\Users\Player\Downloads\panel.exe
        m = val
        if m.lower().startswith("\\device\\harddiskvolume"):
            parts = m.split("\\", 3)
            if len(parts) == 4:
                rel = parts[3]
                # Probe existing drive letters A..Z read-only
                for letter in "CDEFGHIJKLMNOPQRSTUVWXYZ":
                    cand = f"{letter}:\\{rel}"
                    if Path(cand).exists():
                        return cand
                return "C:\\" + rel
        return expand_windows_path(val)

    # ------------------------------------------------------------------
    def _userassist(self, r: CollectorResult) -> None:
        if winreg is None:
            return
        ua_root = r"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist"
        try:
            h = winreg.OpenKey(winreg.HKEY_CURRENT_USER, ua_root, 0, winreg.KEY_READ)
        except OSError:
            return
        found = 0
        try:
            i = 0
            while True:
                try:
                    guid = winreg.EnumKey(h, i)
                except OSError:
                    break
                i += 1
                try:
                    ch = winreg.OpenKey(h, f"{guid}\\Count", 0, winreg.KEY_READ)
                except OSError:
                    continue
                try:
                    j = 0
                    while True:
                        try:
                            val, raw, _tp = winreg.EnumValue(ch, j)
                        except OSError:
                            break
                        j += 1
                        decoded = codecs.decode(val, "rot_13")
                        if not decoded.lower().endswith(".exe"):
                            continue
                        path = expand_windows_path(decoded)
                        exists = Path(path).exists() if (":" in path and not path.startswith("{")) else None
                        run_count = struct.unpack_from("<I", raw, 4)[0] if isinstance(raw, bytes) and len(raw) >= 8 else 0
                        last_ft = struct.unpack_from("<Q", raw, 60)[0] if isinstance(raw, bytes) and len(raw) >= 68 else 0
                        last_ts = filetime_to_unix(last_ft)
                        found += 1
                        r.evidences.append(
                            Evidence(
                                kind="artifact",
                                source=f"UserAssist:{guid}",
                                collector=self.name,
                                process_path=path,
                                data={
                                    "artifact": "userassist",
                                    "path": path,
                                    "executable": ntpath.basename(path),
                                    "run_count": run_count,
                                    "last_run_ts": last_ts,
                                    "last_run_iso": format_iso(last_ts),
                                    "exists_on_disk": exists,
                                },
                            )
                        )
                finally:
                    winreg.CloseKey(ch)
        finally:
            winreg.CloseKey(h)
        r.availability.append(
            TelemetryAvailability("UserAssist", found > 0, "" if found else "no EXE entries", 0.5, "artifacts")
        )

    # ------------------------------------------------------------------
    def _staged_binaries(self, r: CollectorResult, ctx: PipelineContext, limit: int = 80) -> None:
        """Scan high-risk user staging directories (depth<=2) for 3rd-party EXEs/DLLs."""
        dirs: List[Path] = []
        for env_key, sub in (
            ("TEMP", ""),
            ("USERPROFILE", "Downloads"),
            ("USERPROFILE", "Desktop"),
            ("USERPROFILE", "Documents"),
            ("APPDATA", ""),
            ("PUBLIC", ""),
        ):
            base = os.environ.get(env_key)
            if not base:
                continue
            cand = Path(base) / sub if sub else Path(base)
            if cand.is_dir():
                dirs.append(cand)
        seen_paths = set()
        found_files: List[Path] = []
        for d in dirs:
            try:
                for p in d.iterdir():
                    if is_self_meipass(str(p)):
                        continue
                    if p.is_file() and p.suffix.lower() in (".exe", ".dll"):
                        found_files.append(p)
                    elif p.is_dir():
                        try:
                            for child in p.iterdir():
                                if is_self_meipass(str(child)):
                                    continue
                                if child.is_file() and child.suffix.lower() in (".exe", ".dll"):
                                    found_files.append(child)
                        except OSError:
                            pass
            except OSError:
                continue
        found_files.sort(key=lambda p: p.stat().st_mtime if p.exists() else 0, reverse=True)
        sigs = ctx.shared.get("signatures") or {}
        do_pe = bool(ctx.policy.get("pe_inspection", True))
        candidates = found_files[:limit]
        # Batch-verify Authenticode for staged files not already verified by SignatureCollector
        need_sig = [str(p) for p in candidates if str(p).lower() not in sigs]
        extra_sigs: Dict[str, dict] = {}
        if need_sig:
            for i in range(0, len(need_sig), 40):
                chunk = need_sig[i : i + 40]
                arr = "@(" + ",".join(ps_quote(p) for p in chunk) + ")"
                rows = powershell_json(
                    f"{arr} | ForEach-Object {{ if (Test-Path -LiteralPath $_) {{ "
                    "$s = Get-AuthenticodeSignature -LiteralPath $_; "
                    "[pscustomobject]@{ Path=$_; Status=$s.Status.ToString(); "
                    "Publisher=if($s.SignerCertificate){$s.SignerCertificate.Subject}else{''} } } }}",
                    timeout=60,
                )
                if rows:
                    for row in rows:
                        st = row.get("Status") or "UnknownError"
                        extra_sigs[(row.get("Path") or "").lower()] = {
                            "status": st,
                            "chain_valid": st == "Valid",
                            "publisher": row.get("Publisher") or "",
                        }
        for p in candidates:
            sp = str(p)
            low = sp.lower()
            if low in seen_paths:
                continue
            seen_paths.add(low)
            sig = sigs.get(low) or extra_sigs.get(low) or {}
            chain_valid = sig.get("chain_valid")
            pe_info = sig.get("pe") or (
                inspect_pe(sp, scan_strings=(chain_valid is not True)) if do_pe else {}
            )
            sha = sig.get("sha256") or ""
            if not sha:
                try:
                    if p.stat().st_size <= 100 * 1024 * 1024:
                        sha = hash_file(sp)
                except OSError:
                    sha = ""
            r.evidences.append(
                Evidence(
                    kind="artifact",
                    source=f"StagingSweep:{p.parent.name}",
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

    # ------------------------------------------------------------------
    def _hosts(self, r: CollectorResult) -> None:
        hosts_path = Path(WINDIR) / "System32" / "drivers" / "etc" / "hosts"
        if not hosts_path.is_file():
            return
        try:
            lines = hosts_path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            return
        for raw_line in lines:
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split()
            if len(parts) >= 2 and parts[1].lower() not in ("localhost", "broadcasthost"):
                r.evidences.append(
                    Evidence(
                        kind="artifact", source="hosts_file", collector=self.name,
                        data={"artifact": "hosts_entry", "ip": parts[0], "host": parts[1], "file": str(hosts_path)},
                    )
                )

    # ------------------------------------------------------------------
    def _metadata_targets(self, r: CollectorResult) -> None:
        for label, rel in METADATA_TARGETS:
            if "*" in rel:
                matches = glob.glob(str(Path(WINDIR).parent / rel)) if rel.startswith("Users") else glob.glob(os.path.join(WINDIR, rel))
                found = matches[:1]
            else:
                candidate = Path(WINDIR) / rel
                found = [str(candidate)] if candidate.exists() else []
            if not found:
                r.availability.append(
                    TelemetryAvailability(label, False, "not present or not readable", 0.3, "artifacts")
                )
                continue
            p = Path(found[0])
            try:
                st = p.stat()
                if label == "Amcache.hve":
                    try:
                        am_entries = parse_amcache_entries(p.read_bytes(), max_entries=600)
                        for am in am_entries:
                            r.evidences.append(
                                Evidence(
                                    kind="artifact", source="Amcache.hve", collector=self.name,
                                    process_path=am["path"],
                                    data={
                                        "artifact": "amcache",
                                        "path": am["path"],
                                        "executable": am["executable"],
                                        "sha1": am["sha1"],
                                        "publisher": am["publisher"],
                                        "version": am["version"],
                                        "exists_on_disk": Path(am["path"]).exists() if ":" in am["path"] else None,
                                    },
                                )
                            )
                        r.availability.append(TelemetryAvailability("Amcache.hve", True, f"{len(am_entries)} entries parsed", 0.7, "artifacts"))
                        continue
                    except OSError:
                        r.availability.append(TelemetryAvailability("Amcache.hve", False, "locked by SYSTEM on live Windows (full parsing available in offline mode)", 0.5, "artifacts"))
                r.evidences.append(
                    Evidence(
                        kind="artifact", source=label, collector=self.name,
                        data={"artifact": "metadata_only", "label": label, "path": str(p),
                              "size": st.st_size, "mtime": st.st_mtime,
                              "note": "locked hive or deferred deep parse"},
                    )
                )
            except OSError:
                pass
