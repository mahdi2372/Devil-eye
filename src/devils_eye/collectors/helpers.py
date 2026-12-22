"""Shared collector helpers: PowerShell JSON bridge, path normalization, hashing."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..core.platform_info import run_cmd

_HELPERS_LOG = logging.getLogger("devils_eye.collectors.helpers")
# Per-process memo keyed by (path_lower, file_size, mtime_ns) so repeat/staging/monitor
# scans don't re-invoke WinVerifyTrust on identical unchanged files.
_SIG_MEMO: Dict[Tuple[str, int, int], Dict[str, Any]] = {}
_HASH_MEMO: Dict[Tuple[str, int, int, str], str] = {}

COMMON_INJECTION_HOSTS = frozenset({
    "notepad.exe", "mspaint.exe", "calc.exe", "regsvr32.exe", "rundll32.exe",
    "dllhost.exe", "cmd.exe", "powershell.exe", "pwsh.exe", "taskhostw.exe",
    "sihost.exe", "conhost.exe",
})

EXTRA_SKIP_SUBDIRS = frozenset({
    "steamapps", "epic games", "riot games", "package cache", "installer",
})

PS_JSON_PROLOGUE = (
    "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;"
    "$ProgressPreference='SilentlyContinue';$ErrorActionPreference='SilentlyContinue';"
)
_TRAILING_CONVERT_RE = re.compile(r"\|\s*ConvertTo-Json(?:\s+-\w+(?:\s+\S+)?)*\s*$", re.I)


def powershell_json(script: str, timeout: float = 45.0) -> Optional[List[Dict[str, Any]]]:
    """Run a PowerShell snippet that emits objects; convert once to JSON.

    Strips any redundant trailing ``| ConvertTo-Json ...`` from ``script`` so
    objects are never double-serialised into a JSON string, and unwraps
    stringified JSON defensively if PowerShell returns one.
    """
    cleaned = _TRAILING_CONVERT_RE.sub("", script.strip())
    wrapped = (
        f"{PS_JSON_PROLOGUE} $res = @({cleaned}); "
        "if ($res.Count -eq 0) { '[]' } else { $res | ConvertTo-Json -Depth 6 -Compress }"
    )
    res = run_cmd([wrapped], timeout=timeout, powershell=True)
    if res is None or not res.ok:
        return None
    text = (res.stdout or "").strip()
    if not text or text == "null":
        return []
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        try:
            parsed = json.loads("[" + text + "]")
        except json.JSONDecodeError:
            return None
    if parsed is None:
        return []
    if isinstance(parsed, str):
        try:
            parsed = json.loads(parsed)
        except json.JSONDecodeError:
            return None
    if isinstance(parsed, dict):
        return [parsed]
    if isinstance(parsed, list):
        return [p for p in parsed if isinstance(p, dict)]
    return None


def verify_signatures_batch(paths: List[str]) -> tuple[Dict[str, Dict[str, Any]], int]:
    """Verify Authenticode signatures via native WinVerifyTrust first, PowerShell fallback.

    Returns ``(status_by_path_lower, failed_batches)``.
    """
    from ..native import native_available, verify_signatures_native

    out: Dict[str, Dict[str, Any]] = {}
    remaining: List[str] = []
    cached_hits = 0
    memo_keys: Dict[str, Tuple[str, int, int]] = {}
    for p in paths:
        low = str(p).lower()
        try:
            st = Path(p).stat()
            mkey = (low, int(st.st_size), int(st.st_mtime_ns))
            memo_keys[low] = mkey
            if mkey in _SIG_MEMO:
                out[low] = dict(_SIG_MEMO[mkey])
                cached_hits += 1
                continue
        except OSError:
            pass
        remaining.append(p)

    def normalized_row(path: str, status: str, publisher: str = "", not_after: str = "", timestamp: str = "") -> Dict[str, Any]:
        status = status or "UnknownError"
        if status == "Valid":
            chain_valid: Optional[bool] = True
        elif status in ("NotSigned", "HashMismatch", "NotTrusted", "Incompatible", "Revoked"):
            chain_valid = False
        else:
            # An unavailable verifier is not evidence that a file is unsigned.
            chain_valid = None
        return {
            "Path": path,
            "Status": status,
            "status": status,
            "Publisher": publisher,
            "publisher": publisher,
            "NotAfter": not_after,
            "Timestamp": timestamp,
            "chain_valid": chain_valid,
        }

    t_nat = time.monotonic()
    nat_count = 0
    if native_available() and remaining:
        native_rows = verify_signatures_native(remaining)
        if native_rows is not None:
            for row in native_rows:
                p = str(row.get("path") or "")
                if p:
                    low = p.lower()
                    nr = normalized_row(
                        p, row.get("status") or "UnknownError", row.get("publisher") or ""
                    )
                    out[low] = nr
                    if low in memo_keys:
                        _SIG_MEMO[memo_keys[low]] = nr
                    nat_count += 1
            remaining = [p for p in remaining if p.lower() not in out]
    nat_elapsed = time.monotonic() - t_nat

    t_ps = time.monotonic()
    ps_count = len(remaining)
    failed_batches = 0
    for i in range(0, len(remaining), 48):
        chunk = remaining[i : i + 48]
        arr = "@(" + ",".join(ps_quote(p) for p in chunk) + ")"
        rows = powershell_json(
            f"{arr} | ForEach-Object {{ if (Test-Path -LiteralPath $_) {{ "
            "$s = Get-AuthenticodeSignature -LiteralPath $_; "
            "[pscustomobject]@{ Path=$_; Status=$s.Status.ToString(); "
            "Publisher=if($s.SignerCertificate){$s.SignerCertificate.Subject}else{''}; "
            "NotAfter=if($s.SignerCertificate){$s.SignerCertificate.NotAfter.ToString('o')}else{''}; "
            "Timestamp=if($s.TimeStamperCertificate){$s.TimeStamperCertificate.NotAfter.ToString('o')}else{''} } "
            "} else { [pscustomobject]@{ Path=$_; Status='FileMissing'; Publisher=''; NotAfter=''; Timestamp='' } } }}",
            timeout=90,
        )
        if rows is None:
            failed_batches += 1
            continue
        for row in rows:
            p = row.get("Path") or ""
            if p:
                low = p.lower()
                nr = normalized_row(
                    p,
                    row.get("Status") or "UnknownError",
                    row.get("Publisher") or "",
                    row.get("NotAfter") or "",
                    row.get("Timestamp") or "",
                )
                out[low] = nr
                if low in memo_keys:
                    _SIG_MEMO[memo_keys[low]] = nr
    _HELPERS_LOG.debug(
        "sig_batch: total=%d cached=%d native=%d(%.2fs) ps=%d(%.2fs)",
        len(paths), cached_hits, nat_count, nat_elapsed, ps_count, time.monotonic() - t_ps,
    )
    return out, failed_batches


def ps_quote(value: str) -> str:
    """Single-quote a string safely for PowerShell."""
    return "'" + value.replace("'", "''") + "'"


def expand_windows_path(raw: str, windir: Optional[str] = None) -> str:
    """Normalize kernel/registry Windows paths (``\\??\\``, ``\\SystemRoot\\``,
    relative ``system32\\...``, env vars) into standard ``C:\\...`` form."""
    p = (raw or "").strip().strip('"')
    if not p:
        return ""
    win = windir or os.environ.get("SystemRoot") or r"C:\Windows"
    if p.startswith("\\??\\"):
        p = p[4:]
    low = p.lower()
    if low.startswith("\\systemroot\\"):
        p = win.rstrip("\\") + p[len("\\systemroot"):]
    elif low.startswith("system32\\") or low.startswith("syswow64\\"):
        p = win.rstrip("\\") + "\\" + p
    elif "%" in p:
        for var in ("SystemRoot", "WINDIR", "ProgramFiles", "ProgramFiles(x86)", "ProgramData", "TEMP", "TMP", "APPDATA", "LOCALAPPDATA", "USERPROFILE"):
            val = os.environ.get(var)
            if val:
                p = re.sub(re.escape(f"%{var}%"), lambda _m, v=val: v, p, flags=re.I)
    return p


def hash_file(path: str, algo: str = "sha256", limit_bytes: int = 0) -> str:
    """Streaming hash with per-process (path, size, mtime_ns) memoization."""
    try:
        mkey: Optional[Tuple[str, int, int, str]] = None
        if limit_bytes == 0:
            st = Path(path).stat()
            mkey = (str(path).lower(), int(st.st_size), int(st.st_mtime_ns), algo)
            if mkey in _HASH_MEMO:
                return _HASH_MEMO[mkey]
        h = hashlib.new(algo)
        read = 0
        with open(path, "rb") as fh:
            while True:
                chunk = fh.read(1 << 20)
                if not chunk:
                    break
                h.update(chunk)
                read += len(chunk)
                if limit_bytes and read >= limit_bytes:
                    break
        digest = h.hexdigest()
        if mkey is not None and len(_HASH_MEMO) < 4096:
            _HASH_MEMO[mkey] = digest
        return digest
    except (OSError, ValueError):
        return ""


def select_memory_inspection_targets(
    processes: Sequence[Dict[str, Any]],
    policy: Any,
    max_total: int = 24,
) -> List[Tuple[int, str, str, str]]:
    """Select ``(pid, path, name, role)`` targets for VAD/hook/PE-injection inspection.

    Prioritizes protected games/emulators, running 3rd-party/user EXEs (where
    self-decrypting PE panels live), and common process-hollowing/injection
    hosts (notepad, regsvr32, rundll32, dllhost, limited svchost).
    """
    out: List[Tuple[int, str, str, str]] = []
    seen = set()

    def _add(pid: int, path: str, name: str, role: str) -> None:
        if pid <= 4 or pid in seen or is_self_process(pid, path):
            return
        seen.add(pid)
        out.append((pid, path, name, role))

    # 1) Protected games / emulators first
    for p in processes:
        name = p.get("name") or ""
        if policy.is_protected_name(name):
            _add(int(p.get("pid") or 0), p.get("path") or "", name, "protected")

    # 2) Running 3rd-party / user-directory EXEs (staging & user paths first)
    user_cands: List[Tuple[int, int, str, str]] = []
    for p in processes:
        pid = int(p.get("pid") or 0)
        ppath = p.get("path") or ""
        low = ppath.lower()
        name = p.get("name") or ""
        if not low or low.startswith(("c:\\windows\\", "c:\\program files\\", "c:\\program files (x86)\\")):
            continue
        prio = 1 if PRIORITY_BINARY_RE.search(low) or any(d in low for d in ("\\temp\\", "\\downloads\\", "\\desktop\\", "\\public\\")) else 0
        user_cands.append((prio, pid, ppath, name))
    user_cands.sort(key=lambda x: x[0], reverse=True)
    for _prio, pid, ppath, name in user_cands:
        if len(out) >= max_total:
            return out
        _add(pid, ppath, name, "user_3p")

    # 3) Common PE-injection / process-hollowing hosts + up to 2 svchost hosts
    svchost_added = 0
    for p in processes:
        if len(out) >= max_total:
            break
        pid = int(p.get("pid") or 0)
        name = (p.get("name") or "").lower()
        if name in COMMON_INJECTION_HOSTS:
            _add(pid, p.get("path") or "", p.get("name") or "", "host_target")
        elif name == "svchost.exe" and svchost_added < 2:
            _add(pid, p.get("path") or "", p.get("name") or "", "host_target")
            svchost_added += 1
    return out


def file_metadata(path: str) -> Dict[str, Any]:
    try:
        p = Path(path)
        st = p.stat()
        return {"size": st.st_size, "mtime": st.st_mtime, "ctime": st.st_ctime}
    except OSError:
        return {}


def is_self_process(pid: Optional[int] = None, path: str = "") -> bool:
    """True only for the currently running Devil's Eye process (and its
    frozen PyInstaller bootloader parent) so self-signatures don't self-flag."""
    if pid is not None and pid == os.getpid():
        return True
    if getattr(sys, "frozen", False):
        exe_low = os.path.abspath(sys.executable).lower()
        if path and os.path.abspath(path).lower() == exe_low:
            if pid is None or pid in (os.getpid(), os.getppid()):
                return True
    return False


def is_self_meipass(path: str) -> bool:
    meipass = getattr(sys, "_MEIPASS", None)
    if not meipass or not path:
        return False
    try:
        return os.path.abspath(path).lower().startswith(os.path.abspath(meipass).lower())
    except OSError:
        return False


SYSTEM_SKIP_DIRS = frozenset({
    "windows", "program files", "program files (x86)", "winsxs",
    "$recycle.bin", "system volume information", "node_modules", ".git",
    "__pycache__", "windowsapps", "site-packages", "venv", ".venv", ".gradle",
})

APPDATA_NOISE_DIRS = frozenset({
    "google", "mozilla", "microsoft", "discord", "spotify", "slack", "teams",
    "code", "vscode", "jetbrains", "adobe", "nvidia", "amd", "intel",
    "cache", "code cache", "gpucache", "shadercache", "crashpad", "packages",
    "python", "uv", "npm", "pip", "cargo", "rustup", "steam", "epic games",
})

PRIORITY_BINARY_RE = re.compile(
    r"(panel|cheat|hack|aimbot|headshot|xiter|ffh4x|loader|inject|bypass|"
    r"spoofer|keyauth|menu|vip|mod|regedit|macro|chams|esp|wallhack|"
    r"silent|magic|recoil|emulat|h4x|sensi|drag|ff_)",
    re.I,
)


C_DRIVE_SDK_SKIP_PREFIXES = (
    "rtools", "vcpkg", "strawberry", "mingw", "llvm", "hostedtoolcache",
    "python", "msys", "cygwin", "perl", "ruby", "perflogs", "recovery",
    "intel", "amd", "nvidia", "$windows.",
)


def _shell_folder_paths() -> List[Path]:
    """Resolve redirected Desktop/Documents/Downloads (e.g. OneDrive, D:\\Downloads)."""
    out: List[Path] = []
    up = os.environ.get("USERPROFILE", "")
    for od_env in ("OneDrive", "OneDriveConsumer", "OneDriveCommercial"):
        od = os.environ.get(od_env)
        if od:
            for sub in ("Desktop", "Documents", "Downloads"):
                out.append(Path(od) / sub)
    if up:
        for sub in ("Desktop", "Documents", "Downloads"):
            out.append(Path(up) / "OneDrive" / sub)
    try:
        import winreg  # type: ignore

        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
            0, winreg.KEY_READ,
        ) as k:
            for val_name in ("Desktop", "Personal", "{374DE290-123F-4565-9164-39C4925E467B}"):
                try:
                    raw_val, _ = winreg.QueryValueEx(k, val_name)
                    if isinstance(raw_val, str) and raw_val:
                        out.append(Path(os.path.expandvars(raw_val)))
                except OSError:
                    pass
    except Exception:
        pass
    return out


def default_user_scan_roots(
    include_drives: bool = True,
    user_depth: int = 3,
    appdata_depth: int = 2,
    drive_depth: int = 3,
) -> List[Tuple[Path, int, bool]]:
    """Return ``(root_path, max_depth, filter_appdata_noise)`` scan roots.

    Prioritizes user staging directories (Downloads, Desktop, OneDrive, Temp,
    Documents, Public), then AppData/ProgramData (with noisy browser/IDE cache
    filtering), then non-OS custom folders across fixed drives C:..J:.
    """
    roots: List[Tuple[Path, int, bool]] = []
    seen_roots = set()

    def _add(p: Path, depth: int, filter_noise: bool) -> None:
        try:
            if not p.is_dir():
                return
            key = str(p.resolve()).lower()
        except OSError:
            return
        if key not in seen_roots:
            seen_roots.add(key)
            roots.append((p, depth, filter_noise))

    for sp in _shell_folder_paths():
        _add(sp, user_depth, False)

    for env_key, sub in (
        ("USERPROFILE", "Downloads"),
        ("USERPROFILE", "Desktop"),
        ("TEMP", ""),
        ("LOCALAPPDATA", "Temp"),
        ("USERPROFILE", "Documents"),
        ("PUBLIC", ""),
    ):
        base = os.environ.get(env_key)
        if base:
            _add(Path(base) / sub if sub else Path(base), user_depth, False)

    for env_key in ("APPDATA", "LOCALAPPDATA", "ProgramData"):
        base = os.environ.get(env_key)
        if base:
            _add(Path(base), appdata_depth, True)

    if include_drives:
        sys_drv = os.environ.get("SystemDrive", "C:")[0].upper()
        for letter in "CDEFGHIJ":
            drv = Path(f"{letter}:\\")
            if not drv.is_dir():
                continue
            try:
                for child in drv.iterdir():
                    low = child.name.lower()
                    if not child.is_dir() or low in SYSTEM_SKIP_DIRS or low in ("users", "programdata"):
                        continue
                    if letter == sys_drv and low.startswith(C_DRIVE_SDK_SKIP_PREFIXES) and not PRIORITY_BINARY_RE.search(low):
                        continue
                    _add(child, drive_depth, False)
            except OSError:
                continue
    return roots


def _walk_root_binaries(
    directory: Path,
    depth: int,
    max_depth: int,
    exts: Tuple[str, ...],
    filter_noise: bool,
    seen_dirs: set,
    out: List[Tuple[int, float, Path]],
    walk_cap: int = 400,
) -> None:
    if depth > max_depth or len(out) >= walk_cap:
        return
    try:
        key = str(directory).lower()
        name_low = directory.name.lower()
        if key in seen_dirs or name_low in SYSTEM_SKIP_DIRS or name_low in EXTRA_SKIP_SUBDIRS:
            return
        if filter_noise and depth >= 1 and name_low in APPDATA_NOISE_DIRS:
            return
        seen_dirs.add(key)
        for entry in directory.iterdir():
            if len(out) >= walk_cap:
                return
            sp = str(entry)
            if is_self_meipass(sp):
                continue
            if entry.is_file() and entry.suffix.lower() in exts:
                try:
                    mtime = entry.stat().st_mtime
                except OSError:
                    mtime = 0.0
                prio = 1 if PRIORITY_BINARY_RE.search(entry.name) else 0
                out.append((prio, mtime, entry))
            elif entry.is_dir():
                _walk_root_binaries(
                    entry, depth + 1, max_depth, exts, filter_noise, seen_dirs, out, walk_cap
                )
    except OSError:
        return


def collect_user_binaries(
    roots: Optional[Sequence[Tuple[Path, int, bool]]] = None,
    exts: Tuple[str, ...] = (".exe", ".dll"),
    per_root_cap: int = 45,
    total_cap: int = 160,
    include_drives: bool = True,
) -> List[Path]:
    """Collect user-space binaries fairly across roots without AppData starvation.

    Each root gets its own budget (``per_root_cap``) sorted by
    ``(priority_filename, mtime)`` so deep panels on Desktop or ``D:\\`` are
    never crowded out by hundreds of unrelated updater/browser files.
    """
    if roots is None:
        roots = default_user_scan_roots(include_drives=include_drives)

    seen_dirs: set = set()
    seen_files: set = set()
    ranked: List[Tuple[int, float, Path]] = []

    for root, max_depth, filter_noise in roots:
        bucket: List[Tuple[int, float, Path]] = []
        _walk_root_binaries(
            root, 0, max_depth, exts, filter_noise, seen_dirs, bucket,
            walk_cap=max(per_root_cap * 8, 250),
        )
        bucket.sort(key=lambda item: (item[0], item[1]), reverse=True)
        taken = 0
        for prio, mtime, p in bucket:
            low = str(p).lower()
            if low in seen_files:
                continue
            seen_files.add(low)
            ranked.append((prio, mtime, p))
            taken += 1
            if taken >= per_root_cap:
                break

    ranked.sort(key=lambda item: (item[0], item[1]), reverse=True)
    return [item[2] for item in ranked[:total_cap]]
