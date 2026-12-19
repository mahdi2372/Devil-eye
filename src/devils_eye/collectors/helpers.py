"""Shared collector helpers: PowerShell JSON bridge, path normalization, hashing."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..core.platform_info import run_cmd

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
    wrapped = f"{PS_JSON_PROLOGUE} $res = @({cleaned}); $res | ConvertTo-Json -Depth 6 -Compress"
    res = run_cmd([wrapped], timeout=timeout, powershell=True)
    if res is None or not res.ok or not res.stdout.strip():
        return None
    text = res.stdout.strip()
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        try:
            parsed = json.loads("[" + text + "]")
        except json.JSONDecodeError:
            return None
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
    """Streaming hash. ``limit_bytes>0`` skips hashing files larger than limit
    (or hashes prefix if needed — here returns '' when missing)."""
    try:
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
        return h.hexdigest()
    except (OSError, ValueError):
        return ""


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
