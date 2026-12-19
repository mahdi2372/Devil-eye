"""Optional native Windows C++ helper (DevilsEyeNative.dll) loader."""

from __future__ import annotations

import ctypes
import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..core.config import find_bundled
from ..core.platform_info import is_windows

_LIB = None
_TRIED = False


def load_native():
    """Load DevilsEyeNative.dll if compiled & present; otherwise return None."""
    global _LIB, _TRIED
    if _TRIED:
        return _LIB
    _TRIED = True
    if not is_windows():
        return None
    dll_path = find_bundled("devils_eye", "native", "DevilsEyeNative.dll")
    if dll_path is None:
        cand = Path(__file__).resolve().parent / "DevilsEyeNative.dll"
        if cand.is_file():
            dll_path = cand
    if dll_path is None or not Path(dll_path).is_file():
        return None
    try:
        lib = ctypes.CDLL(str(dll_path))
        lib.de_ping.restype = ctypes.c_int
        lib.de_scan_process_handles.argtypes = [
            ctypes.POINTER(ctypes.c_uint32), ctypes.c_int, ctypes.c_char_p, ctypes.c_int,
        ]
        lib.de_scan_process_handles.restype = ctypes.c_int
        lib.de_scan_usn_recent.argtypes = [
            ctypes.c_wchar, ctypes.c_int, ctypes.c_char_p, ctypes.c_int,
        ]
        lib.de_scan_usn_recent.restype = ctypes.c_int
        if lib.de_ping() == 1:
            _LIB = lib
    except OSError:
        _LIB = None
    return _LIB


def native_available() -> bool:
    return load_native() is not None


def scan_process_handles(target_pids: List[int]) -> Optional[List[Dict[str, Any]]]:
    lib = load_native()
    if lib is None or not target_pids:
        return None
    arr = (ctypes.c_uint32 * len(target_pids))(*[int(p) for p in target_pids])
    buf = ctypes.create_string_buffer(256 * 1024)
    rc = lib.de_scan_process_handles(arr, len(target_pids), buf, len(buf))
    if rc < 0:
        return None
    try:
        return json.loads(buf.value.decode("utf-8", "replace"))
    except json.JSONDecodeError:
        return None


def scan_usn_recent(drive_letter: str = "C", max_records: int = 250) -> Optional[List[Dict[str, Any]]]:
    lib = load_native()
    if lib is None or not drive_letter:
        return None
    buf = ctypes.create_string_buffer(256 * 1024)
    rc = lib.de_scan_usn_recent(drive_letter[0].upper(), int(max_records), buf, len(buf))
    if rc < 0:
        return None
    try:
        return json.loads(buf.value.decode("utf-8", "replace"))
    except json.JSONDecodeError:
        return None
