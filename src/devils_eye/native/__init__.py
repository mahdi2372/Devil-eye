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

        for sym, args in (
            ("de_scan_process_strings", [ctypes.POINTER(ctypes.c_uint32), ctypes.c_int, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int]),
            ("de_check_module_integrity", [ctypes.POINTER(ctypes.c_uint32), ctypes.c_int, ctypes.c_char_p, ctypes.c_int]),
            ("de_inspect_file_ntfs", [ctypes.c_wchar_p, ctypes.c_char_p, ctypes.c_int]),
            ("de_query_active_etw", [ctypes.c_char_p, ctypes.c_int]),
            ("de_capture_etw_burst", [ctypes.c_int, ctypes.c_char_p, ctypes.c_int]),
            ("de_enum_process_modules", [ctypes.POINTER(ctypes.c_uint32), ctypes.c_int, ctypes.c_char_p, ctypes.c_int]),
            ("de_verify_signatures", [ctypes.c_wchar_p, ctypes.c_char_p, ctypes.c_int]),
        ):
            fn = getattr(lib, sym, None)
            if fn is not None:
                fn.argtypes = args
                fn.restype = ctypes.c_int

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


def scan_usn_recent(drive_letter: str = "C", max_records: int = 300) -> Optional[List[Dict[str, Any]]]:
    lib = load_native()
    if lib is None or not drive_letter:
        return None
    buf = ctypes.create_string_buffer(512 * 1024)
    rc = lib.de_scan_usn_recent(drive_letter[0].upper(), int(max_records), buf, len(buf))
    if rc < 0:
        return None
    try:
        return json.loads(buf.value.decode("utf-8", "replace"))
    except json.JSONDecodeError:
        return None


def scan_process_strings(pids: List[int], patterns: List[str]) -> Optional[Dict[str, Any]]:
    lib = load_native()
    fn = getattr(lib, "de_scan_process_strings", None) if lib else None
    if fn is None or not pids or not patterns:
        return None
    clean = [p.strip() for p in patterns if len(p.strip()) >= 4][:96]
    if not clean:
        return None
    arr = (ctypes.c_uint32 * len(pids))(*[int(p) for p in pids])
    pat_bytes = ("\n".join(clean)).encode("utf-8", "ignore")
    buf = ctypes.create_string_buffer(512 * 1024)
    rc = fn(arr, len(pids), pat_bytes, buf, len(buf))
    if rc < 0:
        return None
    try:
        return json.loads(buf.value.decode("utf-8", "replace"))
    except json.JSONDecodeError:
        return None


def check_module_integrity(target_pids: List[int]) -> Optional[List[Dict[str, Any]]]:
    lib = load_native()
    fn = getattr(lib, "de_check_module_integrity", None) if lib else None
    if fn is None or not target_pids:
        return None
    arr = (ctypes.c_uint32 * len(target_pids))(*[int(p) for p in target_pids])
    buf = ctypes.create_string_buffer(256 * 1024)
    rc = fn(arr, len(target_pids), buf, len(buf))
    if rc < 0:
        return None
    try:
        return json.loads(buf.value.decode("utf-8", "replace"))
    except json.JSONDecodeError:
        return None


def inspect_file_ntfs(file_path: str) -> Optional[Dict[str, Any]]:
    lib = load_native()
    fn = getattr(lib, "de_inspect_file_ntfs", None) if lib else None
    if fn is None or not file_path:
        return None
    buf = ctypes.create_string_buffer(32 * 1024)
    rc = fn(str(file_path), buf, len(buf))
    if rc < 0:
        return None
    try:
        return json.loads(buf.value.decode("utf-8", "replace"))
    except json.JSONDecodeError:
        return None


def query_active_etw() -> Optional[List[str]]:
    lib = load_native()
    fn = getattr(lib, "de_query_active_etw", None) if lib else None
    if fn is None:
        return None
    buf = ctypes.create_string_buffer(64 * 1024)
    rc = fn(buf, len(buf))
    if rc < 0:
        return None
    try:
        return json.loads(buf.value.decode("utf-8", "replace"))
    except json.JSONDecodeError:
        return None


def capture_etw_burst(duration_ms: int = 1500) -> Optional[List[Dict[str, Any]]]:
    lib = load_native()
    fn = getattr(lib, "de_capture_etw_burst", None) if lib else None
    if fn is None:
        return None
    buf = ctypes.create_string_buffer(256 * 1024)
    rc = fn(int(duration_ms), buf, len(buf))
    if rc < 0:
        return None
    try:
        return json.loads(buf.value.decode("utf-8", "replace"))
    except json.JSONDecodeError:
        return None


def enum_process_modules(pids: List[int]) -> Optional[List[Dict[str, Any]]]:
    lib = load_native()
    fn = getattr(lib, "de_enum_process_modules", None) if lib else None
    if fn is None or not pids:
        return None
    out: List[Dict[str, Any]] = []
    # Batch 5 PIDs at a time so JSON output stays well inside 1 MB buffer
    for i in range(0, len(pids), 5):
        chunk = [int(p) for p in pids[i : i + 5]]
        arr = (ctypes.c_uint32 * len(chunk))(*chunk)
        buf = ctypes.create_string_buffer(1024 * 1024)
        rc = fn(arr, len(chunk), buf, len(buf))
        if rc < 0:
            return None
        try:
            out.extend(json.loads(buf.value.decode("utf-8", "replace")))
        except json.JSONDecodeError:
            continue
    return out


def verify_signatures_native(paths: List[str]) -> Optional[List[Dict[str, Any]]]:
    lib = load_native()
    fn = getattr(lib, "de_verify_signatures", None) if lib else None
    if fn is None or not paths:
        return None
    chunks = []
    for i in range(0, len(paths), 25):
        chunk = [str(p).strip() for p in paths[i : i + 25] if str(p).strip()]
        if chunk:
            chunks.append(chunk)
    if not chunks:
        return []

    def _run_chunk(chunk: List[str]) -> Optional[List[Dict[str, Any]]]:
        buf = ctypes.create_string_buffer(256 * 1024)
        rc = fn("\n".join(chunk), buf, len(buf))
        if rc < 0:
            return None
        try:
            return json.loads(buf.value.decode("utf-8", "replace"))
        except json.JSONDecodeError:
            return []

    if len(chunks) <= 1:
        res = _run_chunk(chunks[0])
        return res

    from concurrent.futures import ThreadPoolExecutor

    out: List[Dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=4) as pool:
        for res in pool.map(_run_chunk, chunks):
            if res is None:
                return None
            out.extend(res)
    return out
