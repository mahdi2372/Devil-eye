"""Pure-Python read-only Windows forensic binary artifact parsers.

Zero external dependencies. Every parser is bounds-checked and tolerates
truncated or unrecognized structures cleanly so live scans never crash:
* Windows 10/11 & 7/8 AppCompatCache (ShimCache)
* Windows Recycle Bin ``$I*`` metadata files (v1 & v2)
* Windows Shell Link (``.lnk``) target path extraction
* Windows FILETIME & WebKit timestamp conversion
* UTF-16LE path extraction for ComDlg32 / MRU registry binary blobs
"""

from __future__ import annotations

import re
import struct
from datetime import datetime, timezone
from typing import Dict, List, Optional

_FILETIME_EPOCH_DIFF_US = 11644473600000000
_UTF16_PATH_RE = re.compile(r"[A-Za-z]:\\[^\x00-\x1f\"*?<>|]{2,240}")


def filetime_to_unix(ft: int) -> Optional[float]:
    """Convert 64-bit Windows FILETIME (100ns since 1601-01-01) to Unix seconds."""
    if not ft or ft < _FILETIME_EPOCH_DIFF_US * 10:
        return None
    ts = (ft / 10.0 - _FILETIME_EPOCH_DIFF_US) / 1_000_000.0
    if ts < 946684800 or ts > 4102444800:  # 2000-01-01 .. 2100-01-01 sanity window
        return None
    return ts


def webkit_to_unix(wk: int) -> Optional[float]:
    """Convert Chromium/WebKit timestamp (microseconds since 1601-01-01) to Unix seconds."""
    if not wk or wk < _FILETIME_EPOCH_DIFF_US:
        return None
    ts = (wk - _FILETIME_EPOCH_DIFF_US) / 1_000_000.0
    if ts < 946684800 or ts > 4102444800:
        return None
    return ts


def format_iso(ts: Optional[float]) -> str:
    if ts is None:
        return ""
    try:
        return datetime.fromtimestamp(float(ts), tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (OSError, OverflowError, ValueError):
        return ""


def extract_utf16_paths(raw: bytes) -> List[str]:
    """Extract Windows paths embedded as UTF-16LE inside MRU/ComDlg32 blobs."""
    if not raw:
        return []
    text = raw.decode("utf-16le", "ignore")
    out: List[str] = []
    seen = set()
    for m in _UTF16_PATH_RE.findall(text):
        clean = m.strip()
        if clean.lower() not in seen:
            seen.add(clean.lower())
            out.append(clean)
    return out


def parse_recycle_bin_i(raw: bytes) -> Optional[Dict]:
    """Parse a Windows ``$I*`` Recycle Bin metadata file (v1 or v2)."""
    if len(raw) < 28:
        return None
    try:
        version, fsize, del_ft = struct.unpack_from("<QqQ", raw, 0)
    except struct.error:
        return None
    if version == 1:
        # Vista/7/8: fixed 520-byte UTF-16LE path starting at offset 24
        orig = raw[24:544].decode("utf-16le", "ignore").split("\x00", 1)[0].strip()
    elif version == 2:
        # Win 10/11: uint32 char_count at offset 24, UTF-16LE path at offset 28
        if len(raw) < 30:
            return None
        char_len = struct.unpack_from("<I", raw, 24)[0]
        byte_end = min(len(raw), 28 + min(char_len, 1024) * 2)
        orig = raw[28:byte_end].decode("utf-16le", "ignore").split("\x00", 1)[0].strip()
    else:
        return None
    if not orig:
        return None
    ts = filetime_to_unix(del_ft)
    exe = orig.rsplit("\\", 1)[-1]
    return {
        "original_path": orig,
        "executable": exe,
        "size": max(0, fsize),
        "deleted_ts": ts,
        "deleted_iso": format_iso(ts),
    }


def parse_shimcache(raw: bytes, max_entries: int = 2000) -> List[Dict]:
    """Parse Windows 10/11 & 8/8.1 (``10ts``/``00ts``) and Win7 AppCompatCache."""
    if not raw or len(raw) < 52:
        return []
    entries: List[Dict] = []

    # Windows 10 / 11 / 8 / 8.1 tag-based entries ("10ts" or "00ts")
    first_tag = raw.find(b"10ts")
    tag = b"10ts"
    if first_tag == -1:
        first_tag = raw.find(b"00ts")
        tag = b"00ts"
    if first_tag != -1:
        pos = first_tag
        while pos + 14 <= len(raw) and len(entries) < max_entries:
            if raw[pos:pos + 4] != tag:
                nxt = raw.find(tag, pos + 1)
                if nxt == -1:
                    break
                pos = nxt
                if pos + 14 > len(raw):
                    break
            try:
                _sig, _unk, entry_size = struct.unpack_from("<4sII", raw, pos)
                if entry_size < 16 or pos + 12 + entry_size > len(raw):
                    pos += 4
                    continue
                path_len = struct.unpack_from("<H", raw, pos + 12)[0]
                path_start = pos + 14
                path_end = path_start + path_len
                if path_end + 8 > pos + 12 + entry_size or path_len == 0 or path_len > 2048:
                    pos += 12 + entry_size
                    continue
                path = raw[path_start:path_end].decode("utf-16le", "ignore").rstrip("\x00")
                if path.startswith("\\??\\"):
                    path = path[4:]
                ft = struct.unpack_from("<Q", raw, path_end)[0]
                ts = filetime_to_unix(ft)
                if path:
                    entries.append({
                        "path": path,
                        "executable": path.rsplit("\\", 1)[-1],
                        "last_modified_ts": ts,
                        "last_modified_iso": format_iso(ts),
                    })
                pos += 12 + entry_size
            except struct.error:
                break
        return entries

    # Windows 7 fallback (magic 0xBADC0FEE)
    if len(raw) >= 128 and struct.unpack_from("<I", raw, 0)[0] == 0xBADC0FEE:
        count = min(struct.unpack_from("<I", raw, 4)[0], max_entries)
        # 64-bit Win7 entry: 48 bytes starting at 128
        off = 128
        for _ in range(count):
            if off + 48 > len(raw):
                break
            path_len, _max_len, _pad, path_off = struct.unpack_from("<HHII", raw, off)
            ft = struct.unpack_from("<Q", raw, off + 16)[0]
            if 0 < path_len <= 2048 and path_off + path_len <= len(raw):
                path = raw[path_off:path_off + path_len].decode("utf-16le", "ignore").rstrip("\x00")
                if path.startswith("\\??\\"):
                    path = path[4:]
                ts = filetime_to_unix(ft)
                if path:
                    entries.append({
                        "path": path,
                        "executable": path.rsplit("\\", 1)[-1],
                        "last_modified_ts": ts,
                        "last_modified_iso": format_iso(ts),
                    })
            off += 48
    return entries


def parse_lnk_target(raw: bytes) -> Optional[str]:
    """Extract target path from a Windows ``.lnk`` ShellLink file."""
    if len(raw) < 76 or struct.unpack_from("<I", raw, 0)[0] != 0x4C:
        return None
    flags = struct.unpack_from("<I", raw, 20)[0]
    pos = 76
    # Skip LinkTargetIDList (bit 0)
    if flags & 0x01:
        if pos + 2 > len(raw):
            return None
        id_size = struct.unpack_from("<H", raw, pos)[0]
        pos += 2 + id_size
    # Read LinkInfo (bit 1)
    if flags & 0x02:
        if pos + 28 > len(raw):
            return None
        li_size, li_hdr_size, li_flags, _vol_off, local_off, _net_off, suffix_off = struct.unpack_from(
            "<IIIIIII", raw, pos
        )
        if (li_flags & 0x01) and local_off:
            abs_local = pos + local_off
            if abs_local < len(raw):
                end = raw.find(b"\x00", abs_local, min(len(raw), abs_local + 520))
                if end != -1:
                    base = raw[abs_local:end].decode("mbcs" if False else "latin-1", "ignore")
                    suffix = ""
                    if suffix_off and pos + suffix_off < len(raw):
                        send = raw.find(b"\x00", pos + suffix_off, min(len(raw), pos + suffix_off + 260))
                        if send != -1:
                            suffix = raw[pos + suffix_off:send].decode("latin-1", "ignore")
                    full = (base + suffix).strip()
                    if full:
                        return full
        pos += li_size
    # Fallback: UTF-16 paths anywhere in StringData/ExtraData
    paths = extract_utf16_paths(raw[pos:])
    return paths[0] if paths else None
