"""Pure-Python read-only Windows Registry Hive (``regf``) binary parser.

Parses offline or unlocked Windows registry hives (``Amcache.hve``, ``SYSTEM``,
``SOFTWARE``) without external dependencies or mutating system state:
* ``regf`` header + ``hbin`` cell table
* ``nk`` (named key), ``vk`` (value key), ``lf``/``lh``/``li``/``ri`` lists
* Amcache file inventory extraction (SHA-1, path, publisher, version)
* Arbitrary subkey/value lookups for offline SYSTEM/SOFTWARE inspection
"""

from __future__ import annotations

import ntpath
import struct
from typing import Any, Dict, List, Optional

_HBIN_BASE = 0x1000


def _cell_bytes(raw: bytes, rel_off: int) -> Optional[bytes]:
    if rel_off <= 0 or rel_off == 0xFFFFFFFF:
        return None
    abs_off = _HBIN_BASE + rel_off
    if abs_off + 4 > len(raw):
        return None
    size_signed = struct.unpack_from("<i", raw, abs_off)[0]
    if size_signed >= 0:
        return None  # unallocated cell
    size = -size_signed
    if size < 8 or abs_off + size > len(raw):
        return None
    return raw[abs_off + 4:abs_off + size]


def _decode_name(raw_name: bytes, compressed: bool) -> str:
    if compressed:
        return raw_name.decode("latin-1", "replace")
    return raw_name.decode("utf-16le", "replace")


def _parse_nk(raw: bytes, rel_off: int) -> Optional[Dict[str, Any]]:
    cell = _cell_bytes(raw, rel_off)
    if not cell or len(cell) < 76 or cell[0:2] != b"nk":
        return None
    flags = struct.unpack_from("<H", cell, 2)[0]
    subkey_count = struct.unpack_from("<I", cell, 20)[0]
    subkey_list_off = struct.unpack_from("<I", cell, 28)[0]
    val_count = struct.unpack_from("<I", cell, 36)[0]
    val_list_off = struct.unpack_from("<I", cell, 40)[0]
    name_len = struct.unpack_from("<H", cell, 72)[0]
    name = _decode_name(cell[76:76 + name_len], bool(flags & 0x0020))
    return {
        "name": name,
        "subkey_count": subkey_count,
        "subkey_list_off": subkey_list_off,
        "val_count": val_count,
        "val_list_off": val_list_off,
    }


def _iter_subkey_offsets(raw: bytes, list_off: int, depth: int = 0) -> List[int]:
    if depth > 4:
        return []
    cell = _cell_bytes(raw, list_off)
    if not cell or len(cell) < 4:
        return []
    sig = cell[0:2]
    count = struct.unpack_from("<H", cell, 2)[0]
    out: List[int] = []
    if sig in (b"lf", b"lh"):
        for i in range(count):
            off = 4 + i * 8
            if off + 4 > len(cell):
                break
            out.append(struct.unpack_from("<I", cell, off)[0])
    elif sig == b"li":
        for i in range(count):
            off = 4 + i * 4
            if off + 4 > len(cell):
                break
            out.append(struct.unpack_from("<I", cell, off)[0])
    elif sig == b"ri":
        for i in range(count):
            off = 4 + i * 4
            if off + 4 > len(cell):
                break
            sub_off = struct.unpack_from("<I", cell, off)[0]
            out.extend(_iter_subkey_offsets(raw, sub_off, depth + 1))
    return out


def _read_vk(raw: bytes, rel_off: int) -> Optional[tuple[str, Any]]:
    cell = _cell_bytes(raw, rel_off)
    if not cell or len(cell) < 20 or cell[0:2] != b"vk":
        return None
    name_len, data_len, data_off, vtype, flags = struct.unpack_from("<HIIII", cell, 2)
    flags_lo = flags & 0xFFFF
    name = _decode_name(cell[20:20 + name_len], bool(flags_lo & 0x0001)) if name_len else "(Default)"
    is_inline = bool(data_len & 0x80000000)
    actual_len = data_len & 0x7FFFFFFF
    if actual_len == 0:
        data_bytes = b""
    elif is_inline and actual_len <= 4:
        data_bytes = struct.pack("<I", data_off)[:actual_len]
    else:
        data_cell = _cell_bytes(raw, data_off)
        if not data_cell:
            data_bytes = b""
        else:
            data_bytes = data_cell[:actual_len]

    if vtype in (1, 2):  # REG_SZ, REG_EXPAND_SZ
        val: Any = data_bytes.decode("utf-16le", "ignore").rstrip("\x00")
    elif vtype == 4 and len(data_bytes) >= 4:  # REG_DWORD
        val = struct.unpack_from("<I", data_bytes, 0)[0]
    elif vtype == 11 and len(data_bytes) >= 8:  # REG_QWORD
        val = struct.unpack_from("<Q", data_bytes, 0)[0]
    else:
        val = data_bytes
    return name, val


def _read_key_values(raw: bytes, nk: Dict[str, Any]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    vc = nk.get("val_count") or 0
    vlist_off = nk.get("val_list_off") or 0
    if not vc or vlist_off == 0xFFFFFFFF:
        return out
    vlist = _cell_bytes(raw, vlist_off)
    if not vlist:
        return out
    for i in range(min(vc, len(vlist) // 4)):
        vk_off = struct.unpack_from("<I", vlist, i * 4)[0]
        parsed = _read_vk(raw, vk_off)
        if parsed:
            out[parsed[0]] = parsed[1]
    return out


def _find_key(raw: bytes, key_path: str) -> Optional[Dict[str, Any]]:
    if len(raw) < _HBIN_BASE + 128 or raw[0:4] != b"regf":
        return None
    root_off = struct.unpack_from("<I", raw, 36)[0]
    cur = _parse_nk(raw, root_off)
    if cur is None:
        return None
    parts = [p for p in key_path.replace("/", "\\").split("\\") if p]
    for part in parts:
        target = part.lower()
        nxt = None
        for sub_off in _iter_subkey_offsets(raw, cur["subkey_list_off"]):
            sub_nk = _parse_nk(raw, sub_off)
            if sub_nk and sub_nk["name"].lower() == target:
                nxt = sub_nk
                break
        if nxt is None:
            return None
        cur = nxt
    return cur


def read_hive_values(raw: bytes, key_path: str) -> Dict[str, Any]:
    """Read all values of ``key_path`` inside a raw ``regf`` hive buffer."""
    nk = _find_key(raw, key_path)
    if nk is None:
        return {}
    return _read_key_values(raw, nk)


def iter_hive_subkeys(raw: bytes, key_path: str) -> List[Dict[str, Any]]:
    """Return ``[{"_key": name, ...values}]`` for direct subkeys of ``key_path``."""
    nk = _find_key(raw, key_path)
    if nk is None:
        return []
    out: List[Dict[str, Any]] = []
    for sub_off in _iter_subkey_offsets(raw, nk["subkey_list_off"]):
        sub_nk = _parse_nk(raw, sub_off)
        if not sub_nk:
            continue
        vals = _read_key_values(raw, sub_nk)
        vals["_key"] = sub_nk["name"]
        out.append(vals)
    return out


def parse_amcache_entries(raw: bytes, max_entries: int = 1000) -> List[Dict[str, Any]]:
    """Extract executed/installed file metadata (path, SHA-1, publisher, version)
    from a Windows ``Amcache.hve`` binary hive."""
    if len(raw) < _HBIN_BASE + 128 or raw[0:4] != b"regf":
        return []
    entries: List[Dict[str, Any]] = []
    seen = set()

    # Windows 10/11: Root\InventoryApplicationFile
    for item in iter_hive_subkeys(raw, r"InventoryApplicationFile"):
        if len(entries) >= max_entries:
            break
        path = str(item.get("LowerCaseLongPath") or item.get("Path") or "").strip()
        if not path or path.lower() in seen:
            continue
        seen.add(path.lower())
        fid = str(item.get("FileId") or "")
        # FileId in Win10+ is "0000<40-hex-sha1>"
        sha1 = fid[4:] if (fid.startswith("0000") and len(fid) == 44) else fid
        entries.append({
            "path": path,
            "executable": ntpath.basename(path),
            "sha1": sha1.lower(),
            "publisher": str(item.get("Publisher") or ""),
            "version": str(item.get("Version") or ""),
            "name": str(item.get("Name") or ntpath.basename(path)),
            "link_date": str(item.get("LinkDate") or ""),
        })

    # Windows 7/8 fallback: Root\File\<volume>\<file_id>
    if not entries:
        file_nk = _find_key(raw, "File")
        if file_nk:
            for vol_off in _iter_subkey_offsets(raw, file_nk["subkey_list_off"]):
                vol_nk = _parse_nk(raw, vol_off)
                if not vol_nk:
                    continue
                for f_off in _iter_subkey_offsets(raw, vol_nk["subkey_list_off"]):
                    if len(entries) >= max_entries:
                        break
                    fnk = _parse_nk(raw, f_off)
                    if not fnk:
                        continue
                    vals = _read_key_values(raw, fnk)
                    path = str(vals.get("15") or vals.get("LowerCaseLongPath") or "").strip()
                    if not path or path.lower() in seen:
                        continue
                    seen.add(path.lower())
                    sha1 = str(vals.get("101") or "")
                    entries.append({
                        "path": path,
                        "executable": ntpath.basename(path),
                        "sha1": sha1.lstrip("0").lower() if sha1.startswith("0000") else sha1.lower(),
                        "publisher": str(vals.get("c") or ""),
                        "version": str(vals.get("5") or ""),
                        "name": ntpath.basename(path),
                        "link_date": "",
                    })
    return entries
