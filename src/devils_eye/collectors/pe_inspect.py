"""Read-only static PE (Portable Executable) inspector.

Pure Python (stdlib-only) analyzer for Windows EXE/DLL binaries. Extracts
metadata used by detection rules to catch packed loaders, memory-injection
panels, Free Fire emulator cheat tools, and masquerading binaries without
executing anything or touching process memory.
"""

from __future__ import annotations

import json
import math
import ntpath
import os
import re
import struct
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..core.config import find_bundled

PACKER_SECTION_HINTS = {
    "upx0": "UPX",
    "upx1": "UPX",
    "upx2": "UPX",
    ".vmp0": "VMProtect",
    ".vmp1": "VMProtect",
    ".vmp2": "VMProtect",
    ".themida": "Themida",
    ".winlice": "Themida/WinLicense",
    ".enigma1": "Enigma",
    ".enigma2": "Enigma",
    ".aspack": "ASPack",
    ".adata": "ASPack",
    ".nsp0": "NsPack",
    ".nsp1": "NsPack",
    ".petite": "Petite",
    ".packed": "GenericPacker",
    "confuser": "ConfuserEx",
}

MEMORY_RW_APIS = {
    "OpenProcess",
    "NtOpenProcess",
    "ReadProcessMemory",
    "NtReadVirtualMemory",
    "WriteProcessMemory",
    "NtWriteVirtualMemory",
    "VirtualAllocEx",
    "VirtualProtectEx",
}

INJECTION_APIS = {
    "CreateRemoteThread",
    "CreateRemoteThreadEx",
    "NtCreateThreadEx",
    "RtlCreateUserThread",
    "QueueUserAPC",
    "SetThreadContext",
}

INPUT_HOOK_APIS = {
    "GetAsyncKeyState",
    "mouse_event",
    "SendInput",
    "keybd_event",
    "SetWindowsHookExA",
    "SetWindowsHookExW",
}

KERNEL_DANGEROUS_APIS = {
    "MmMapIoSpace",
    "MmMapIoSpaceEx",
    "MmCopyVirtualMemory",
    "ZwMapViewOfSection",
    "ZwOpenSection",
    "KeStackAttachProcess",
    "PsLookupProcessByProcessId",
    "ObRegisterCallbacks",
    "PsSetCreateProcessNotifyRoutine",
    "PsSetCreateProcessNotifyRoutineEx",
    "IoCreateSymbolicLink",
}

CHEAT_STRING_PATTERNS = [
    ("libil2cpp", re.compile(rb"libil2cpp", re.I)),
    ("hd-player", re.compile(rb"hd-player(?:\.exe)?", re.I)),
    ("dnplayer", re.compile(rb"dnplayer(?:\.exe)?|ldplayer", re.I)),
    ("smartgaga", re.compile(rb"projecttitan(?:\.exe)?|androidprocess(?:\.exe)?|titanengine", re.I)),
    ("freefire", re.compile(rb"free\s*fire|com\.dts\.freefire", re.I)),
    ("aimbot", re.compile(rb"\baimbot\b|\baimlock\b|\bsilent\s*aim\b|\baim\s*neck\b|\baim\s*head\b", re.I)),
    ("headshot", re.compile(rb"\bheadshot\b|\bdrag\s*headshot\b|\bheadtrick\b", re.I)),
    ("aimfov", re.compile(rb"\baim\s*fov\b|\baimfov\b|\bfov\s*circle\b", re.I)),
    ("norecoil", re.compile(rb"\bno\s*recoil\b|\bnorecoil\b|\bzero\s*recoil\b", re.I)),
    ("chams", re.compile(rb"\bchams\b|\bantenna\s*head\b", re.I)),
    ("wallhack", re.compile(rb"\bwallhack\b|\besp\s*(box|line|skeleton|name)\b", re.I)),
    ("magic_bullet", re.compile(rb"magic\s*bullet", re.I)),
    ("aob_scan", re.compile(rb"\baob\s*scan\b|\baobscan\b|\baob\s*replace\b", re.I)),
    ("antiban", re.compile(rb"\banti[-_ ]?ban\b|\buid\s*bypass\b|\bemulator\s*bypass\b|\bstream\s*mode\b|\bobs\s*bypass\b", re.I)),
    ("ff_panel", re.compile(rb"\bff\s*panel\b|\bpanel\s*vip\b|\bxiter\b|\bffh4x\b|\bregedit\s*ff\b", re.I)),
    ("speedhack", re.compile(rb"\bspeed\s*hack\b|\bspeedhack\b|\bfake\s*lag\b|\bfast\s*reload\b", re.I)),
    ("memory_lib", re.compile(rb"\b(VAMemory|Swed32|Swed64|Memory\.dll|MemLib)\b|costura\.memory", re.I)),
    ("imgui", re.compile(rb"imgui\.ini|dear imgui", re.I)),
]

DOTNET_PACKER_MARKERS = [
    ("ConfuserEx", re.compile(rb"ConfusedByAttribute|ConfuserEx", re.I)),
    (".NET Reactor", re.compile(rb"NETReactor|__StaticArrayInitTypeSize.*Reactor", re.I)),
    ("SmartAssembly", re.compile(rb"Powered by SmartAssembly", re.I)),
    ("Costura.Fody", re.compile(rb"costura\.[a-z0-9_.-]+\.(dll|exe)\.compressed", re.I)),
    ("PyArmor", re.compile(rb"__pyarmor__|pyarmor_runtime", re.I)),
]

AUTH_SDK_PATTERNS = [
    ("keyauth_domain", re.compile(rb"keyauth\.(win|cc|uk|com|org|net)", re.I)),
    ("keyauth_api", re.compile(rb"KeyAuthApp|KeyAuth\.Win|KeyAuth\.api|KeyAuth::api|keyauth_wrapper|api/1\.[0-9]/.*keyauth", re.I)),
    ("keyauth_symbol", re.compile(rb"\bKeyAuth\b", re.I)),
    ("authgg", re.compile(rb"\bauth\.gg\b|api\.auth\.gg|\bAuthGG\b", re.I)),
    ("cheat_auth_sdk", re.compile(rb"\b(sentinelauth|skidauth|cryptauth|hyperauth|lockauth)\b", re.I)),
]

KNOWN_MASQUERADE_ORIGINALS = {
    "svchost.exe", "lsass.exe", "csrss.exe", "services.exe", "winlogon.exe",
    "explorer.exe", "rundll32.exe", "cmd.exe", "conhost.exe", "taskhostw.exe",
    "runtimebroker.exe", "smartscreen.exe", "hd-player.exe", "dnplayer.exe",
}

PROXY_DLL_NAMES = {
    "version.dll", "winmm.dll", "d3d9.dll", "d3d11.dll", "dxgi.dll",
    "xinput1_3.dll", "xinput1_4.dll", "dbghelp.dll", "dwmapi.dll",
    "wtsapi32.dll", "msimg32.dll", "uxtheme.dll", "imgui.dll",
}


_CUSTOM_SIG_CACHE: Optional[List[Dict[str, Any]]] = None


def load_custom_signatures() -> List[Dict[str, Any]]:
    global _CUSTOM_SIG_CACHE
    if _CUSTOM_SIG_CACHE is not None:
        return _CUSTOM_SIG_CACHE
    path = find_bundled("config", "custom_signatures.json")
    if not path:
        _CUSTOM_SIG_CACHE = []
        return _CUSTOM_SIG_CACHE
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        _CUSTOM_SIG_CACHE = list(raw.get("rules") or [])
    except (OSError, json.JSONDecodeError):
        _CUSTOM_SIG_CACHE = []
    return _CUSTOM_SIG_CACHE


def match_hex_aob(blob: bytes, hex_pattern: str) -> bool:
    """Match wildcard AOB pattern like ``'48 8B 05 ?? ?? ?? ?? 48 85 C0'``."""
    tokens = [t.strip() for t in hex_pattern.split() if t.strip()]
    if not tokens:
        return False
    regex_parts = []
    for tok in tokens:
        if tok in ("??", "?"):
            regex_parts.append(b".")
        else:
            try:
                val = int(tok, 16)
                regex_parts.append(re.escape(bytes([val])))
            except ValueError:
                return False
    pat = re.compile(b"".join(regex_parts), re.DOTALL)
    return bool(pat.search(blob))


def _compile_combined(patterns: List[Tuple[str, re.Pattern[bytes]]]) -> Tuple[re.Pattern[bytes], Dict[str, str]]:
    id_map: Dict[str, str] = {}
    parts: List[bytes] = []
    for idx, (label, pat) in enumerate(patterns):
        gid = f"p{idx}"
        id_map[gid] = label
        parts.append(f"(?P<{gid}>".encode("ascii") + pat.pattern + b")")
    return re.compile(b"|".join(parts), re.I), id_map


_COMBINED_CHEAT_RE, _CHEAT_ID_MAP = _compile_combined(CHEAT_STRING_PATTERNS)
_COMBINED_AUTH_RE, _AUTH_ID_MAP = _compile_combined(AUTH_SDK_PATTERNS)


def _scan_combined(buffers: Sequence[bytes], combined_re: re.Pattern[bytes], id_map: Dict[str, str]) -> List[str]:
    found_set = set()
    for buf in buffers:
        if not buf:
            continue
        for m in combined_re.finditer(buf):
            g = m.lastgroup
            if g:
                found_set.add(id_map[g])
    return [lbl for lbl in id_map.values() if lbl in found_set]


def match_custom_signatures(sample: bytes, utf16_ascii: bytes, tail: bytes = b"") -> List[Dict[str, Any]]:
    rules = load_custom_signatures()
    if not rules:
        return []
    hits: List[Dict[str, Any]] = []
    tail_u16 = tail.replace(b"\x00", b"") if tail else b""
    for rule in rules:
        matched: List[str] = []
        for s in rule.get("strings") or []:
            sb = s.encode("utf-8", "ignore")
            pat = re.compile(re.escape(sb), re.I)
            if pat.search(sample) or pat.search(utf16_ascii) or (tail and (pat.search(tail) or pat.search(tail_u16))):
                matched.append(s)
        for hx in rule.get("hex_patterns") or []:
            if match_hex_aob(sample, hx) or (tail and match_hex_aob(tail, hx)):
                matched.append(f"hex:{hx[:24]}")
        min_m = max(1, int(rule.get("min_matches") or 1))
        if len(matched) >= min_m:
            hits.append({
                "id": rule.get("id") or "YARA-CUSTOM",
                "name": rule.get("name") or "Custom Signature",
                "severity": float(rule.get("severity") or 7.0),
                "confidence": float(rule.get("confidence") or 0.85),
                "matched": matched,
            })
    return hits


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    # 512 KB sample measures packed/obfuscated section entropy accurately at >50x speed
    if len(data) > 512 * 1024:
        data = data[: 512 * 1024]
    counts = Counter(data)
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def _rva_to_offset(rva: int, sections: List[Tuple[int, int, int, int]]) -> Optional[int]:
    for vaddr, vsize, raw_ptr, raw_size in sections:
        span = max(vsize, raw_size)
        if vaddr <= rva < vaddr + span:
            off = raw_ptr + (rva - vaddr)
            return off if off >= 0 else None
    return None


def _read_cstr(blob: bytes, offset: int, limit: int = 128) -> str:
    if offset < 0 or offset >= len(blob):
        return ""
    end = blob.find(b"\x00", offset, min(len(blob), offset + limit))
    if end == -1:
        end = min(len(blob), offset + limit)
    return blob[offset:end].decode("ascii", "replace")


def _extract_version_strings(blob: bytes) -> Dict[str, str]:
    """Best-effort UTF-16LE VersionInfo key/value extraction without full resource walk."""
    out: Dict[str, str] = {}
    for key in ("OriginalFilename", "FileDescription", "ProductName", "CompanyName"):
        marker = key.encode("utf-16le") + b"\x00\x00"
        idx = blob.find(marker)
        if idx == -1:
            continue
        pos = idx + len(marker)
        # Skip 2-byte alignment padding / null words up to 6 bytes
        while pos < min(len(blob) - 2, idx + len(marker) + 6) and blob[pos:pos + 2] == b"\x00\x00":
            pos += 2
        end = pos
        while end + 1 < min(len(blob), pos + 160):
            if blob[end:end + 2] == b"\x00\x00":
                break
            end += 2
        val = blob[pos:end].decode("utf-16le", "ignore").strip()
        if val and all(ch.isprintable() for ch in val):
            out[key] = val
    return out


def inspect_pe(path: str, max_bytes: int = 16 * 1024 * 1024, scan_strings: bool = True) -> Dict[str, Any]:
    """Parse PE headers, sections, entropy, imports, packers, auth SDKs, and cheat keywords."""
    info: Dict[str, Any] = {
        "is_pe": False,
        "is_dll": False,
        "is_dotnet": False,
        "arch": "",
        "compile_ts": 0,
        "packers": [],
        "max_entropy": 0.0,
        "high_entropy_sections": [],
        "pyinstaller": False,
        "memory_rw_apis": [],
        "injection_apis": [],
        "input_hook_apis": [],
        "kernel_apis": [],
        "cheat_keywords": [],
        "auth_sdk_hits": [],
        "custom_sig_hits": [],
        "version_info": {},
        "masquerade_original": "",
        "size": 0,
    }
    try:
        p = Path(path)
        if not p.is_file():
            return info
        st_size = p.stat().st_size
        info["size"] = st_size
        if st_size < 128:
            return info
        with open(p, "rb") as fh:
            blob = fh.read(max_bytes)
            tail = b""
            if st_size > max_bytes:
                tail_len = min(2 * 1024 * 1024, st_size - max_bytes)
                fh.seek(max(0, st_size - tail_len))
                tail = fh.read(tail_len)
            else:
                tail = blob[-min(len(blob), 2 * 1024 * 1024):]
    except OSError:
        return info

    if len(blob) < 64 or blob[0:2] != b"MZ":
        return info
    pe_off = struct.unpack_from("<I", blob, 0x3C)[0]
    if pe_off + 24 > len(blob) or blob[pe_off:pe_off + 4] != b"PE\x00\x00":
        return info

    info["is_pe"] = True
    machine, num_sections, compile_ts, _sym, _nsym, opt_size, chars = struct.unpack_from(
        "<HHIIIHH", blob, pe_off + 4
    )
    info["compile_ts"] = int(compile_ts)
    info["is_dll"] = bool(chars & 0x2000)
    info["arch"] = {0x14C: "x86", 0x8664: "x64", 0xAA64: "arm64"}.get(machine, hex(machine))

    opt_off = pe_off + 24
    if opt_off + opt_size > len(blob) or opt_size < 2:
        return info
    magic = struct.unpack_from("<H", blob, opt_off)[0]
    is_pe64 = magic == 0x20B

    # Data directories: Import (index 1), CLR Runtime (index 14)
    dd_off = opt_off + (112 if is_pe64 else 96)
    import_rva = 0
    if dd_off + 16 <= opt_off + opt_size:
        import_rva = struct.unpack_from("<I", blob, dd_off + 8)[0]
    if dd_off + 15 * 8 <= opt_off + opt_size:
        clr_rva, clr_size = struct.unpack_from("<II", blob, dd_off + 14 * 8)
        info["is_dotnet"] = bool(clr_rva and clr_size)

    # Section headers
    sec_off = opt_off + opt_size
    sections: List[Tuple[int, int, int, int]] = []
    packers: List[str] = []
    high_ent: List[str] = []
    max_ent = 0.0
    for i in range(min(num_sections, 64)):
        off = sec_off + i * 40
        if off + 40 > len(blob):
            break
        raw_name = blob[off:off + 8].split(b"\x00", 1)[0].decode("ascii", "replace")
        vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", blob, off + 8)
        sections.append((vaddr, vsize, raw_ptr, raw_size))
        low_name = raw_name.lower()
        for hint, packer in PACKER_SECTION_HINTS.items():
            if hint in low_name and packer not in packers:
                packers.append(packer)
        if raw_ptr and raw_size and raw_ptr < len(blob):
            sec_bytes = blob[raw_ptr:min(len(blob), raw_ptr + raw_size)]
            if len(sec_bytes) >= 512:
                ent = _shannon_entropy(sec_bytes)
                max_ent = max(max_ent, ent)
                if ent >= 7.2:
                    high_ent.append(f"{raw_name or f'sec{i}'}({ent:.2f})")

    info["packers"] = packers
    info["high_entropy_sections"] = high_ent
    info["max_entropy"] = round(max_ent, 2)

    # PyInstaller marker in overlay/tail
    if b"MEI\x0c\x0b\x0a\x0b" in tail or b"PYZ\x00" in blob[:min(len(blob), 4 * 1024 * 1024)]:
        info["pyinstaller"] = True
        if "PyInstaller" not in packers:
            packers.append("PyInstaller")

    # Import table parsing (bounded)
    mem_rw: List[str] = []
    inj: List[str] = []
    inp: List[str] = []
    krn: List[str] = []
    if import_rva:
        imp_off = _rva_to_offset(import_rva, sections)
        if imp_off is not None:
            thunk_fmt = "<Q" if is_pe64 else "<I"
            thunk_step = 8 if is_pe64 else 4
            ordinal_flag = 1 << 63 if is_pe64 else 1 << 31
            seen_funcs = 0
            for idx in range(128):
                desc = imp_off + idx * 20
                if desc + 20 > len(blob):
                    break
                ilt_rva, _ts, _fwd, name_rva, iat_rva = struct.unpack_from("<IIIII", blob, desc)
                if not (ilt_rva or name_rva or iat_rva):
                    break
                table_rva = ilt_rva or iat_rva
                table_off = _rva_to_offset(table_rva, sections)
                if table_off is None:
                    continue
                for j in range(512):
                    if seen_funcs >= 1024 or table_off + j * thunk_step + thunk_step > len(blob):
                        break
                    val = struct.unpack_from(thunk_fmt, blob, table_off + j * thunk_step)[0]
                    if val == 0:
                        break
                    if val & ordinal_flag:
                        continue
                    hint_off = _rva_to_offset(val & 0x7FFFFFFF, sections)
                    if hint_off is None or hint_off + 2 >= len(blob):
                        continue
                    fname = _read_cstr(blob, hint_off + 2)
                    seen_funcs += 1
                    if fname in MEMORY_RW_APIS and fname not in mem_rw:
                        mem_rw.append(fname)
                    elif fname in INJECTION_APIS and fname not in inj:
                        inj.append(fname)
                    elif fname in INPUT_HOOK_APIS and fname not in inp:
                        inp.append(fname)
                    elif fname in KERNEL_DANGEROUS_APIS and fname not in krn:
                        krn.append(fname)

    info["memory_rw_apis"] = mem_rw
    info["injection_apis"] = inj
    info["input_hook_apis"] = inp
    info["kernel_apis"] = krn

    # .NET metadata markers & P/Invoke API extraction (C# panels rarely use native IAT)
    if info["is_dotnet"] or scan_strings:
        for packer_name, pat in DOTNET_PACKER_MARKERS:
            if packer_name not in packers and (pat.search(blob) or (tail and pat.search(tail))):
                packers.append(packer_name)
    # Also scan .NET 6/7/8/9 single-file apphost bundles where CLR DataDir == 0
    dotnet_runtime_hint = info["is_dotnet"] or bool(
        re.search(
            rb"(?:System\.Windows\.Forms|Microsoft\.NETCore\.App|Guna\.UI2|VAMemory|costura\.[a-z0-9_.-]+\.dll\.compressed)",
            blob,
            re.I,
        )
    )
    if dotnet_runtime_hint:
        if not info["is_dotnet"] and re.search(rb"Microsoft\.NETCore\.App|System\.Windows\.Forms", blob, re.I):
            info["is_dotnet"] = True
        has_win32_mod = bool(re.search(rb"\x00(?:kernel32|ntdll|user32)(?:\.dll)?\x00", blob, re.I))
        dotnet_rw: List[str] = []
        dotnet_inj: List[str] = []
        dotnet_inp: List[str] = []
        for api_set, target in (
            (MEMORY_RW_APIS, dotnet_rw),
            (INJECTION_APIS, dotnet_inj),
            (INPUT_HOOK_APIS, dotnet_inp),
        ):
            for fname in api_set:
                needle = b"\x00" + fname.encode("ascii") + b"\x00"
                if needle in blob or fname.encode("utf-16le") in blob or (tail and needle in tail):
                    target.append(fname)
        if has_win32_mod or (len(dotnet_rw) + len(dotnet_inj) + len(dotnet_inp)) >= 2:
            for fname in dotnet_rw:
                if fname not in mem_rw:
                    mem_rw.append(fname)
            for fname in dotnet_inj:
                if fname not in inj:
                    inj.append(fname)
            for fname in dotnet_inp:
                if fname not in inp:
                    inp.append(fname)

    # VersionInfo + masquerade check
    ver = _extract_version_strings(blob)
    info["version_info"] = ver
    orig = (ver.get("OriginalFilename") or "").strip().lower()
    actual = ntpath.basename(path).lower()
    if orig and actual and orig != actual and orig in KNOWN_MASQUERADE_ORIGINALS:
        info["masquerade_original"] = ver.get("OriginalFilename", "")

    # Keyword & Auth-SDK scan (single-pass combined regexes when unsigned/suspicious)
    if scan_strings:
        sample = blob[: 16 * 1024 * 1024]
        utf16_ascii = sample.replace(b"\x00", b"")
        tail_utf16 = tail.replace(b"\x00", b"") if tail else b""
        scan_bufs = (sample, utf16_ascii, tail, tail_utf16)
        info["cheat_keywords"] = _scan_combined(scan_bufs, _COMBINED_CHEAT_RE, _CHEAT_ID_MAP)

        auth_hits = _scan_combined(scan_bufs, _COMBINED_AUTH_RE, _AUTH_ID_MAP)
        if ntpath.basename(path).lower().startswith("keyauth") and "keyauth_dll" not in auth_hits:
            auth_hits.append("keyauth_dll")
        info["auth_sdk_hits"] = auth_hits
        info["custom_sig_hits"] = match_custom_signatures(sample, utf16_ascii, tail)

    return info
