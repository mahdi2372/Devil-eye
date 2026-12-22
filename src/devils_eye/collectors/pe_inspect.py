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

_PE_MEMO: Dict[Tuple[str, int, int, bool], Dict[str, Any]] = {}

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
    "NtQueueApcThread",
    "SetThreadContext",
    "NtUnmapViewOfSection",
    "ZwUnmapViewOfSection",
    "NtMapViewOfSection",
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


def _build_prefilter(patterns: Sequence[Tuple[str, Tuple[bytes, ...], re.Pattern[bytes]]]):
    out = []
    for label, anchors, pat in patterns:
        pairs = []
        for anc in anchors:
            a = anc.lower()
            pairs.append((a, a.decode("latin1").encode("utf-16-le")))
        out.append((label, tuple(pairs), pat))
    return out


_CHEAT_ANCHORED = _build_prefilter([
    ("libil2cpp", (b"libil2cpp",), re.compile(rb"libil2cpp")),
    ("hd-player", (b"hd-player",), re.compile(rb"hd-player(?:\.exe)?")),
    ("dnplayer", (b"dnplayer", b"ldplayer"), re.compile(rb"dnplayer(?:\.exe)?|ldplayer")),
    ("smartgaga", (b"projecttitan", b"androidprocess", b"titanengine"), re.compile(rb"projecttitan(?:\.exe)?|androidprocess(?:\.exe)?|titanengine")),
    ("freefire", (b"freefire", b"free fire", b"free\tfire", b"free  fire", b"com.dts.freefire"), re.compile(rb"free\s*fire|com\.dts\.freefire")),
    ("aimbot", (b"aimbot", b"aimlock", b"silent", b"aim "), re.compile(rb"\baimbot\b|\baimlock\b|\bsilent\s*aim\b|\baim\s*neck\b|\baim\s*head\b")),
    ("headshot", (b"headshot", b"headtrick"), re.compile(rb"\bheadshot\b|\bdrag\s*headshot\b|\bheadtrick\b")),
    ("aimfov", (b"aimfov", b"aim fov", b"fov"), re.compile(rb"\baim\s*fov\b|\baimfov\b|\bfov\s*circle\b")),
    ("norecoil", (b"recoil",), re.compile(rb"\bno\s*recoil\b|\bnorecoil\b|\bzero\s*recoil\b")),
    ("chams", (b"chams", b"antenna"), re.compile(rb"\bchams\b|\bantenna\s*head\b")),
    ("wallhack", (b"wallhack", b"esp "), re.compile(rb"\bwallhack\b|\besp\s*(?:box|line|skeleton|name)\b")),
    ("magic_bullet", (b"magic",), re.compile(rb"magic\s*bullet")),
    ("aob_scan", (b"aob",), re.compile(rb"\baob\s*scan\b|\baobscan\b|\baob\s*replace\b")),
    ("antiban", (b"antiban", b"anti-ban", b"anti_ban", b"anti ban", b"bypass", b"stream mode"), re.compile(rb"\banti[-_ ]?ban\b|\buid\s*bypass\b|\bemulator\s*bypass\b|\bstream\s*mode\b|\bobs\s*bypass\b")),
    ("ff_panel", (b"ff panel", b"panel vip", b"xiter", b"ffh4x", b"regedit ff"), re.compile(rb"\bff\s*panel\b|\bpanel\s*vip\b|\bxiter\b|\bffh4x\b|\bregedit\s*ff\b")),
    ("speedhack", (b"speedhack", b"speed hack", b"fake lag", b"fast reload"), re.compile(rb"\bspeed\s*hack\b|\bspeedhack\b|\bfake\s*lag\b|\bfast\s*reload\b")),
    ("memory_lib", (b"vamemory", b"swed32", b"swed64", b"memory.dll", b"memlib", b"costura.memory"), re.compile(rb"\b(?:vamemory|swed32|swed64|memory\.dll|memlib)\b|costura\.memory")),
    ("hook_lib", (b"minhook", b"kiero", b"blackbone", b"manualmap"), re.compile(rb"\b(?:minhook|kiero|blackbone|manualmap)\b")),
    ("imgui", (b"imgui.ini", b"dear imgui"), re.compile(rb"imgui\.ini|dear imgui")),
])

_AUTH_ANCHORED = _build_prefilter([
    ("keyauth_domain", (b"keyauth.",), re.compile(rb"keyauth\.(win|cc|uk|com|org|net)")),
    ("keyauth_api", (b"keyauth",), re.compile(rb"keyauthapp|keyauth\.win|keyauth\.api|keyauth::api|keyauth_wrapper|api/1\.[0-9]/[^\r\n]{0,80}keyauth")),
    ("keyauth_symbol", (b"keyauth",), re.compile(rb"\bkeyauth\b")),
    ("authgg", (b"auth.gg", b"authgg"), re.compile(rb"\bauth\.gg\b|api\.auth\.gg|\bauthgg\b")),
    ("cheat_auth_sdk", (b"sentinelauth", b"skidauth", b"cryptauth", b"hyperauth", b"lockauth"), re.compile(rb"\b(sentinelauth|skidauth|cryptauth|hyperauth|lockauth)\b")),
])

_DOTNET_PACKER_ANCHORED = _build_prefilter([
    ("ConfuserEx", (b"confusedbyattribute", b"confuserex"), re.compile(rb"confusedbyattribute|confuserex")),
    (".NET Reactor", (b"netreactor", b"reactor"), re.compile(rb"netreactor|__staticarrayinittypesize[^\r\n]{0,40}reactor")),
    ("SmartAssembly", (b"smartassembly",), re.compile(rb"powered by smartassembly")),
    ("Costura.Fody", (b"costura.",), re.compile(rb"costura\.[a-z0-9_.-]+\.(dll|exe)\.compressed")),
    ("PyArmor", (b"__pyarmor__", b"pyarmor_runtime"), re.compile(rb"__pyarmor__|pyarmor_runtime")),
])


def _find_window(buf: bytes, anc: bytes, pat: re.Pattern[bytes], u16: bool = False) -> bool:
    idx = buf.find(anc)
    if idx < 0:
        return False
    pad_before = 240 if u16 else 128
    pad_after = 192 if u16 else 96
    tries = 0
    while idx >= 0:
        lo = 0 if idx < pad_before else idx - pad_before
        chunk = buf[lo : idx + len(anc) + pad_after]
        if u16:
            chunk = chunk.replace(b"\x00", b"")
        if pat.search(chunk):
            return True
        tries += 1
        if tries >= 48:
            return bool(pat.search(buf.replace(b"\x00", b"") if u16 else buf))
        idx = buf.find(anc, idx + 1)
    return False


def _match_anchored(s_low: bytes, t_low: bytes, defs) -> List[str]:
    hits: List[str] = []
    for label, anc_pairs, pat in defs:
        matched = False
        for a, au in anc_pairs:
            if _find_window(s_low, a, pat, u16=False) or _find_window(s_low, au, pat, u16=True):
                matched = True
                break
            if t_low and (_find_window(t_low, a, pat, u16=False) or _find_window(t_low, au, pat, u16=True)):
                matched = True
                break
        if matched:
            hits.append(label)
    return hits


def match_custom_signatures(
    sample_low: bytes,
    tail_low: bytes = b"",
    raw_sample: bytes = b"",
    raw_tail: bytes = b"",
) -> List[Dict[str, Any]]:
    rules = load_custom_signatures()
    if not rules:
        return []
    aob_s = raw_sample or sample_low
    aob_t = raw_tail or tail_low
    hits: List[Dict[str, Any]] = []
    for rule in rules:
        matched: List[str] = []
        for s in rule.get("strings") or []:
            sb = s.lower().encode("utf-8", "ignore")
            su = s.lower().encode("utf-16-le", "ignore")
            if sb in sample_low or su in sample_low or (tail_low and (sb in tail_low or su in tail_low)):
                matched.append(s)
        for hx in rule.get("hex_patterns") or []:
            if match_hex_aob(aob_s, hx) or (aob_t and match_hex_aob(aob_t, hx)):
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
    if len(data) > 128 * 1024:
        data = data[: 128 * 1024]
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


def inspect_pe(path: str, max_bytes: int = 12 * 1024 * 1024, scan_strings: bool = True) -> Dict[str, Any]:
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
    mkey: Optional[Tuple[str, int, int, bool]] = None
    try:
        p = Path(path)
        if not p.is_file():
            return info
        st = p.stat()
        st_size = st.st_size
        info["size"] = st_size
        if st_size < 128:
            return info
        mkey = (str(p).lower(), int(st_size), int(st.st_mtime_ns), bool(scan_strings))
        if mkey in _PE_MEMO:
            return dict(_PE_MEMO[mkey])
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

    # Also check .NET 6/7/8/9 single-file apphost bundles only on CLR / scan_strings binaries
    dotnet_runtime_hint = info["is_dotnet"]
    if not dotnet_runtime_hint and scan_strings:
        dotnet_runtime_hint = (
            b"Microsoft.NETCore.App" in blob
            or b"System.Windows.Forms" in blob
            or b"Guna.UI2" in blob
            or b"VAMemory" in blob
            or b"costura." in blob
            or (tail and b"Microsoft.NETCore.App" in tail)
        )
        if dotnet_runtime_hint and (b"Microsoft.NETCore.App" in blob or b"System.Windows.Forms" in blob):
            info["is_dotnet"] = True

    s_low = b""
    t_low = b""
    if info["is_dotnet"] or scan_strings:
        scan_win = 10 * 1024 * 1024 if info["is_dotnet"] else 4 * 1024 * 1024
        s_low = blob[:scan_win].lower()
        t_low = tail.lower() if tail else b""
        for packer_name in _match_anchored(s_low, t_low, _DOTNET_PACKER_ANCHORED):
            if packer_name not in packers:
                packers.append(packer_name)

    if dotnet_runtime_hint:
        has_win32_mod = any(
            m in s_low for m in (
                b"\x00kernel32\x00", b"\x00kernel32.dll\x00",
                b"\x00ntdll\x00", b"\x00ntdll.dll\x00",
                b"\x00user32\x00", b"\x00user32.dll\x00",
            )
        )
        dotnet_rw: List[str] = []
        dotnet_inj: List[str] = []
        dotnet_inp: List[str] = []
        for api_set, target in (
            (MEMORY_RW_APIS, dotnet_rw),
            (INJECTION_APIS, dotnet_inj),
            (INPUT_HOOK_APIS, dotnet_inp),
        ):
            for fname in api_set:
                f_low = fname.lower()
                needle = b"\x00" + f_low.encode("ascii") + b"\x00"
                u16_needle = f_low.encode("utf-16-le")
                if needle in s_low or u16_needle in s_low or (t_low and needle in t_low):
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

    # Keyword & Auth-SDK scan (literal prefiltered memmem — skips regexes unless triggered)
    if scan_strings:
        info["cheat_keywords"] = _match_anchored(s_low, t_low, _CHEAT_ANCHORED)

        auth_hits = _match_anchored(s_low, t_low, _AUTH_ANCHORED)
        if ntpath.basename(path).lower().startswith("keyauth") and "keyauth_dll" not in auth_hits:
            auth_hits.append("keyauth_dll")
        info["auth_sdk_hits"] = auth_hits
        scan_win_raw = 10 * 1024 * 1024 if info["is_dotnet"] else 4 * 1024 * 1024
        info["custom_sig_hits"] = match_custom_signatures(s_low, t_low, blob[:scan_win_raw], tail)

    if mkey is not None and len(_PE_MEMO) < 2048:
        _PE_MEMO[mkey] = dict(info)
    return info
