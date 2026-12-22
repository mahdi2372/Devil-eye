"""Detection rule packs.

Each rule answers the mandatory format:
What was detected → Where → Which evidence → Confidence → Risk contribution.

Imported by the DetectionEngine; every rule executes in isolation.
"""

from __future__ import annotations

import ntpath
import os
import re
from typing import Dict, List

from ..collectors.helpers import COMMON_INJECTION_HOSTS, is_self_meipass, is_self_process
from ..collectors.kernel_boot import load_byovd_catalog
from ..collectors.pe_inspect import PROXY_DLL_NAMES
from ..core.config import Policy
from ..core.models import Evidence, Indicator
from ..normalization.normalizer import HostSnapshot, ProcessView
from .engine import rule

SYSTEM_MODULE_DIRS = (r"c:\windows\system32", r"c:\windows\syswow64", r"c:\windows\winsxs")
WRITABLE_SHARED_FRAGMENTS = (
    "\\users\\public\\", "\\temp\\", "\\appdata\\local\\temp",
    "\\appdata\\local\\microsoft\\windows\\inetcache", "\\_mei",
)
USER_DROP_FRAGMENTS = (
    "\\downloads\\", "\\desktop\\", "\\documents\\", "\\appdata\\roaming\\",
    "\\programdata\\",
)
SUSPICIOUS_PARENTS = (
    "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "rundll32.exe", "regsvr32.exe", "msiexec.exe",
)
KNOWN_SYSTEM_MODULES = {
    "ntdll.dll", "kernel32.dll", "kernelbase.dll", "user32.dll", "gdi32.dll",
    "advapi32.dll", "ole32.dll", "shell32.dll", "ws2_32.dll", "crypt32.dll",
}
SUSPICIOUS_TOOL_NAME_RE = re.compile(
    r"(panel|aimbot|headshot|xiter|ffh4x|injector|chams|wallhack|"
    r"bypass|spoofer|magic[-_ ]?bullet|antiban|anti[-_ ]?ban|regedit[-_ ]?vip|keyauth)",
    re.I,
)
KEYAUTH_DOMAIN_RE = re.compile(r"(keyauth\.(win|cc|uk|com|org|net)|auth\.gg)", re.I)
ANTI_CLEANER_RE = re.compile(
    r"(ccleaner|bleachbit|privazer|wise\s*disk\s*cleaner|wevtutil|deletejournal|cipher\s*/w)",
    re.I,
)
HWID_SPOOFER_RE = re.compile(
    r"(spoofer|hwid[-_ ]?chang|mac[-_ ]?chang|\btmac\b|volumeid|amidewin|kdmapper|drvmap)",
    re.I,
)
MACRO_TOOL_RE = re.compile(
    r"(autohotkey|tinytask|macrogamer|no[-_ ]?recoil.*\.ahk|\.ahk$|\.amc$|\.mgn$)",
    re.I,
)
ADB_SUSPICIOUS_CMD_RE = re.compile(
    r"(connect\s+127\.0\.0\.1|push\s+.*\.(so|apk|cfg|ini|lua)|libil2cpp|/data/local/tmp|chmod\s+777)",
    re.I,
)
ADB_LEGIT_EMULATOR_DIRS = (
    "bluestacks", "ldplayer", "memu", "nox", "gameloft", "gameloop",
    "txgameassistant", "mumu", "nemu", "android\\sdk", "platform-tools",
)
CMDLINE_PATTERNS = [
    (re.compile(r"--inject\b|/inject\b", re.I), "explicit injection flag on command line", 8.0),
    (re.compile(r"powershell.*-(e|enc|encodedcommand)\b", re.I), "encoded PowerShell command", 6.0),
    (re.compile(r"regsvr32\s+/i:https?://", re.I), "regsvr32 squiblydoo-style remote load", 8.0),
    (re.compile(r"mshta\s+(vbscript:|javascript:|https?://)", re.I), "mshta script execution", 7.0),
    (re.compile(r"rundll32(\.exe)?.*[\\/]temp[\\/].*\.dll", re.I), "rundll32 executing DLL from temp", 7.5),
    (re.compile(r"-nop(rofile)?\s+-w(indowstyle)?\s+hidden", re.I), "hidden PowerShell window", 4.0),
    (re.compile(r"(Add-MpPreference|Set-MpPreference).*(Exclusion|DisableRealtimeMonitoring)", re.I), "Defender tampering via PowerShell", 8.0),
    (re.compile(r"\bsc(\.exe)?\s+(stop|delete|config)\s+(sysmon|sysmon64|windefend)", re.I), "security telemetry service tampering", 8.5),
]


def _mk(title: str, description: str, view_or_path, evidence_ids: List[str],
        location: str = "", confidence: float = 0.0,
        include_publisher: bool = False, sha256: str = "", **extras) -> Indicator:
    if isinstance(view_or_path, ProcessView):
        path, pid, sha = view_or_path.path, view_or_path.pid, view_or_path.sha256 or sha256
        if include_publisher and view_or_path.publisher and "publisher" not in extras:
            extras["publisher"] = view_or_path.publisher
    else:
        path, pid, sha = str(view_or_path or ""), None, sha256
    return Indicator(
        rule_id="", rule_name="", category="", severity=0.0, confidence=confidence,
        title=title, description=description,
        subject_key=(sha or path).lower(), pid=pid, process_path=path, hash_sha256=sha,
        location=location or path, evidence_ids=list(evidence_ids), extras=extras,
    )


def _in_writable_shared(path: str) -> bool:
    p = (path or "").lower()
    return any(f in p for f in WRITABLE_SHARED_FRAGMENTS)


def _in_user_drop_dir(path: str) -> bool:
    p = (path or "").lower()
    return any(f in p for f in USER_DROP_FRAGMENTS)


def _in_system_dir(path: str) -> bool:
    p = (path or "").lower()
    return any(p.startswith(d) for d in SYSTEM_MODULE_DIRS)


def _sig_evidence_ids(snap: HostSnapshot, path: str) -> List[str]:
    ev = snap.signatures.get((path or "").lower())
    return [ev.id] if ev else []


def _sig_status(snap: HostSnapshot, path: str) -> tuple[bool | None, str, str]:
    ev = snap.signatures.get((path or "").lower())
    if not ev:
        return None, "", ""
    return ev.data.get("chain_valid"), ev.data.get("publisher") or "", ev.id


# ==========================================================================
# Process integrity
# ==========================================================================

@rule(
    "DE-PROC-001", "Unsigned executable outside trusted directories",
    "process_integrity", 4.0, 0.6,
    what="A running executable has no valid Authenticode signature and lives outside trusted OS directories.",
    where="Process inventory (path of the image).",
    evidence="Process evidence + Authenticode status evidence for the same path.",
    risk="Weak on its own; gains weight only when corroborated (modules, PE anomalies, network, telemetry).",
)
def unsigned_executable(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    for view in snap.processes.values():
        if is_self_process(view.pid, view.path):
            continue
        if view.signed is not False:
            continue
        if policy.in_trusted_directory(view.path) or not view.path:
            continue
        ev_ids = view.evidence_ids + _sig_evidence_ids(snap, view.path)
        out.append(_mk(
            f"Unsigned executable: {view.name}",
            f"'{view.path}' is running without a valid signature (pid {view.pid}).",
            view, ev_ids, confidence=0.6, include_publisher=True,
        ))
    return out


@rule(
    "DE-PROC-002", "Executable running from world-writable/shared location",
    "process_integrity", 6.0, 0.7,
    what="Code executes from Users\\Public, Temp, INetCache, or PyInstaller _MEI staging — classic dropper/panel staging areas.",
    where="Process inventory + file path.",
    evidence="Process evidence; path string; signature status when present.",
    risk="Medium: legitimate installers sometimes stage here, so confidence stays moderate.",
)
def executable_in_writable_shared(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    for view in snap.processes.values():
        if is_self_process(view.pid, view.path):
            continue
        if view.path and _in_writable_shared(view.path):
            ev_ids = view.evidence_ids + _sig_evidence_ids(snap, view.path)
            out.append(_mk(
                f"Executable staged in writable location: {view.name}",
                f"'{view.path}' (pid {view.pid}) runs from a staging/temp directory.",
                view, ev_ids, confidence=0.7, include_publisher=True,
            ))
    return out


@rule(
    "DE-PROC-003", "Unsigned 3rd-party executable running from user or portable folder",
    "process_integrity", 4.5, 0.65,
    what="An unsigned 3rd-party executable runs from Downloads, Desktop, Documents, AppData, or outside standard install roots.",
    where="Process inventory + Authenticode signature verification.",
    evidence="Process evidence + signature evidence.",
    risk="Low-medium alone (portable tools exist); escalates strongly when paired with PE packer, overlay, or injection traits.",
)
def third_party_user_executable(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    for view in snap.processes.values():
        if is_self_process(view.pid, view.path):
            continue
        if view.signed is not False or not view.path:
            continue
        low = view.path.lower()
        if policy.in_trusted_directory(low) or _in_writable_shared(low):
            continue
        in_standard_root = low.startswith((
            "c:\\windows\\", "c:\\program files\\", "c:\\program files (x86)\\",
        ))
        if _in_user_drop_dir(low) or not in_standard_root:
            ev_ids = view.evidence_ids + _sig_evidence_ids(snap, view.path)
            out.append(_mk(
                f"Unsigned 3rd-party executable: {view.name}",
                f"'{view.path}' (pid {view.pid}) is an unsigned 3rd-party binary in a user/portable path.",
                view, ev_ids, confidence=0.65, include_publisher=True,
            ))
    return out


# ==========================================================================
# Ancestry / command line / Free Fire ADB & Overlays
# ==========================================================================

@rule(
    "DE-ANC-001", "Protected process launched by a scripting/shell host",
    "ancestry", 6.0, 0.65,
    what="The protected game/emulator was started by cmd/powershell/wscript/mshta instead of its normal launcher.",
    where="Process tree (parent→child relation).",
    evidence="Process evidence for both parent and child.",
    risk="Medium-high for games/emulators; cheat loaders frequently boot games through a shell.",
)
def suspicious_parent_of_protected(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    for view in snap.protected_processes():
        parent_name = view.parent_path.rsplit("\\", 1)[-1].lower()
        if parent_name in SUSPICIOUS_PARENTS:
            parent = snap.find_process_by_path(view.parent_path)
            ev_ids = view.evidence_ids + (parent.evidence_ids if parent else [])
            out.append(_mk(
                f"Protected process '{view.name}' launched by {parent_name}",
                f"Parent '{view.parent_path}' → child '{view.path}'.",
                view, ev_ids, confidence=0.65, parent=view.parent_path,
            ))
    return out


@rule(
    "DE-CMD-001", "Suspicious command-line pattern",
    "command_line", 5.0, 0.7,
    what="Command line matches known injection/obfuscation/tampering/living-off-the-land patterns.",
    where="Process command line (process inventory / Sysmon EID1 / Security 4688).",
    evidence="Process evidence carrying the raw command line.",
    risk="Varies by pattern; encoded PowerShell alone is low, explicit --inject or Defender tampering is high.",
)
def cmdline_patterns(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    for view in snap.processes.values():
        cmdline = view.cmdline or ""
        if not cmdline:
            continue
        for pattern, label, severity in CMDLINE_PATTERNS:
            if pattern.search(cmdline):
                ind = _mk(
                    f"Command-line indicator: {label}",
                    f"'{cmdline[:400]}' on pid {view.pid}.",
                    view, view.evidence_ids, location=view.path, confidence=0.7,
                )
                ind.severity = severity
                out.append(ind)
    return out


@rule(
    "DE-FF-001", "Transparent topmost overlay or Free Fire panel window",
    "process_integrity", 7.5, 0.8,
    what="A 3rd-party process owns a transparent topmost overlay window or a window titled as a cheat/panel tool.",
    where="Top-level window enumeration (user32.EnumWindows).",
    evidence="Overlay window metadata + owning process evidence.",
    risk="High: external ESP/aimbot panels draw WS_EX_TOPMOST+WS_EX_LAYERED+WS_EX_TRANSPARENT overlays or panel GUIs.",
)
def panel_or_overlay_window(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    for ov in snap.overlays:
        d = ov.data
        pid = d.get("pid")
        proc = snap.processes.get(pid) if pid else snap.find_process_by_path(d.get("process_path") or "")
        if proc and proc.signed is True and not d.get("title_match"):
            # Signed vendor overlays (e.g. Discord/NVIDIA GeForce Experience) are dampened / skipped unless explicit panel title
            continue
        title = d.get("title") or "(untitled overlay)"
        conf = 0.88 if d.get("title_match") else 0.75
        ev_ids = [ov.id] + (proc.evidence_ids if proc else [])
        target = proc or (d.get("process_path") or d.get("process_name") or title)
        out.append(_mk(
            f"Panel/overlay window detected: {d.get('process_name') or title}",
            f"Window '{title}' (exstyle={d.get('exstyle')}, topmost={d.get('topmost')}, "
            f"transparent_layered={d.get('transparent_layered')}).",
            target, ev_ids, location=d.get("process_path") or title, confidence=conf,
            include_publisher=bool(proc),
        ))
    return out


@rule(
    "DE-FF-002", "Suspicious ADB or emulator-bridge tampering",
    "command_line", 7.0, 0.75,
    what="ADB executed from a non-emulator/staging folder, ran mod-push commands, or an unsigned tool holds a local ADB socket.",
    where="Process inventory + command lines + TCP connections (ports 5037/5555-5585).",
    evidence="Process/command-line/network evidence.",
    risk="High: Free Fire emulator panels often push modified libil2cpp.so or connect directly over local ADB ports.",
)
def suspicious_adb_bridge(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    adb_ports = {str(p) for p in range(5555, 5586)} | {"5037"}
    for view in snap.processes.values():
        low_name = (view.name or "").lower()
        low_path = (view.path or "").lower()
        if low_name == "adb.exe":
            is_legit_dir = any(d in low_path for d in ADB_LEGIT_EMULATOR_DIRS)
            cmd_hit = bool(ADB_SUSPICIOUS_CMD_RE.search(view.cmdline or ""))
            if (not is_legit_dir and view.signed is not True) or cmd_hit:
                out.append(_mk(
                    "Suspicious ADB bridge execution",
                    f"'{view.path}' cmd='{view.cmdline[:250]}' (signed={view.signed}).",
                    view, view.evidence_ids + _sig_evidence_ids(snap, view.path),
                    confidence=0.8 if cmd_hit else 0.7, include_publisher=True,
                ))
        elif view.signed is False and view.network:
            adb_conns = []
            for n in view.network:
                rem = str(n.data.get("remote") or "")
                if rem.startswith(("127.0.0.1:", "::1:")) and rem.rsplit(":", 1)[-1] in adb_ports:
                    adb_conns.append(n)
            if adb_conns:
                out.append(_mk(
                    f"Unsigned tool targeting local emulator ADB port: {view.name}",
                    f"'{view.path}' connected to local ADB endpoint {adb_conns[0].data.get('remote')}.",
                    view, view.evidence_ids + [c.id for c in adb_conns],
                    location=str(adb_conns[0].data.get("remote")), confidence=0.8,
                    include_publisher=True,
                ))
    return out


# ==========================================================================
# Module / DLL integrity
# ==========================================================================

@rule(
    "DE-MOD-001", "Unsigned module loaded into the protected process",
    "module_integrity", 8.0, 0.85,
    what="A DLL without a valid signature is mapped into the protected game/emulator.",
    where="Module inventory of the protected process.",
    evidence="Module evidence (path/base/size) + signature evidence.",
    risk="High: injected cheat DLLs are typically unsigned or stolen-signed.",
)
def unsigned_module_in_protected(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    for view in snap.protected_processes():
        for mod in view.modules:
            d = mod.data
            if d.get("signed") is False:
                out.append(_mk(
                    f"Unsigned module in protected process: {d.get('name')}",
                    f"'{d.get('module_path')}' mapped into '{view.path}' (pid {view.pid}).",
                    view, [mod.id] + _sig_evidence_ids(snap, d.get("module_path") or ""),
                    location=d.get("module_path") or "", confidence=0.85,
                    publisher=d.get("publisher") or "",
                ))
    return out


@rule(
    "DE-MOD-002", "System module masquerading (wrong path)",
    "module_integrity", 9.0, 0.9,
    what="A module carries the name of a core Windows DLL but is loaded from outside System32/SysWOW64.",
    where="Module inventory; path vs. canonical system directories.",
    evidence="Module evidence with path + name; catalog of canonical locations.",
    risk="Very high: ntdll/kernel32 can only legitimately come from system directories.",
)
def module_masquerade(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    for view in snap.processes.values():
        for mod in view.modules:
            d = mod.data
            name = (d.get("name") or "").lower()
            mpath = d.get("module_path") or ""
            if name in KNOWN_SYSTEM_MODULES and mpath and not _in_system_dir(mpath):
                out.append(_mk(
                    f"Masquerading system module: {name}",
                    f"'{mpath}' loaded into '{view.path}' but genuine {name} lives in System32.",
                    view, [mod.id], location=mpath, confidence=0.9,
                ))
    return out


@rule(
    "DE-MOD-003", "Module loaded from temp/public directory",
    "module_integrity", 5.0, 0.7,
    what="A DLL is mapped from a staging directory into any process.",
    where="Module inventory.",
    evidence="Module evidence (path).",
    risk="Medium: updaters do this occasionally; corroborate before escalation.",
)
def module_from_writable_shared(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    seen = set()
    for view in snap.processes.values():
        for mod in view.modules:
            mpath = mod.data.get("module_path") or ""
            if mpath and _in_writable_shared(mpath) and mpath.lower() not in seen:
                seen.add(mpath.lower())
                out.append(_mk(
                    f"Module staged in writable location: {mod.data.get('name')}",
                    f"'{mpath}' mapped into '{view.path}'.",
                    view, [mod.id] + _sig_evidence_ids(snap, mpath),
                    location=mpath, confidence=0.7,
                    publisher=mod.data.get("publisher") or "",
                ))
    return out


@rule(
    "DE-MOD-004", "Unsigned 3rd-party or proxy-sideloaded DLL detected",
    "module_integrity", 6.5, 0.75,
    what="An unsigned 3rd-party DLL or known proxy-sideload DLL (version.dll/d3d11.dll/xinput1_3.dll/imgui.dll) was loaded from a non-OS folder or staged on disk.",
    where="Loaded process modules + staging directory sweep.",
    evidence="Module evidence or staged DLL artifact + Authenticode signature.",
    risk="Medium-high: Free Fire panels frequently deploy proxy DLLs or custom helper DLLs alongside portable EXEs.",
)
def third_party_or_proxy_dll(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    seen = set()
    for view in snap.processes.values():
        if view.protected:
            continue  # already handled by DE-MOD-001
        for mod in view.modules:
            d = mod.data
            mpath = d.get("module_path") or ""
            mname = (d.get("name") or ntpath.basename(mpath)).lower()
            if not mpath or d.get("signed") is not False or _in_system_dir(mpath):
                continue
            is_proxy = mname in PROXY_DLL_NAMES
            in_drop = _in_user_drop_dir(mpath)
            if not (is_proxy or in_drop):
                continue
            key = mpath.lower()
            pe_hit = snap.pe_files.get(key) or {}
            has_susp_pe = bool(pe_hit.get("cheat_keywords") or pe_hit.get("auth_sdk_hits") or pe_hit.get("injection_apis"))
            if not is_proxy and not has_susp_pe and any(
                vendor in key for vendor in (
                    "\\appdata\\local\\discord\\",
                    "\\appdata\\local\\programs\\microsoft vs code\\",
                    "\\appdata\\local\\google\\",
                    "\\appdata\\local\\microsoft\\",
                    "\\programdata\\github\\",
                )
            ):
                continue
            if key in seen:
                continue
            seen.add(key)
            reason = "known proxy/sideload DLL" if is_proxy else "unsigned 3rd-party DLL in user folder"
            out.append(_mk(
                f"3rd-party DLL ({reason}): {mname}",
                f"'{mpath}' loaded into '{view.path}' (pid {view.pid}).",
                view, [mod.id] + _sig_evidence_ids(snap, mpath),
                location=mpath, confidence=0.85 if is_proxy else 0.7,
                publisher=d.get("publisher") or "",
            ))
    for art in snap.artifacts:
        d = art.data
        if d.get("artifact") != "staged_binary" or d.get("ext") != ".dll":
            continue
        if d.get("signed") is True:
            continue
        apath = d.get("path") or ""
        aname = (d.get("name") or "").lower()
        key = apath.lower()
        if not apath or key in seen:
            continue
        pe = d.get("pe") or {}
        if aname in PROXY_DLL_NAMES or pe.get("cheat_keywords") or pe.get("injection_apis") or pe.get("packers"):
            seen.add(key)
            out.append(_mk(
                f"Suspicious staged 3rd-party DLL: {d.get('name')}",
                f"Unsigned DLL staged at '{apath}' (proxy={aname in PROXY_DLL_NAMES}, pe_hits={pe.get('cheat_keywords') or pe.get('packers')}).",
                apath, [art.id], location=apath, confidence=0.75,
                publisher=d.get("publisher") or "",
            ))
    return out


# ==========================================================================
# Static PE / Free Fire Panel Binary Analysis
# ==========================================================================

def _evidence_for_path(snap: HostSnapshot, path: str) -> tuple[ProcessView | str, List[str], bool | None, str, str]:
    low = (path or "").lower()
    view = snap.find_process_by_path(low)
    ev_ids: List[str] = []
    signed: bool | None = view.signed if view else None
    pub = view.publisher if view else ""
    sha = view.sha256 if view else ""
    if view:
        ev_ids.extend(view.evidence_ids)
    sig = snap.signatures.get(low)
    if sig:
        ev_ids.append(sig.id)
        if signed is None:
            signed = sig.data.get("chain_valid")
        if not pub:
            pub = sig.data.get("publisher") or ""
        if not sha:
            sha = sig.data.get("sha256") or sig.hash_sha256 or ""
    for art in snap.artifacts:
        if art.data.get("artifact") == "staged_binary" and (art.data.get("path") or "").lower() == low:
            ev_ids.append(art.id)
            if signed is None:
                signed = art.data.get("signed")
            if not pub:
                pub = art.data.get("publisher") or ""
            if not sha:
                sha = art.data.get("sha256") or art.hash_sha256 or ""
    return (view or path), list(dict.fromkeys(ev_ids)), signed, pub, sha


@rule(
    "DE-PE-001", "Packed, high-entropy, or PyInstaller-bundled unsigned binary",
    "file_integrity", 6.0, 0.75,
    what="An unsigned EXE/DLL exhibits packer/protector sections (UPX/VMProtect/Themida/Enigma), PyInstaller bundling, or high section entropy (>=7.2).",
    where="Static PE header and section analysis.",
    evidence="Signature / staged binary PE inspection evidence.",
    risk="Medium-high: Free Fire panel EXEs are routinely packed with UPX, VMProtect, ConfuserEx, or PyInstaller.",
)
def packed_unsigned_pe(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    for path, pe in snap.pe_files.items():
        if not pe.get("is_pe") or is_self_meipass(path) or is_self_process(path=path):
            continue
        packers = pe.get("packers") or []
        high_ent = pe.get("high_entropy_sections") or []
        if not packers and not high_ent:
            continue
        target, ev_ids, signed, pub, sha = _evidence_for_path(snap, path)
        if signed is True or not ev_ids:
            continue
        details = []
        if packers:
            details.append("packers=" + ",".join(packers))
        if high_ent:
            details.append("entropy=" + ",".join(high_ent[:3]))
        out.append(_mk(
            f"Packed/obfuscated unsigned binary: {ntpath.basename(path)}",
            f"'{path}' ({'; '.join(details)}).",
            target, ev_ids, location=path, confidence=0.8 if packers else 0.7,
            include_publisher=isinstance(target, ProcessView), sha256=sha, publisher=pub,
        ))
    return out


@rule(
    "DE-PE-002", "PE imports injection/memory APIs, cheat keywords, or masquerades",
    "file_integrity", 7.5, 0.8,
    what="An unsigned EXE/DLL imports process-injection/memory-manipulation APIs, contains Free Fire panel/cheat indicators, or masquerades OriginalFilename.",
    where="Static PE import table, VersionInfo, and string metadata.",
    evidence="Signature / staged binary PE inspection evidence.",
    risk="High: direct static fingerprint of external memory panels, DLL injectors, or disguised loaders.",
)
def suspicious_pe_capabilities(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    for path, pe in snap.pe_files.items():
        if not pe.get("is_pe") or is_self_meipass(path) or is_self_process(path=path):
            continue
        target, ev_ids, signed, pub, sha = _evidence_for_path(snap, path)
        if signed is True or not ev_ids:
            continue
        mem_rw = set(pe.get("memory_rw_apis") or [])
        inj = set(pe.get("injection_apis") or [])
        inp = pe.get("input_hook_apis") or []
        kw = pe.get("cheat_keywords") or []
        masq = pe.get("masquerade_original") or ""

        cross_proc = bool(mem_rw & {"OpenProcess", "NtOpenProcess", "WriteProcessMemory", "NtWriteVirtualMemory"})
        has_write = bool(mem_rw & {"WriteProcessMemory", "NtWriteVirtualMemory"}) or (
            "VirtualAllocEx" in mem_rw and bool(mem_rw & {"OpenProcess", "NtOpenProcess"})
        )
        has_rw_input = bool(mem_rw & {"ReadProcessMemory", "NtReadVirtualMemory", "OpenProcess"}) and bool(inp)
        # Benign Go/CLR/GUI binaries often import SetThreadContext/QueueUserAPC/VirtualAllocEx
        # for internal runtime/heap/GC use; require OpenProcess/WriteProcessMemory or keywords.
        remote_inj = inj & {"CreateRemoteThread", "CreateRemoteThreadEx", "NtCreateThreadEx", "RtlCreateUserThread"}
        eff_inj = (
            sorted(inj)
            if (
                (remote_inj and (cross_proc or "VirtualAllocEx" in mem_rw or kw or masq))
                or (inj and (cross_proc or kw or masq))
            )
            else []
        )
        signals = []
        if masq:
            signals.append(f"masquerades OriginalFilename='{masq}'")
        if kw:
            signals.append("keywords=" + ",".join(kw[:5]))
        if eff_inj:
            signals.append("injection_apis=" + ",".join(eff_inj[:4]))
        if has_write or has_rw_input:
            signals.append("memory_apis=" + ",".join(sorted(mem_rw)[:4]))
        if not signals:
            continue

        conf = 0.9 if (masq or len(kw) >= 2 or (kw and (has_write or eff_inj))) else 0.8 if (kw or eff_inj) else 0.72
        sev = 8.5 if (masq or (kw and (has_write or eff_inj))) else 7.5
        ind = _mk(
            f"Suspicious panel/cheat PE traits: {ntpath.basename(path)}",
            f"'{path}' — {'; '.join(signals)}.",
            target, ev_ids, location=path, confidence=conf,
            include_publisher=isinstance(target, ProcessView), sha256=sha, publisher=pub,
        )
        ind.severity = sev
        out.append(ind)
    return out


@rule(
    "DE-AUTH-001", "KeyAuth or cheat licensing/auth SDK detected",
    "file_integrity", 8.0, 0.9,
    what="An EXE, DLL, or DNS lookup references KeyAuth (keyauth.win/.cc/.uk), Auth.gg, or similar panel authentication SDKs.",
    where="Static PE/UTF-16 string inspection, loaded/staged DLLs, and DNS client cache / Sysmon EID 22.",
    evidence="PE inspection evidence, DLL inventory, or DNS telemetry.",
    risk="High: Free Fire panels and paid cheat loaders rely heavily on KeyAuth / Auth.gg license verification.",
)
def keyauth_or_auth_sdk(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    seen = set()
    # 1) Static PE / binary hits (both EXE & DLL)
    for path, pe in snap.pe_files.items():
        if not pe.get("is_pe") or is_self_meipass(path) or is_self_process(path=path):
            continue
        hits = pe.get("auth_sdk_hits") or []
        if not hits:
            continue
        target, ev_ids, signed, pub, sha = _evidence_for_path(snap, path)
        if signed is True or not ev_ids:
            continue
        seen.add(path.lower())
        out.append(_mk(
            f"KeyAuth / panel auth SDK detected in {ntpath.basename(path)}",
            f"'{path}' matched auth SDK indicators ({', '.join(hits)}).",
            target, ev_ids, location=path,
            confidence=0.92 if any("domain" in h or "api" in h or "dll" in h for h in hits) else 0.8,
            include_publisher=isinstance(target, ProcessView), sha256=sha, publisher=pub,
        ))
    # 2) Loaded DLLs explicitly named keyauth*.dll
    for view in snap.processes.values():
        for mod in view.modules:
            mpath = mod.data.get("module_path") or ""
            mname = (mod.data.get("name") or ntpath.basename(mpath)).lower()
            if mname.startswith("keyauth") and mpath.lower() not in seen and mod.data.get("signed") is not True:
                seen.add(mpath.lower())
                out.append(_mk(
                    f"KeyAuth DLL loaded: {mname}",
                    f"'{mpath}' loaded into '{view.path}' (pid {view.pid}).",
                    view, [mod.id] + _sig_evidence_ids(snap, mpath),
                    location=mpath, confidence=0.92,
                    publisher=mod.data.get("publisher") or "",
                ))
    # 3) DNS Cache & Sysmon EID 22 lookups to KeyAuth / Auth.gg
    for dns in snap.dns_cache:
        entry = str(dns.data.get("dns_entry") or "")
        if KEYAUTH_DOMAIN_RE.search(entry):
            out.append(_mk(
                f"DNS cache contains cheat-auth domain: {entry}",
                f"Local DNS cache resolved '{entry}' → {dns.data.get('dns_data') or ''}.",
                entry, [dns.id], location=entry, confidence=0.85,
            ))
    for ev in snap.events:
        if ev.data.get("event_id") == 22 and "Sysmon" in ev.source:
            fields = ev.data.get("fields") or {}
            qname = str(fields.get("QueryName") or "")
            if KEYAUTH_DOMAIN_RE.search(qname):
                img = fields.get("Image") or qname
                view = snap.find_process_by_path(img)
                out.append(_mk(
                    f"Process queried cheat-auth domain: {qname}",
                    f"'{img}' queried DNS for '{qname}' (results: {fields.get('QueryResults') or ''}).",
                    view or img, [ev.id], location=qname, confidence=0.9,
                ))
    return out


# ==========================================================================
# Memory integrity (metadata only)
# ==========================================================================

@rule(
    "DE-MEM-001", "Executable private memory in protected or host process",
    "memory_integrity", 8.0, 0.78,
    what="MEM_PRIVATE region with execute protection — classic shellcode, manual-map, or PE-injection shape.",
    where="Virtual memory region metadata of protected games/emulators and injection host processes.",
    evidence="Memory region evidence (base/size/state/protect).",
    risk="High for protected emulators and non-JIT Windows host processes (e.g. notepad/svchost/dllhost/regsvr32).",
)
def rwx_private_memory(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    for view in snap.processes.values():
        flagged = [m for m in view.memory_regions if m.data.get("suspicious")]
        if not flagged:
            continue
        roles = {m.data.get("target_role") or ("protected" if view.protected else "") for m in flagged}
        is_host = "host_target" in roles or view.name.lower() in COMMON_INJECTION_HOSTS
        is_user_3p = "user_3p" in roles and not view.pe_info.get("is_dotnet") and view.signed is not True
        if view.protected or is_host:
            out.append(_mk(
                f"{len(flagged)} executable private region(s) in {view.name}",
                "Private (not image-backed) memory with execute rights — possible PE/shellcode injection.",
                view, [m.id for m in flagged],
                location=flagged[0].data.get("base") or "",
                confidence=0.82 if is_host else 0.78,
                region_count=len(flagged),
            ))
        elif is_user_3p and len(flagged) >= 2:
            out.append(_mk(
                f"{len(flagged)} RWX private region(s) in unsigned native EXE {view.name}",
                "Unsigned non-.NET user EXE has multiple RWX private regions (possible unpacked/decrypted PE payload).",
                view, [m.id for m in flagged],
                location=flagged[0].data.get("base") or "",
                confidence=0.72,
                region_count=len(flagged),
            ))
    return out


@rule(
    "DE-MEM-002", "Thread start address outside any module",
    "memory_integrity", 9.0, 0.85,
    what="A thread begins executing at an address not backed by a mapped image — injected thread.",
    where="Thread metadata of protected processes and injection host processes.",
    evidence="Thread evidence (tid/start_address/backing module).",
    risk="Very high: legitimate threads start inside ntdll/CLR/loader stubs.",
)
def thread_start_outside_image(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    for view in snap.processes.values():
        if not (view.protected or view.name.lower() in COMMON_INJECTION_HOSTS):
            continue
        bad = [t for t in view.threads if t.data.get("backed_by_image") is False]
        for t in bad:
            out.append(_mk(
                f"Injected-thread indicator in {view.name} (tid {t.data.get('tid')})",
                f"Start address {t.data.get('start_address')} has no backing module.",
                view, [t.id], location=str(t.data.get("start_address")), confidence=0.85,
            ))
    return out


# ==========================================================================
# Signatures
# ==========================================================================

@rule(
    "DE-SIG-001", "Broken/tampered Authenticode signature",
    "signature", 8.0, 0.9,
    what="Signature validation failed (HashMismatch/NotTrusted/Revoked) for a running image.",
    where="Authenticode verification result for the file path.",
    evidence="Signature evidence (status, publisher, chain validity).",
    risk="High: a *broken* signature (vs. absent) usually means a modified binary.",
)
def broken_signature(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    for path, ev in snap.signatures.items():
        status = ev.data.get("status") or ""
        if status in ("HashMismatch", "NotTrusted", "Revoked"):
            view = snap.find_process_by_path(path) or path
            out.append(_mk(
                f"Signature integrity failure: {path.rsplit(chr(92), 1)[-1]}",
                f"Authenticode status '{status}' for '{path}'.",
                view, [ev.id], location=path, confidence=0.9,
                publisher=ev.data.get("publisher") or "",
            ))
    return out


# ==========================================================================
# Drivers / services / tasks / WMI / persistence
# ==========================================================================

@rule(
    "DE-DRV-001", "Driver with invalid or missing signature",
    "driver", 10.0, 0.9,
    what="A kernel driver is unsigned or fails integrity checks.",
    where="Driver inventory + CodeIntegrity operational events.",
    evidence="Driver evidence + CodeIntegrity 3033/3034 events when present.",
    risk="Critical: ring-0 code can read/write any game memory.",
)
def bad_driver_signature(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    for drv in snap.drivers:
        d = drv.data
        if d.get("virtual_crashdump"):
            continue  # DE-KRN-005 verifies the backing System32\drivers\*.sys file directly
        status = d.get("signature_status") or ""
        if d.get("signed") is False or status in ("HashMismatch", "NotSigned", "NotTrusted", "Revoked"):
            ci_events = [e.id for e in snap.events
                         if e.data.get("channel", "").startswith("Microsoft-Windows-CodeIntegrity")
                         and str(e.data.get("event_id")) in ("3033", "3034")
                         and (d.get("image_path") or "").lower() in str(e.data.get("fields")).lower()]
            out.append(_mk(
                f"Driver signature failure: {d.get('name')}",
                f"'{d.get('image_path')}' status='{status or 'NotSigned'}', state={d.get('state')}.",
                d.get("image_path") or "", [drv.id] + ci_events,
                location=d.get("image_path") or "", confidence=0.9,
                publisher=d.get("publisher") or "",
            ))
    return out


@rule(
    "DE-SVC-001", "Service pointing at unsigned binary in writable path",
    "service", 8.0, 0.8,
    what="An installed service runs an unsigned binary from Temp/Public/AppData.",
    where="Service configuration (ImagePath).",
    evidence="Service evidence + signature evidence for the image path.",
    risk="High: persistence with SYSTEM start.",
)
def service_in_writable_path(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    for svc in snap.services:
        d = svc.data
        path = d.get("image_path") or ""
        if path and _in_writable_shared(path) and d.get("signed") is not True:
            out.append(_mk(
                f"Suspicious service: {d.get('name')}",
                f"Service '{d.get('name')}' runs '{path}' (start={d.get('start')}, user={d.get('user')}).",
                path, [svc.id] + _sig_evidence_ids(snap, path), location=path, confidence=0.8,
                publisher=d.get("publisher") or "",
            ))
    return out


@rule(
    "DE-TASK-001", "Scheduled task executing from temp",
    "scheduled_task", 7.0, 0.75,
    what="A scheduled task's action runs a binary staged in Temp/AppData temp.",
    where="Task Scheduler registrations (XML / TaskCache).",
    evidence="Task evidence (actions string).",
    risk="High: common fileless persistence.",
)
def task_from_temp(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    for task in snap.tasks:
        actions = task.data.get("actions") or ""
        exe = actions.split(";")[0].strip().strip('"').split(" ")[0] if actions else ""
        if exe and _in_writable_shared(exe):
            out.append(_mk(
                f"Scheduled task staged in temp: {task.data.get('name')}",
                f"Task '{task.data.get('path')}' executes '{actions[:300]}'.",
                exe, [task.id], location=exe, confidence=0.75,
            ))
    return out


@rule(
    "DE-WMI-001", "WMI permanent subscription with script consumer",
    "wmi", 7.0, 0.7,
    what="A __EventFilter is permanently bound to an ActiveScript/CommandLine consumer.",
    where="WMI repository (root\\subscription).",
    evidence="Filter/consumer/binding evidence.",
    risk="High: fileless persistence used by real intrusions.",
)
def wmi_subscription(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    consumers = [w for w in snap.wmi_subscriptions if w.data.get("type") == "consumer"]
    bindings = [w for w in snap.wmi_subscriptions if w.data.get("type") == "binding"]
    for c in consumers:
        ctype = c.data.get("consumer_type") or ""
        if ctype in ("ActiveScriptEventConsumer", "CommandLineEventConsumer"):
            ev_ids = [c.id] + [b.id for b in bindings if c.data.get("name") in str(b.data)]
            out.append(_mk(
                f"WMI script consumer: {c.data.get('name')}",
                f"{ctype} bound permanently in {c.data.get('namespace')}.",
                c.data.get("command") or ctype, ev_ids,
                location=f"{c.data.get('namespace')}\\{c.data.get('name')}", confidence=0.7,
            ))
    return out


@rule(
    "DE-PERS-001", "Run key pointing at writable/shared location",
    "persistence", 7.0, 0.8,
    what="An autorun (Run/RunOnce) value starts a binary from Temp/Public/AppData.",
    where="HKLM/HKCU Run keys.",
    evidence="Registry evidence (hive/key/value/data).",
    risk="High: boots with the user session on every logon.",
)
def run_key_writable_path(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    for ev in snap.persistence:
        if ev.data.get("category") != "run_key":
            continue
        data = (ev.data.get("data") or "").strip().strip('"')
        exe = data.split(" ")[0]
        if exe and _in_writable_shared(exe):
            out.append(_mk(
                f"Run-key persistence from staging dir: {ev.data.get('value')}",
                f"{ev.data.get('hive')}\\{ev.data.get('key')} → '{data}'.",
                exe, [ev.id], location=f"{ev.data.get('hive')}\\{ev.data.get('key')}", confidence=0.8,
            ))
    return out


@rule(
    "DE-PERS-002", "IFEO debugger hijack",
    "persistence", 9.0, 0.9,
    what="Image File Execution Options sets a Debugger for an image — execution redirection.",
    where=r"HKLM\...\Image File Execution Options\<image>.",
    evidence="Registry evidence for the IFEO subkey.",
    risk="Very high when the debugger path is not a trusted debugger (especially on the protected game).",
)
def ifeo_debugger(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    for ev in snap.persistence:
        if ev.data.get("category") not in ("ifeo", "ifeo_debugger") or ev.data.get("value") != "Debugger":
            continue
        target = ev.data.get("key", "").rsplit("\\", 1)[-1]
        debugger = ev.data.get("data") or ""
        trusted = debugger.lower().startswith(("c:\\windows\\system32", "c:\\windows\\syswow64"))
        if not trusted:
            conf = 0.95 if policy.is_protected_name(target) else 0.8
            out.append(_mk(
                f"IFEO Debugger hijack on {target}",
                f"'{target}' will launch '{debugger}' instead of itself.",
                debugger, [ev.id], location=ev.data.get("key", ""), confidence=conf,
            ))
    return out


@rule(
    "DE-PERS-003", "AppInit_DLLs configured",
    "persistence", 7.0, 0.75,
    what="AppInit_DLLs loads a DLL into every GUI process at startup.",
    where=r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Windows.",
    evidence="Registry evidence.",
    risk="High: global injection primitive (mostly disabled on modern Windows, still a red flag).",
)
def appinit_dlls(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    for ev in snap.persistence:
        if ev.data.get("category") == "appinit_dlls" and (ev.data.get("data") or "").strip():
            out.append(_mk(
                f"AppInit_DLLs configured: {ev.data.get('value')}",
                f"Value '{ev.data.get('data')}' injects into every GUI process.",
                ev.data.get("data") or "", [ev.id],
                location=f"{ev.data.get('hive')}\\{ev.data.get('key')}", confidence=0.75,
            ))
    return out


# ==========================================================================
# Network correlation
# ==========================================================================

@rule(
    "DE-NET-001", "Unsigned/staged process with established outbound connection",
    "network", 6.0, 0.7,
    what="A process whose binary is unsigned or staged in a temp dir holds an ESTABLISHED connection.",
    where="TCP connection table joined with process + signature data.",
    evidence="Network evidence + process + signature evidence.",
    risk="Medium-high: C2/auth server for panel loaders; benign portable tools can false-positive → dampening applied.",
)
def suspicious_network(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    for view in snap.processes.values():
        if not view.network:
            continue
        staged = _in_writable_shared(view.path)
        if view.signed is False or staged:
            established = [n for n in view.network if str(n.data.get("state", "")).upper() == "ESTABLISHED"
                           and not str(n.data.get("remote", "")).startswith(("127.", "0.0.0.0", "::1"))]
            if established:
                remotes = ", ".join(n.data.get("remote", "") for n in established[:3])
                out.append(_mk(
                    f"Outbound connection from {'staged' if staged else 'unsigned'} process {view.name}",
                    f"'{view.path}' → {remotes}.",
                    view, view.evidence_ids + [n.id for n in established],
                    location=remotes, confidence=0.7, include_publisher=True,
                ))
    return out


# ==========================================================================
# Telemetry corroboration (Sysmon / Security / Defender / CodeIntegrity)
# ==========================================================================

@rule(
    "DE-TEL-001", "CreateRemoteThread into the protected process",
    "telemetry", 9.0, 0.85,
    what="Sysmon EID 8: another process created a thread inside the protected game/emulator.",
    where="Microsoft-Windows-Sysmon/Operational.",
    evidence="Event evidence (EID 8) with source/target images.",
    risk="Very high: the canonical DLL/shellcode injection signal.",
)
def sysmon_remote_thread(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    protected_paths = {p.path.lower() for p in snap.protected_processes() if p.path}
    for ev in snap.events:
        if ev.data.get("event_id") != 8 or "Sysmon" not in ev.source:
            continue
        fields = ev.data.get("fields") or {}
        target = (fields.get("TargetImage") or "").lower()
        if target in protected_paths or policy.is_protected_name(target):
            out.append(_mk(
                f"Remote thread into protected process from {str(fields.get('SourceImage','')).rsplit(chr(92),1)[-1]}",
                f"{fields.get('SourceImage')} → {fields.get('TargetImage')} "
                f"(StartAddress {fields.get('StartAddress')}).",
                fields.get("TargetImage") or "", [ev.id],
                location=str(fields.get("StartAddress")), confidence=0.85,
            ))
    return out


@rule(
    "DE-TEL-002", "High-rights process access to the protected process",
    "telemetry", 7.0, 0.7,
    what="Sysmon EID 10: a process opened the game/emulator with VM_WRITE/ALL_ACCESS/VM_OPERATION rights.",
    where="Microsoft-Windows-Sysmon/Operational.",
    evidence="Event evidence (EID 10) GrantedAccess.",
    risk="High: write access to game/emulator memory is the cheat primitive.",
)
def sysmon_process_access(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    protected_paths = {p.path.lower() for p in snap.protected_processes() if p.path}
    write_bits = (0x1FFFFF, 0x1F0FFF, 0x0020, 0x0800 | 0x0020)
    for ev in snap.events:
        if ev.data.get("event_id") != 10 or "Sysmon" not in ev.source:
            continue
        fields = ev.data.get("fields") or {}
        target = (fields.get("TargetImage") or "").lower()
        if target not in protected_paths and not policy.is_protected_name(target):
            continue
        try:
            granted = int(str(fields.get("GrantedAccess", "0")), 16)
        except ValueError:
            granted = 0
        if granted in write_bits or (granted & 0x0020) or (granted & 0x0008 and granted & 0x0010):
            out.append(_mk(
                f"Write/memory handle on protected process by {str(fields.get('SourceImage','')).rsplit(chr(92),1)[-1]}",
                f"GrantedAccess={fields.get('GrantedAccess')} from {fields.get('SourceImage')}.",
                fields.get("TargetImage") or "", [ev.id], confidence=0.7,
            ))
    return out


@rule(
    "DE-TEL-003", "Defender detection references an observed binary",
    "telemetry", 8.0, 0.8,
    what="Microsoft Defender flagged a path that also appears in our process/service/persistence/artifact evidence.",
    where="Defender Operational / Get-MpThreatDetection.",
    evidence="Defender detection evidence + matching process/service/persistence/artifact evidence.",
    risk="High: independent security product corroborates our findings.",
)
def defender_corroboration(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    observed_paths = {v.path.lower() for v in snap.processes.values() if v.path}
    observed_paths |= {(s.data.get("image_path") or "").lower() for s in snap.services if s.data.get("image_path")}
    observed_paths |= {(a.data.get("path") or "").lower() for a in snap.artifacts if a.data.get("path")}
    observed_paths |= {(p.process_path or "").lower() for p in snap.persistence if p.process_path}

    for ev in snap.defender:
        if ev.data.get("component") != "defender_detection":
            continue
        raw_path = ev.data.get("path") or ""
        if not raw_path:
            continue
        candidates = [p.strip().lower() for p in raw_path.split(";") if p.strip()]
        matched_ids = [ev.id]
        for cand in candidates:
            # Defender prefixes resources with file:_C:\... or containerfile:...
            norm = cand.split(":", 1)[-1].lstrip("_") if cand.startswith(("file:", "containerfile:")) else cand
            if norm in observed_paths or any(norm.endswith(op) or op in norm for op in observed_paths if op):
                view = snap.find_process_by_path(norm)
                if view:
                    matched_ids.extend(view.evidence_ids)
                out.append(_mk(
                    f"Defender detection overlaps observed artifact: {ev.data.get('threat')}",
                    f"Defender flagged '{raw_path}' (action={ev.data.get('action')}).",
                    view or norm, matched_ids, location=norm, confidence=0.85,
                ))
                break
    return out


@rule(
    "DE-DEF-001", "Microsoft Defender exclusion on user-writable path or executable extension",
    "telemetry", 7.0, 0.85,
    what="Windows Defender excludes Downloads, Desktop, Temp, Public, drive roots, or .exe/.dll extensions from scanning.",
    where="Get-MpPreference / HKLM\\...\\Windows Defender\\Exclusions.",
    evidence="Defender exclusion telemetry evidence.",
    risk="High: Free Fire panel loaders routinely instruct users to add Defender exclusions for Downloads/Temp/.exe.",
)
def defender_suspicious_exclusion(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    for ev in snap.defender:
        if ev.data.get("component") != "defender_exclusion":
            continue
        kind = ev.data.get("exclusion_kind") or ""
        val = (ev.data.get("value") or "").strip()
        low = val.lower()
        suspicious = False
        if kind == "extension" and low.lstrip(".") in ("exe", "dll", "sys", "bat", "ps1"):
            suspicious = True
        elif kind in ("path", "process"):
            low_dir = low.rstrip("\\") + "\\"
            if (
                _in_writable_shared(low_dir)
                or _in_user_drop_dir(low_dir)
                or "\\appdata\\" in low_dir
                or low in ("c:\\", "d:\\", "e:\\", "c:", "d:", "*")
                or SUSPICIOUS_TOOL_NAME_RE.search(low)
            ):
                suspicious = True
        if suspicious:
            out.append(_mk(
                f"Risky Defender {kind} exclusion: {val}",
                f"Defender excludes '{val}' from inspection.",
                val, [ev.id], location=val, confidence=0.85,
            ))
    return out


@rule(
    "DE-TEL-004", "Audit log cleared or Defender real-time protection disabled",
    "telemetry", 8.5, 0.9,
    what="Windows Security/System audit logs were cleared (EID 1102/104) or Defender Real-Time Protection was disabled (EID 5001).",
    where="Security, System, and Microsoft-Windows-Windows Defender/Operational EVTX channels.",
    evidence="Windows Event Log anti-forensic / security-tamper event record.",
    risk="Very high: clearing event logs or turning off Defender is a strong indicator of PC-check evasion or loader prep.",
)
def telemetry_tamper_events(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    for ev in snap.events:
        ch = (ev.data.get("channel") or "").lower()
        eid = ev.data.get("event_id")
        if ch == "security" and eid in (1102, 4719):
            out.append(_mk(
                f"Security audit log tamper (Event ID {eid})",
                ev.data.get("message") or f"Security log event {eid} at {ev.data.get('time_created') or ''}.",
                "SecurityEventLog", [ev.id], location=f"Security#{eid}", confidence=0.92,
            ))
        elif ch == "system" and eid == 104:
            out.append(_mk(
                "Windows event log cleared (System Event ID 104)",
                ev.data.get("message") or f"System log cleared at {ev.data.get('time_created') or ''}.",
                "SystemEventLog", [ev.id], location="System#104", confidence=0.92,
            ))
        elif "windows defender" in ch and eid == 5001:
            out.append(_mk(
                "Microsoft Defender Real-Time Protection disabled (Event ID 5001)",
                ev.data.get("message") or f"Defender real-time protection turned off at {ev.data.get('time_created') or ''}.",
                "WinDefend", [ev.id], location="Defender#5001", confidence=0.9,
            ))
    return out


# ==========================================================================
# Kernel, Boot, UEFI Secure Boot, HVCI, BYOVD & Cross-View Rootkit Checks
# ==========================================================================

@rule(
    "DE-KRN-001", "Boot configuration integrity weakened (TESTSIGNING / NOINTEGRITYCHECKS)",
    "driver", 8.5, 0.9,
    what="BCD boot options or SystemStartOptions enable TESTSIGNING, NOINTEGRITYCHECKS, DEBUG, or disable NX.",
    where="bcdedit /enum {current} and HKLM\\SYSTEM\\CurrentControlSet\\Control\\SystemStartOptions.",
    evidence="Boot configuration telemetry evidence.",
    risk="Very high: unsigned kernel cheat drivers and rootkits rely on TESTSIGNING or disabled integrity checks.",
)
def boot_integrity_weakened(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    for ev in snap.defender:
        comp = ev.data.get("component") or ""
        if comp == "boot_config":
            bad = []
            for k in ("testsigning", "nointegritychecks", "debug"):
                if str(ev.data.get(k, "")).lower() in ("yes", "on", "true", "1"):
                    bad.append(f"{k}={ev.data.get(k)}")
            if str(ev.data.get("nx", "")).lower() == "alwaysoff":
                bad.append("nx=AlwaysOff")
            if "disable_integrity_checks" in str(ev.data.get("loadoptions", "")).lower():
                bad.append("DISABLE_INTEGRITY_CHECKS")
            if bad:
                out.append(_mk(
                    f"Boot integrity weakened: {', '.join(bad)}",
                    f"bcdedit reports weakened kernel enforcement ({', '.join(bad)}).",
                    "BootConfiguration", [ev.id], location="BCD\\{current}", confidence=0.92,
                ))
        elif comp == "start_options":
            opts = str(ev.data.get("options") or "").upper()
            hits = [tok for tok in ("TESTSIGNING", "NOINTEGRITYCHECKS", "DISABLE_INTEGRITY_CHECKS") if tok in opts]
            if hits:
                out.append(_mk(
                    f"Kernel StartOptions flag: {', '.join(hits)}",
                    f"Active kernel SystemStartOptions contains: '{opts}'.",
                    "BootConfiguration", [ev.id], location="SystemStartOptions", confidence=0.9,
                ))
    return out


@rule(
    "DE-KRN-002", "UEFI Secure Boot disabled or Legacy BIOS firmware",
    "driver", 2.5, 0.85,
    what="UEFI Secure Boot is disabled or system booted in Legacy BIOS without UEFI Secure Boot verification.",
    where="Confirm-SecureBootUEFI / SecureBoot\\State / FirmwareType.",
    evidence="UEFI Secure Boot telemetry evidence.",
    risk="Low posture signal alone (common on custom PCs), but lowers boot-chain assurance when combined with unsigned drivers.",
)
def secure_boot_disabled(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    for ev in snap.defender:
        if ev.data.get("component") != "uefi_secure_boot":
            continue
        fw = ev.data.get("firmware_type") or ""
        sb = ev.data.get("secure_boot_enabled")
        if sb is False or fw == "Legacy BIOS":
            out.append(_mk(
                f"Boot posture: Secure Boot disabled ({fw})",
                f"Firmware={fw}, SecureBoot={sb}, TPM={ev.data.get('tpm')}.",
                "UEFI_SecureBoot", [ev.id], location="UEFI/SecureBoot", confidence=0.85,
            ))
    return out


@rule(
    "DE-KRN-003", "HVCI (Memory Integrity) or Vulnerable Driver Blocklist disabled",
    "driver", 2.5, 0.8,
    what="Hypervisor-Protected Code Integrity (HVCI) or Microsoft Vulnerable Driver Blocklist is disabled.",
    where="Win32_DeviceGuard / HKLM\\SYSTEM\\CurrentControlSet\\Control\\DeviceGuard & CI\\Config.",
    evidence="Code Integrity / DeviceGuard telemetry evidence.",
    risk="Low posture signal alone (gaming PCs/emulators sometimes turn HVCI off), but enables BYOVD attacks.",
)
def hvci_or_blocklist_disabled(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    for ev in snap.defender:
        if ev.data.get("component") != "code_integrity_hvci_elam":
            continue
        hvci = ev.data.get("hvci_running")
        blk = ev.data.get("vulnerable_driver_blocklist")
        issues = []
        if hvci is False:
            issues.append("HVCI=off")
        if blk is False:
            issues.append("VulnerableDriverBlocklist=off")
        if issues:
            out.append(_mk(
                f"Code Integrity posture: {', '.join(issues)}",
                f"DeviceGuard/CI status: {', '.join(issues)}, ELAM={ev.data.get('elam_drivers')}.",
                "CodeIntegrityPosture", [ev.id], location="DeviceGuard\\HVCI", confidence=0.8,
            ))
    return out


@rule(
    "DE-KRN-004", "BYOVD vulnerable kernel driver or memory-mapping driver detected",
    "driver", 9.5, 0.92,
    what="A documented BYOVD vulnerable driver (e.g. iqvw64e/RTCore64/WinRing0/dbutil) or non-Microsoft .sys importing MmMapIoSpace/MmCopyVirtualMemory is present.",
    where="Driver inventory + static .sys PE imports + BYOVD catalog.",
    evidence="Driver evidence + static PE/SHA-256 inspection.",
    risk="Critical: BYOVD drivers grant arbitrary Ring-0 physical/virtual memory read-write to bypass anti-cheat.",
)
def byovd_vulnerable_driver(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    by_name, by_hash = load_byovd_catalog()
    seen = set()

    for drv in snap.drivers:
        d = drv.data
        ipath = d.get("image_path") or ""
        name = ntpath.basename(ipath or d.get("name") or "").lower()
        if name and not name.endswith(".sys") and ipath.lower().endswith(".sys"):
            name = ntpath.basename(ipath.lower())
        sha = (d.get("sha256") or "").lower()
        pe = snap.pe_files.get(ipath.lower(), {})
        krn_apis = pe.get("kernel_apis") or []
        pub = (d.get("publisher") or "").lower()
        cat_hit = by_name.get(name) or (by_hash.get(sha) if sha else None)
        non_ms_raw_mem = (
            ipath.lower().endswith(".sys")
            and "microsoft" not in pub
            and bool(set(krn_apis) & {"MmMapIoSpace", "MmMapIoSpaceEx", "MmCopyVirtualMemory", "ZwMapViewOfSection", "KeStackAttachProcess"})
        )
        if not cat_hit and not non_ms_raw_mem:
            continue
        key = (ipath or name).lower()
        if key in seen:
            continue
        seen.add(key)
        reason = f"BYOVD catalog match ({cat_hit.get('family')}: {cat_hit.get('risk')})" if cat_hit else f"non-Microsoft driver imports {', '.join(krn_apis[:4])}"
        ev_ids = [drv.id] + _sig_evidence_ids(snap, ipath)
        out.append(_mk(
            f"BYOVD / raw-memory kernel driver: {name or d.get('name')}",
            f"'{ipath}' ({reason}, state={d.get('state')}).",
            ipath or name, ev_ids, location=ipath or name,
            confidence=0.95 if cat_hit else 0.85,
        ))
    return out


@rule(
    "DE-KRN-005", "Cross-view kernel rootkit or hidden module/process anomaly",
    "driver", 9.5, 0.9,
    what="Kernel module or running process differs between OS views (EnumDeviceDrivers/Registry vs Win32_SystemDriver, Toolhelp32 vs Win32_Process, or loaded driver missing on disk).",
    where="Cross-view kernel module & process comparison.",
    evidence="CrossView EnumDeviceDrivers / RegistryServices / Toolhelp32 evidence.",
    risk="Critical: discrepancy between kernel/registry/WMI/disk views is the hallmark of rootkits and manually mapped drivers.",
)
def cross_view_rootkit(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    seen = set()
    for drv in snap.drivers:
        d = drv.data
        hidden = bool(d.get("cross_view_hidden_wmi"))
        missing_disk = d.get("exists_on_disk") is False and d.get("state") == "RUNNING"
        if not hidden and not missing_disk:
            continue
        ipath = d.get("image_path") or d.get("name") or ""
        low = ipath.lower()
        pub = (d.get("publisher") or "").lower()
        # Core Windows OS kernel/boot DLLs & drivers in System32 (e.g. ntoskrnl.exe,
        # hal.dll, kd.dll, symcryptk.dll, tm.sys) are never listed in Win32_SystemDriver.
        if not missing_disk and d.get("signed") is True and "microsoft" in pub and low.startswith(("c:\\windows\\system32\\", "\\systemroot\\system32\\")):
            continue
        # Windows crashdmp.sys creates virtual in-memory clones dump_<driver>.sys that do not
        # exist on disk; suppress only when the backing System32\drivers\<driver>.sys is Microsoft-signed.
        if d.get("virtual_crashdump"):
            bpath = (d.get("backing_image_path") or "").lower()
            bsig = snap.signatures.get(bpath)
            if bsig and (bsig.data.get("chain_valid") is True or bsig.data.get("status") == "Valid") and "microsoft" in (bsig.data.get("publisher") or "").lower():
                continue
        # Services already visible in the registry aren't hidden active rootkits (DE-KRN-006 audits their paths).
        if drv.source == "CrossView:RegistryServices" and not missing_disk:
            continue
        key = ipath.lower()
        if key in seen:
            continue
        seen.add(key)
        why = []
        if hidden:
            why.append("hidden from Win32_SystemDriver")
        if missing_disk:
            why.append("loaded in kernel memory but .sys missing on disk")
        out.append(_mk(
            f"Cross-view kernel anomaly: {d.get('name')}",
            f"'{ipath}' ({'; '.join(why)}, source={drv.source}).",
            ipath, [drv.id] + _sig_evidence_ids(snap, ipath), location=ipath, confidence=0.9,
        ))
    for ev in snap.defender:
        if ev.data.get("component") == "cross_view_process":
            out.append(_mk(
                f"Hidden/unlinked process anomaly: {ev.data.get('name')} (pid {ev.data.get('pid')})",
                ev.data.get("reason") or "Process visible in Toolhelp32 snapshot but missing from Win32_Process.",
                ev.data.get("name") or str(ev.data.get("pid")), [ev.id],
                location=f"pid:{ev.data.get('pid')}", confidence=0.92,
            ))
    return out


@rule(
    "DE-KRN-006", "Kernel persistence: non-standard driver path or ServiceDll hijack",
    "persistence", 7.5, 0.8,
    what="A Boot/System/Auto driver resides outside System32\\drivers or a svchost ServiceDll points outside System32.",
    where="HKLM\\SYSTEM\\CurrentControlSet\\Services.",
    evidence="Driver/Registry persistence evidence + Authenticode status.",
    risk="High: unauthorized boot-time persistence or ServiceDll injection.",
)
def kernel_persistence_anomaly(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    seen = set()
    for drv in snap.drivers:
        d = drv.data
        ipath = d.get("image_path") or ""
        low = ipath.lower()
        if not ipath or "\\system32\\drivers\\" in low or "\\syswow64\\drivers\\" in low:
            continue
        if low.startswith("c:\\windows\\system32\\driverstore\\"):
            continue
        if d.get("signed") is True and "microsoft" in (d.get("publisher") or "").lower():
            continue
        if low in seen:
            continue
        seen.add(low)
        if d.get("start") in ("BOOT", "SYSTEM", "AUTO", "Boot", "System", "Auto") or _in_writable_shared(low) or _in_user_drop_dir(low):
            out.append(_mk(
                f"Non-standard kernel driver path ({d.get('start')}): {d.get('name')}",
                f"Driver '{d.get('name')}' points to '{ipath}' outside System32\\drivers.",
                ipath, [drv.id] + _sig_evidence_ids(snap, ipath), location=ipath, confidence=0.82,
                publisher=d.get("publisher") or "",
            ))
    for reg in snap.persistence:
        if reg.data.get("category") == "service_dll":
            dll = reg.data.get("data") or ""
            out.append(_mk(
                f"Non-System32 ServiceDll: {reg.data.get('service')}",
                f"Service '{reg.data.get('service')}' loads ServiceDll '{dll}'.",
                dll, [reg.id] + _sig_evidence_ids(snap, dll), location=reg.data.get("key") or dll, confidence=0.85,
            ))
    return out


@rule(
    "DE-KRN-007", "Kernel driver load or Code Integrity enforcement telemetry event",
    "telemetry", 8.0, 0.85,
    what="Sysmon EID 6 logged an unsigned driver load, CodeIntegrity logged a blocked/failed driver (3033/3034/3076/3077), or System 7045 installed a staged service/driver.",
    where="Sysmon/Operational, CodeIntegrity/Operational, System EVTX.",
    evidence="Windows EVTX kernel/driver load event record.",
    risk="High: direct kernel driver load or block evidence even if driver later unloaded.",
)
def kernel_load_telemetry(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    for ev in snap.events:
        ch = (ev.data.get("channel") or "").lower()
        eid = ev.data.get("event_id")
        fields = ev.data.get("fields") or {}
        if "sysmon" in ch and eid == 6:
            if str(fields.get("Signed", "")).lower() == "false":
                img = fields.get("ImageLoaded") or "unknown.sys"
                out.append(_mk(
                    f"Sysmon EID 6: Unsigned driver loaded ({ntpath.basename(img)})",
                    f"'{img}' SignatureStatus={fields.get('SignatureStatus')}.",
                    img, [ev.id], location=img, confidence=0.9,
                ))
        elif "codeintegrity" in ch and eid in (3033, 3034, 3076, 3077):
            fp = fields.get("FilePath") or fields.get("FileName") or (ev.data.get("message") or "")[:160]
            out.append(_mk(
                f"Code Integrity violation (EID {eid})",
                f"CodeIntegrity flagged '{fp}'.",
                str(fp), [ev.id], location=str(fp), confidence=0.88,
            ))
        elif ch == "system" and eid == 7045:
            msg = ev.data.get("message") or ""
            img = fields.get("ImagePath") or fields.get("ServiceFileName") or ""
            target = img or msg
            if _in_writable_shared(target) or _in_user_drop_dir(target):
                out.append(_mk(
                    "System EID 7045: Service/driver installed from staging path",
                    msg[:300],
                    img or "Service7045", [ev.id], location=img or "System#7045", confidence=0.85,
                ))
    return out


# ==========================================================================
# Custom YARA-Lite Signatures, Live Native Handles, USN, Macros, Spoofers, ADB, TI
# ==========================================================================

@rule(
    "DE-MEM-003", "Live external process holds VM_READ/VM_WRITE handle on protected target",
    "memory_integrity", 8.5, 0.88,
    what="Native handle table audit found an external unsigned/3rd-party process holding an open memory-access handle to a protected game or emulator.",
    where="SystemExtendedHandleInformation (live kernel handle table, no Sysmon required).",
    evidence="Native handle telemetry + source process evidence.",
    risk="Very high: external aimbot/ESP Free Fire panels open PROCESS_VM_READ/WRITE handles directly into HD-Player.exe.",
)
def live_external_handle_to_protected(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    for ev in snap.defender:
        if ev.data.get("component") != "live_handle_access":
            continue
        spath = ev.data.get("source_path") or ""
        sname = ev.data.get("source_name") or ntpath.basename(spath)
        src_view = snap.find_process_by_path(spath)
        if src_view and src_view.signed is True and (
            spath.lower().startswith(("c:\\windows\\", "c:\\program files\\"))
            or any(t in (src_view.publisher or "").lower() for t in policy.trusted_publishers)
        ):
            continue
        out.append(_mk(
            f"Live memory handle on {ev.data.get('target_name')} by {sname}",
            f"'{spath}' (pid {ev.data.get('source_pid')}) holds handle access {ev.data.get('granted_access')} on '{ev.data.get('target_name')}'.",
            src_view or spath or sname,
            [ev.id] + (src_view.evidence_ids if src_view else []),
            location=spath or ev.data.get("target_name") or "",
            confidence=0.9 if (src_view and src_view.signed is False) else 0.82,
            include_publisher=bool(src_view),
        ))
    return out


@rule(
    "DE-SIG-002", "Custom YARA-lite byte/AOB or string signature match",
    "file_integrity", 8.0, 0.88,
    what="A binary matched a custom byte/AOB or string signature rule from config/custom_signatures.json.",
    where="Static PE / binary byte scanner.",
    evidence="Signature / staged binary PE inspection evidence.",
    risk="High: direct signature match for known Free Fire panels, KeyAuth loaders, or manual driver mappers.",
)
def custom_yara_lite_match(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    for path, pe in snap.pe_files.items():
        if not pe.get("is_pe") or is_self_meipass(path) or is_self_process(path=path):
            continue
        hits = pe.get("custom_sig_hits") or []
        if not hits:
            continue
        target, ev_ids, signed, pub, sha = _evidence_for_path(snap, path)
        if signed is True or not ev_ids:
            continue
        for h in hits:
            ind = _mk(
                f"Signature match [{h.get('id')}]: {ntpath.basename(path)}",
                f"'{path}' matched {h.get('name')} ({', '.join(h.get('matched') or [])}).",
                target, ev_ids, location=path,
                confidence=float(h.get("confidence") or 0.88),
                include_publisher=isinstance(target, ProcessView), sha256=sha, publisher=pub,
            )
            ind.severity = float(h.get("severity") or 8.0)
            out.append(ind)
    return out


@rule(
    "DE-USN-001", "NTFS USN Journal shows deleted or suspicious executable activity",
    "file_integrity", 7.0, 0.8,
    what="NTFS USN Journal records recent creation, rename, or Shift+Delete removal of a suspicious panel/cheat/driver file.",
    where="NTFS Volume Change Journal (FSCTL_READ_USN_JOURNAL).",
    evidence="USN Journal record (filename, reason flags, timestamp).",
    risk="High: detects files deleted via Shift+Delete even after Prefetch/Recycle Bin avoidance.",
)
def usn_journal_suspicious(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    seen = set()
    for art in snap.artifacts:
        if art.data.get("artifact") != "usn_journal":
            continue
        name = art.data.get("name") or ""
        if not name:
            continue
        deleted = bool(art.data.get("deleted"))
        truncated = bool(art.data.get("truncated"))
        old_name = art.data.get("old_name") or ""
        sus_name = bool(
            SUSPICIOUS_TOOL_NAME_RE.search(name)
            or SUSPICIOUS_TOOL_NAME_RE.search(old_name)
            or HWID_SPOOFER_RE.search(name)
            or HWID_SPOOFER_RE.search(old_name)
            or MACRO_TOOL_RE.search(name)
        )
        if not sus_name and not ((deleted or truncated) and name.lower().endswith((".pf", ".sys"))):
            continue
        key = f"{name.lower()}:{old_name.lower()}:{deleted}:{truncated}"
        if key in seen:
            continue
        seen.add(key)
        action = "deleted" if deleted else ("truncated" if truncated else ("renamed" if old_name else "created/renamed"))
        label = f"{old_name} -> {name}" if old_name else name
        out.append(_mk(
            f"USN Journal ({action}): {label}",
            f"Volume {art.data.get('drive')}: USN recorded {action} for '{label}' at {art.data.get('ts_iso') or 'unknown'}.",
            old_name or name, [art.id], location=f"{art.data.get('drive')}:\\{name}",
            confidence=0.88 if (sus_name and old_name) else (0.85 if sus_name else 0.75),
        ))
    return out


@rule(
    "DE-FOR-001", "Anti-forensic evidence wiping or cleaner tool detected",
    "telemetry", 8.0, 0.85,
    what="Prefetch appears wiped (<15 entries on aged OS) or anti-forensic cleaners (CCleaner/BleachBit/wevtutil/deletejournal) were executed.",
    where="Prefetch directory count + execution artifacts / PSReadLine / Installed software.",
    evidence="Prefetch health or cleaner execution artifact.",
    risk="High: clearing Prefetch/USN/EventLogs right before a tournament PC check is strong evasion behavior.",
)
def anti_forensic_cleaner(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    days_old = (snap.system[0].data.get("days_since_install") if snap.system else None)
    for ev in snap.defender:
        if ev.data.get("component") == "prefetch_health":
            cnt = int(ev.data.get("pf_count") or 0)
            if cnt < 15 and (days_old is None or days_old > 2.0):
                out.append(_mk(
                    f"Suspiciously low Prefetch count ({cnt} entries)",
                    f"C:\\Windows\\Prefetch contains only {cnt} .pf files (possible Prefetch wipe).",
                    "PrefetchWipe", [ev.id], location=r"C:\Windows\Prefetch", confidence=0.8,
                ))
    seen = set()
    for art in snap.artifacts:
        d = art.data
        text = f"{d.get('path') or ''} {d.get('executable') or ''} {d.get('command') or ''} {d.get('name') or ''}"
        if ANTI_CLEANER_RE.search(text):
            k = text.strip().lower()[:120]
            if k not in seen:
                seen.add(k)
                out.append(_mk(
                    "Anti-forensic cleaner / log-wipe tool trace",
                    f"Observed '{text.strip()[:220]}' in {art.source}.",
                    d.get("path") or "CleanerTool", [art.id], location=art.source, confidence=0.85,
                ))
    return out


@rule(
    "DE-ADB-001", "Suspicious root, Frida, GameGuardian, or .so mod inside Android emulator",
    "process_integrity", 8.5, 0.9,
    what="Read-only ADB inspection of the running Android emulator found Frida, GameGuardian, Magisk/su root, or dropped .so binaries in /data/local/tmp.",
    where="Emulator Android container via ADB (opt-in).",
    evidence="ADB read-only shell inspection telemetry.",
    risk="Very high: direct in-emulator hooking/memory editing framework targeting Free Fire.",
)
def adb_emulator_tampering(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    for ev in snap.defender:
        comp = ev.data.get("component") or ""
        if comp == "adb_suspicious_proc":
            out.append(_mk(
                f"In-emulator cheat/hook process ({ev.data.get('device')})",
                ev.data.get("line") or "",
                ev.process_path or "EmulatorADB", [ev.id], location=f"ADB:{ev.data.get('device')}", confidence=0.92,
            ))
        elif comp == "adb_tmp_artifact":
            out.append(_mk(
                "Suspicious file in emulator /data/local/tmp",
                ev.data.get("entry") or "",
                ev.process_path or "EmulatorADB", [ev.id], location="/data/local/tmp", confidence=0.85,
            ))
        elif comp == "adb_env" and ev.data.get("rooted_su"):
            out.append(_mk(
                "Emulator container is rooted (su binary present)",
                ev.data.get("details") or "su found inside Android container",
                ev.process_path or "EmulatorADB", [ev.id], location="ADB:su", confidence=0.75,
            ))
    return out


@rule(
    "DE-MAC-001", "Macro, AutoHotkey, or automated recoil/input script detected",
    "process_integrity", 6.0, 0.78,
    what="AutoHotkey, Python input automation (pynput/pyautogui), TinyTask, or .ahk/.amc macro scripts were detected.",
    where="Running processes + Downloads/Desktop/Documents + execution artifacts.",
    evidence="Process or staged macro script artifact.",
    risk="Medium-high: used for automated drag/headshot/no-recoil macros in Free Fire.",
)
def macro_automation_detected(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    seen = set()
    for ev in snap.defender:
        if ev.data.get("component") == "macro_tool":
            p = ev.data.get("path") or ev.data.get("name") or ""
            if p.lower() not in seen:
                seen.add(p.lower())
                out.append(_mk(
                    f"Macro / input-automation process: {ev.data.get('name')}",
                    f"'{p}' cmd='{ev.data.get('cmdline', '')[:200]}'.",
                    snap.find_process_by_path(p) or p, [ev.id], location=p, confidence=0.8,
                ))
    for art in snap.artifacts:
        if art.data.get("artifact") == "macro_script":
            p = art.data.get("path") or ""
            if p.lower() not in seen:
                seen.add(p.lower())
                out.append(_mk(
                    f"Macro script file detected: {art.data.get('name')}",
                    f"Found macro script at '{p}'.",
                    p, [art.id], location=p, confidence=0.75,
                ))
    return out


@rule(
    "DE-HWID-001", "HWID spoofer tool or spoofed hardware serial anomaly",
    "file_integrity", 8.0, 0.85,
    what="Execution/presence of an HWID/MAC/VolumeID spoofer or manual driver mapper, or spoofed disk serial strings.",
    where="Execution artifacts, processes, drivers, and Win32_DiskDrive.",
    evidence="Artifact / process / hardware telemetry.",
    risk="High: HWID spoofers and kdmapper are standard companions to paid cheat panels and ban evasion.",
)
def hwid_spoofer_detected(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    seen = set()
    for ev in snap.defender:
        if ev.data.get("component") == "hwid_anomaly":
            out.append(_mk(
                f"Suspicious disk serial / HWID placeholder: {ev.data.get('serial')}",
                f"Disk '{ev.data.get('model')}' reports anomalous serial '{ev.data.get('serial')}'.",
                ev.data.get("model") or "DiskDrive", [ev.id], location="Win32_DiskDrive", confidence=0.78,
            ))
    for view in snap.processes.values():
        if HWID_SPOOFER_RE.search(view.path or view.name):
            seen.add((view.path or view.name).lower())
            out.append(_mk(
                f"HWID spoofer / mapper process: {view.name}",
                f"Running binary '{view.path}' matches spoofer/mapper pattern.",
                view, view.evidence_ids, location=view.path, confidence=0.88, include_publisher=True,
            ))
    for art in snap.artifacts:
        ak = art.data.get("artifact") or ""
        if ak in ("prefetch", "bam", "userassist", "shimcache", "muicache", "recycle_bin", "browser_download", "amcache", "pca", "srum"):
            txt = f"{art.data.get('path') or ''} {art.data.get('executable') or ''}"
            if HWID_SPOOFER_RE.search(txt):
                low = txt.strip().lower()
                if low not in seen:
                    seen.add(low)
                    out.append(_mk(
                        f"HWID spoofer / mapper trace ({ak}): {art.data.get('executable')}",
                        f"'{art.data.get('path') or art.data.get('executable')}' recorded in {ak}.",
                        art.data.get("path") or art.data.get("executable") or "", [art.id],
                        location=art.data.get("path") or art.source, confidence=0.85,
                    ))
    return out


@rule(
    "DE-TI-001", "Online Threat-Intel (MalwareBazaar / VirusTotal) flagged binary SHA-256",
    "telemetry", 9.0, 0.92,
    what="Opt-in online SHA-256 lookup matched a known malicious family on MalwareBazaar or VirusTotal.",
    where="Online hash reputation check (hash-only, no file upload).",
    evidence="Threat-Intel API response tied to local SHA-256.",
    risk="Critical: independent external malware intelligence confirms known malicious binary.",
)
def threat_intel_hash_hit(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    for ev in snap.defender:
        if ev.data.get("component") != "threat_intel_hit":
            continue
        p = ev.data.get("path") or ""
        sha = ev.data.get("sha256") or ""
        view = snap.find_process_by_path(p)
        out.append(_mk(
            f"Threat-Intel ({ev.data.get('provider')}): {ev.data.get('family')}",
            f"'{p}' (sha256 {sha[:16]}...) flagged by {ev.data.get('provider')}.",
            view or p, [ev.id] + (view.evidence_ids if view else []),
            location=p, confidence=0.92, sha256=sha,
        ))
    return out


# ==========================================================================
# Offline / forensic artifact corroboration
# ==========================================================================

@rule(
    "DE-FILE-001", "Prefetch proves execution of a staged binary",
    "file_integrity", 4.0, 0.8,
    what="Prefetch contains an entry for a binary that is also staged in a temp dir — executed, not just dropped.",
    where="C:\\Windows\\Prefetch.",
    evidence="Prefetch artifact evidence + matching process/persistence path.",
    risk="Low alone, but upgrades drop-only findings to 'executed'.",
)
def prefetch_execution(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    prefetched = {
        (a.data.get("executable") or "").lower(): a
        for a in snap.artifacts if a.data.get("artifact") == "prefetch"
    }
    staged_paths = set()
    for view in snap.processes.values():
        if _in_writable_shared(view.path):
            staged_paths.add(view.path)
    for ev in snap.persistence:
        data = (ev.data.get("data") or "").strip().strip('"').split(" ")[0]
        if data and _in_writable_shared(data):
            staged_paths.add(data)
    for path in staged_paths:
        name = path.rsplit("\\", 1)[-1].lower()
        pf = prefetched.get(name)
        if pf:
            out.append(_mk(
                f"Execution proven by Prefetch: {name}",
                f"'{path}' has a Prefetch record (run_count={pf.data.get('run_count')}).",
                path, [pf.id], location=str(pf.data.get("file")), confidence=0.8,
            ))
    return out


@rule(
    "DE-FILE-002", "Forensic trace of deleted or suspicious 3rd-party tool",
    "file_integrity", 6.5, 0.8,
    what="Prefetch, BAM, ShimCache, MUICache, UserAssist, Recycle Bin, or Browser Downloads shows execution/deletion of a staging/user binary or cheat/panel/KeyAuth tool.",
    where="Prefetch / BAM / ShimCache / MUICache / UserAssist / Recycle Bin / Browser Downloads / Explorer MRU.",
    evidence="Forensic artifact record (path, timestamp, on-disk presence).",
    risk="High: catches Free Fire panel EXEs/DLLs executed, downloaded, or deleted before inspection.",
)
def forensic_deleted_or_cheat_trace(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    seen = set()
    exec_artifacts = {
        "prefetch", "bam", "userassist", "shimcache", "muicache",
        "recycle_bin", "browser_download", "recent_lnk", "comdlg_mru",
        "run_mru", "amcache", "pca", "srum",
    }
    for art in snap.artifacts:
        akind = art.data.get("artifact") or ""
        if akind not in exec_artifacts:
            continue
        apath = art.data.get("path") or art.data.get("command") or ""
        exe = art.data.get("executable") or ntpath.basename(apath)
        exists = art.data.get("exists_on_disk")
        key = f"{akind}:{(apath or exe).lower()}"
        if not (apath or exe) or key in seen:
            continue
        name_hit = bool(SUSPICIOUS_TOOL_NAME_RE.search(apath or exe))
        low_path = apath.lower()
        is_exec_ext = low_path.endswith((".exe", ".dll", ".sys", ".bat", ".ps1", ".zip", ".rar", ".7z"))
        benign_deleted = any(
            b in low_path for b in (
                "c:\\windows\\", "c:\\program files\\", "c:\\program files (x86)\\",
                "updater", "unins000", "squirreltemp", "\\appdata\\local\\temp\\is-",
            )
        )
        deleted_staged = (
            (exists is False)
            and not benign_deleted
            and (is_exec_ext or akind in ("bam", "userassist", "shimcache", "muicache", "recycle_bin"))
            and (":" in low_path or _in_writable_shared(apath) or _in_user_drop_dir(apath) or akind == "recycle_bin")
        )
        if not name_hit and not deleted_staged:
            continue
        seen.add(key)
        reason = "suspicious panel/cheat/KeyAuth tool name" if name_hit else "deleted executable/archive trace"
        out.append(_mk(
            f"Forensic trace ({akind}): {exe}",
            f"'{apath or exe}' recorded in {akind} ({reason}, exists_on_disk={exists}).",
            apath or exe, [art.id], location=apath or exe,
            confidence=0.88 if (name_hit and deleted_staged) else 0.8,
        ))
    return out


# ==========================================================================
# v0.6.0 Deep RAM Strings, .text Hooks, MFT/ADS, Input Filters, Clock & ETW
# ==========================================================================

INPUT_FILTER_CLASS_GUIDS = (
    "{4d36e96f-e325-11ce-bfc1-08002be10318}",  # Mouse
    "{4d36e96b-e325-11ce-bfc1-08002be10318}",  # Keyboard
)
STANDARD_INPUT_FILTERS = {"mouclass", "kbdclass", "mouhid", "kbdhid", "i8042prt", "vmbushid"}
SUSPICIOUS_INPUT_FILTER_RE = re.compile(
    r"(interception|rewasd|vmulti|rawaccel|hidusbf|autofire|recoil|macro|xmouse|clicker)", re.I
)


_WEAK_LIBRARY_RAM_TOKENS = frozenset({
    "kiero", "minhook", "imgui.ini", "dear imgui", "libil2cpp", "speedhack", "aobscan", "costura.",
})


@rule(
    "DE-MEM-004", "Process RAM contains cheat, panel, or KeyAuth string trace",
    "memory_integrity", 8.5, 0.88,
    what="Read-only virtual memory scan across Windows service hosts (PcaSvc/DPS/Dnscache), explorer.exe, or emulator RAM matched known cheat/panel/KeyAuth strings.",
    where="Process committed virtual memory (ReadProcessMemory via DevilsEyeNative.dll).",
    evidence="Process RAM match (PID, service tag, matched pattern, surrounding snippet).",
    risk="Critical: proves execution or auth contact even after the cheat binary was Shift+Deleted from disk.",
)
def process_ram_cheat_strings(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    by_proc: Dict[str, List[Evidence]] = {}
    for ev in snap.defender:
        if ev.data.get("component") != "ram_string_hit":
            continue
        pid = ev.data.get("pid")
        pat = ev.data.get("pattern") or ""
        pname = ev.data.get("process_name") or ev.data.get("service_tag") or str(pid)
        if not pat:
            continue
        by_proc.setdefault(f"{pid}:{pname.lower()}", []).append(ev)

    for _pkey, events in by_proc.items():
        first = events[0]
        pid = first.data.get("pid")
        pname = first.data.get("process_name") or first.data.get("service_tag") or str(pid)
        ppath = first.data.get("process_path") or pname
        view = (snap.processes.get(int(pid)) if isinstance(pid, int) else None) or snap.find_process_by_path(ppath)
        is_protected = bool((view and view.protected) or policy.is_protected_name(pname))
        is_inj_host = pname.lower() in COMMON_INJECTION_HOSTS
        has_proc_cheat_signals = bool(
            view and (
                view.pe_info.get("cheat_keywords")
                or view.pe_info.get("auth_sdk_hits")
                or view.pe_info.get("injection_apis")
                or any(m.data.get("suspicious") for m in view.memory_regions)
            )
        )
        unique_pats = {str(e.data.get("pattern") or "").lower() for e in events}
        has_strong_pat = any(p not in _WEAK_LIBRARY_RAM_TOKENS for p in unique_pats)
        if not has_strong_pat and len(unique_pats) < 2 and not is_protected and not is_inj_host and not has_proc_cheat_signals:
            continue

        seen_pats = set()
        for ev in events:
            pat = ev.data.get("pattern") or ""
            if pat.lower() in seen_pats:
                continue
            seen_pats.add(pat.lower())
            out.append(_mk(
                f"RAM string trace in {pname}: '{pat}'",
                f"Memory at {ev.data.get('addr')} ({ev.data.get('encoding')}) matched '{pat}': \"{ev.data.get('context', '')[:120]}\".",
                view or ppath, [ev.id], location=f"pid={pid} {ev.data.get('addr') or ''}",
                confidence=0.88 if (has_strong_pat or is_protected or len(unique_pats) >= 2) else 0.72,
                include_publisher=False,
            ))
    return out


@rule(
    "DE-MEM-005", "PE injection, erased PE header, unlinked DLL, or inline .text hook detected",
    "memory_integrity", 9.5, 0.94,
    what="An exported API prologue in memory is hooked vs disk, or an executable MEM_PRIVATE / unlinked MEM_IMAGE region contains a manual-mapped / erased-header PE injection.",
    where="Protected emulators, user EXEs, and injection host virtual memory & mapped DLL exports.",
    evidence="Native disk-vs-RAM export diff, unbacked MZ/PE or erased-header section stub, or unlinked MEM_IMAGE metadata.",
    risk="Critical: direct indicator of PE injection, manual-mapped cheat panel, erased-header loader, or inline API hooking.",
)
def module_hook_or_reflective_pe(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    kind_labels = {
        "reflective_pe": "PE Injection (Reflective MZ/PE)",
        "erased_pe_header": "PE Injection (Erased Header Manual Map)",
        "unlinked_mem_image": "Unlinked Hidden DLL Injection",
        "inline_hook": "Inline API Hook (.text detour)",
    }
    for ev in snap.defender:
        if ev.data.get("component") != "module_hook_or_reflective":
            continue
        pid = ev.data.get("pid")
        pname = ev.data.get("process_name") or str(pid)
        ppath = ev.data.get("process_path") or pname
        view = snap.find_process_by_path(ppath)
        kind = ev.data.get("hook_kind") or "hook"
        mod = ev.data.get("module") or "MEM_PRIVATE"
        label = kind_labels.get(kind, kind)
        ind = _mk(
            f"{label} in {pname} ({mod})",
            ev.data.get("detail") or f"In-memory code anomaly at {ev.data.get('addr')}.",
            view or ppath, [ev.id], location=f"{mod}@{ev.data.get('addr') or ''}",
            confidence=0.94 if kind != "inline_hook" else 0.92,
        )
        ind.severity = 9.5 if kind in ("reflective_pe", "erased_pe_header", "unlinked_mem_image") else 9.0
        out.append(ind)
    return out


@rule(
    "DE-FILE-003", "NTFS $MFT timestomping detected ($SI vs $FILE_NAME mismatch)",
    "file_integrity", 8.5, 0.9,
    what="A binary's NTFS $STANDARD_INFORMATION creation timestamp is significantly older than its kernel-maintained $FILE_NAME attribute.",
    where="NTFS Master File Table record (FSCTL_GET_NTFS_FILE_RECORD).",
    evidence="MFT $SI vs $FN FILETIME comparison from DevilsEyeNative.dll.",
    risk="High: deliberately backdating file timestamps is an anti-forensic technique used to hide recent cheat drops.",
)
def ntfs_mft_timestomping(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    seen = set()
    for ev in snap.defender:
        if ev.data.get("component") != "ntfs_timestomp":
            continue
        p = ev.data.get("path") or ev.process_path or ""
        if not p or p.lower() in seen:
            continue
        seen.add(p.lower())
        view = snap.find_process_by_path(p)
        signed = ev.data.get("signed")
        if signed is None and view is not None:
            signed = view.signed
        low = p.lower()
        # MSI/ZIP installers preserve older build timestamps inside $SI vs newer install $FN
        if signed is True:
            continue
        if ("\\windows\\" in low or "\\program files\\" in low or "\\program files (x86)\\" in low) and signed is not False:
            continue
        out.append(_mk(
            f"NTFS timestomping: {ntpath.basename(p)}",
            f"'{p}' has $STANDARD_INFORMATION older than $FILE_NAME ($SI={ev.data.get('si_create_ft')}, $FN={ev.data.get('fn_create_ft')}).",
            view or p, [ev.id], location=p, confidence=0.9,
        ))
    return out


@rule(
    "DE-FILE-004", "Suspicious NTFS Alternate Data Stream or cheat-host Zone.Identifier",
    "file_integrity", 6.5, 0.82,
    what="A user binary carries a non-standard hidden NTFS Alternate Data Stream or a Zone.Identifier proving download from Discord/Mega/MediaFire/Telegram or a cheat domain.",
    where="NTFS Alternate Data Streams (:Zone.Identifier / FindFirstStreamW).",
    evidence="Stream list or HostUrl/ReferrerUrl metadata.",
    risk="Medium-high: proves external cheat-hosting download source or hidden NTFS stream payload.",
)
def ntfs_ads_and_zone_origin(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    seen = set()
    for ev in snap.defender:
        if ev.data.get("component") != "ntfs_ads":
            continue
        p = ev.data.get("path") or ev.process_path or ""
        streams = ev.data.get("streams") or []
        if not p or not streams or p.lower() in seen:
            continue
        seen.add(p.lower())
        out.append(_mk(
            f"Hidden NTFS stream(s) on {ntpath.basename(p)}",
            f"'{p}' contains non-standard NTFS stream(s): {', '.join(streams)}.",
            snap.find_process_by_path(p) or p, [ev.id], location=p, confidence=0.85,
        ))
    for art in snap.artifacts:
        if art.data.get("artifact") != "zone_identifier":
            continue
        p = art.data.get("path") or ""
        if not p or p.lower() in seen:
            continue
        if art.data.get("cheat_host_url") and (
            SUSPICIOUS_TOOL_NAME_RE.search(p)
            or _in_writable_shared(p)
            or _in_user_drop_dir(p)
        ):
            view = snap.find_process_by_path(p)
            if view and view.signed is True:
                continue
            seen.add(p.lower())
            url = art.data.get("host_url") or art.data.get("referrer_url") or ""
            out.append(_mk(
                f"Mark-of-the-Web download origin: {ntpath.basename(p)}",
                f"'{p}' Zone.Identifier HostUrl='{url[:180]}'.",
                view or p, [art.id], location=p, confidence=0.8,
            ))
    return out


@rule(
    "DE-FOR-002", "System clock backdating or time-tampering jump detected",
    "telemetry", 8.0, 0.85,
    what="Kernel-General Event ID 1 or USN Journal sequence timestamps show large backward/forward system clock jumps.",
    where="Windows System Event Log (Kernel-General EID 1) + NTFS USN sequence.",
    evidence="OldTime -> NewTime delta or non-monotonic USN sequence telemetry.",
    risk="High: turning the Windows clock back hides recent cheat runs behind fake old dates.",
)
def system_clock_tampering(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    for ev in snap.defender:
        if ev.data.get("component") != "clock_tamper":
            continue
        direction = ev.data.get("direction") or "shift"
        if direction == "usn_non_monotonic":
            out.append(_mk(
                f"USN sequence clock anomaly on {ev.data.get('drive')}:",
                f"Observed {ev.data.get('jumps')} backward timestamp jumps inside recent USN Journal records.",
                "SystemClockTamper", [ev.id], location=f"USN:{ev.data.get('drive')}:", confidence=0.82,
            ))
        else:
            out.append(_mk(
                f"System clock {direction} jump ({ev.data.get('delta_seconds')}s)",
                f"Clock changed from {ev.data.get('old_iso')} to {ev.data.get('new_iso')}.",
                "SystemClockTamper", [ev.id], location="Kernel-General:EID1",
                confidence=0.9 if direction == "backward" else 0.78,
            ))
    return out


@rule(
    "DE-FOR-003", "Scan execution freeze or wall-clock tamper attempt detected",
    "telemetry", 8.5, 0.9,
    what="Devil's Eye's runtime timing watchdog detected system clock tampering or process suspension during the active scan.",
    where="Orchestrator timing & integrity watchdog.",
    evidence="Monotonic vs wall-clock drift telemetry.",
    risk="High: indicates an active attempt to freeze or manipulate Devil's Eye mid-inspection.",
)
def scan_tamper_watchdog_alert(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    for ev in snap.defender:
        if ev.data.get("component") != "scan_tamper_watchdog":
            continue
        out.append(_mk(
            "Mid-scan timing/clock tamper anomaly",
            f"{ev.data.get('reason')} (wall={ev.data.get('wall_elapsed')}s vs mono={ev.data.get('mono_elapsed')}s, drift={ev.data.get('drift_seconds')}s).",
            "DevilsEyeWatchdog", [ev.id], location="OrchestratorWatchdog", confidence=0.9,
        ))
    return out


@rule(
    "DE-MAC-002", "Mouse/keyboard input filter driver (Interception / macro driver) detected",
    "driver", 7.5, 0.85,
    what="A non-standard mouse/keyboard Class filter driver (such as Interception, reWASD, vmulti, or rawaccel) is loaded or registered.",
    where="Control\\Class Mouse/Keyboard UpperFilters/LowerFilters + kernel driver inventory.",
    evidence="Registry class filter entry or loaded kernel driver.",
    risk="High: Interception and virtual HID drivers inject synthetic mouse recoil/drag-headshot input bypassing OS/emulator checks.",
)
def input_filter_driver_detected(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    seen = set()
    for p in snap.persistence:
        if p.data.get("category") != "class_filter":
            continue
        key_str = (p.data.get("key") or "").lower()
        val = str(p.data.get("data") or "").strip()
        low = val.lower()
        if not val or low in STANDARD_INPUT_FILTERS:
            continue
        if any(g in key_str for g in INPUT_FILTER_CLASS_GUIDS) or SUSPICIOUS_INPUT_FILTER_RE.search(low):
            if low in seen:
                continue
            seen.add(low)
            hi = bool(SUSPICIOUS_INPUT_FILTER_RE.search(low))
            ind = _mk(
                f"Input class filter driver: {val}",
                f"{p.data.get('key')} {p.data.get('value')} = '{val}'.",
                val, [p.id], location=p.data.get("key") or "",
                confidence=0.88 if hi else 0.72,
            )
            ind.severity = 8.0 if hi else 5.0
            out.append(ind)
    for drv in snap.drivers:
        d = drv.data
        name = (d.get("name") or "").lower()
        path = (d.get("image_path") or "").lower()
        if (SUSPICIOUS_INPUT_FILTER_RE.search(name) or SUSPICIOUS_INPUT_FILTER_RE.search(path)) and name not in seen:
            seen.add(name)
            out.append(_mk(
                f"Input/macro kernel driver: {d.get('name')}",
                f"Driver '{d.get('image_path')}' (state={d.get('state')}, signed={d.get('signed')}).",
                d.get("image_path") or d.get("name") or "", [drv.id],
                location=d.get("image_path") or d.get("name") or "", confidence=0.88,
            ))
    return out


@rule(
    "DE-ETW-001", "Critical Windows ETW AutoLogger session stopped or disabled",
    "telemetry", 8.0, 0.85,
    what="Built-in Windows security/diagnostic ETW trace sessions (EventLog-Security, EventLog-System, Circular Kernel Context Logger) are not running.",
    where="Active ETW sessions (QueryAllTracesW / logman query -ets).",
    evidence="Active ETW AutoLogger inventory.",
    risk="High: stopping security/eventlog ETW providers blinds telemetry logging right before cheat execution.",
)
def etw_session_blinding(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    for ev in snap.defender:
        if ev.data.get("component") != "etw_session_health":
            continue
        missing = ev.data.get("missing_expected") or []
        if missing:
            out.append(_mk(
                f"Critical ETW session(s) missing: {', '.join(missing)}",
                f"Expected built-in ETW AutoLogger session(s) stopped or absent: {', '.join(missing)}.",
                "ETWBlinding", [ev.id], location="ETW:AutoLogger", confidence=0.85,
            ))
    return out


@rule(
    "DE-NET-002", "Suspicious MitM proxy or TLS interception root certificate (Fiddler / mitmproxy)",
    "network", 7.0, 0.82,
    what="Local HTTP proxy settings or Trusted Root certificates matching Fiddler, mitmproxy, Charles, or Burp were detected.",
    where="WinInet Proxy settings + CurrentUser Trusted Root Certificate Store.",
    evidence="Proxy server config or root certificate Subject/Thumbprint.",
    risk="Medium-high: frequently used to inspect, intercept, or spoof KeyAuth/anti-cheat server responses.",
)
def mitm_proxy_or_cert(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    for ev in snap.defender:
        comp = ev.data.get("component") or ""
        if comp == "mitm_proxy":
            srv = str(ev.data.get("proxy_server") or "")
            if any(h in srv.lower() for h in ("127.0.0.1", "localhost", ":8888", ":8080", ":8081", "fiddler")):
                out.append(_mk(
                    f"Local interception HTTP proxy enabled: {srv}",
                    f"WinInet ProxyEnable=1 pointing at '{srv}'.",
                    "LocalMitMProxy", [ev.id], location="WinInet:ProxyServer", confidence=0.8,
                ))
        elif comp == "mitm_cert":
            out.append(_mk(
                f"TLS interception root cert installed: {ev.data.get('subject')}",
                f"Trusted Root CA '{ev.data.get('subject')}' (thumbprint {ev.data.get('thumbprint')}).",
                "MitMRootCert", [ev.id], location="CertStore:CurrentUser\\Root", confidence=0.85,
            ))
    return out


@rule(
    "DE-STAGED-001", "Cheat or Free Fire panel binary staged in user directory",
    "file_integrity", 7.5, 0.85,
    what="An unsigned EXE/DLL on Desktop, Downloads, Temp, or user drives matches Free Fire panel/injector/bypass naming or combines obfuscation with cheat/KeyAuth/memory traits.",
    where="User staging & disk sweep (Downloads, Desktop, OneDrive, Temp, custom drives).",
    evidence="Staged binary inspection + Authenticode signature + PE traits.",
    risk="High: catches ready-to-run Free Fire panels and cheat loaders staged on disk even before execution.",
)
def staged_panel_or_cheat_binary(snap: HostSnapshot, policy: Policy) -> List[Indicator]:
    out = []
    seen = set()
    for art in snap.artifacts:
        d = art.data
        if d.get("artifact") != "staged_binary":
            continue
        if d.get("signed") is True:
            continue
        apath = d.get("path") or ""
        if not apath or apath.lower() in seen or is_self_meipass(apath) or is_self_process(path=apath):
            continue
        aname = (d.get("name") or ntpath.basename(apath)).lower()
        name_hit = bool(SUSPICIOUS_TOOL_NAME_RE.search(aname))
        pe = d.get("pe") or {}
        has_cheat_traits = bool(
            pe.get("cheat_keywords")
            or pe.get("auth_sdk_hits")
            or pe.get("custom_sig_hits")
            or pe.get("masquerade_original")
            or (set(pe.get("memory_rw_apis") or []) & {"OpenProcess", "WriteProcessMemory", "NtWriteVirtualMemory"})
        )
        heavy_packers = {"ConfuserEx", ".NET Reactor", "VMProtect", "Themida", "Themida/WinLicense", "Enigma", "SmartAssembly"}
        is_packed = bool(pe.get("packers") or pe.get("high_entropy_sections"))
        is_protected_loader = bool(set(pe.get("packers") or []) & heavy_packers) and bool(
            pe.get("injection_apis") or pe.get("memory_rw_apis") or pe.get("input_hook_apis")
        )
        if not (name_hit or has_cheat_traits or is_protected_loader):
            continue
        seen.add(apath.lower())
        reasons = []
        if name_hit:
            reasons.append("cheat/panel filename")
        if is_packed:
            reasons.append("packed/obfuscated")
        if pe.get("cheat_keywords"):
            reasons.append("keywords=" + ",".join((pe.get("cheat_keywords") or [])[:4]))
        if pe.get("auth_sdk_hits"):
            reasons.append("auth=" + ",".join((pe.get("auth_sdk_hits") or [])[:3]))
        out.append(_mk(
            f"Staged cheat/panel binary on disk: {d.get('name') or ntpath.basename(apath)}",
            f"Unsigned binary '{apath}' flagged ({'; '.join(reasons)}).",
            snap.find_process_by_path(apath) or apath,
            [art.id] + _sig_evidence_ids(snap, apath),
            location=apath,
            confidence=0.9 if (name_hit and has_cheat_traits) else 0.82,
            sha256=d.get("sha256") or "",
            publisher=d.get("publisher") or "",
        ))
    return out
