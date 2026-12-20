"""Read-only window/overlay collector (ESP / external panel UI detection).

Enumerates top-level windows using ``user32.EnumWindows`` without modifying or
hooking anything. Records windows owned by non-OS processes that either:
* use external overlay styles (WS_EX_TOPMOST + WS_EX_TRANSPARENT/WS_EX_LAYERED),
* carry explicit Free Fire / cheat panel titles.
"""

from __future__ import annotations

import ctypes
import re
from typing import Dict, List

from ..core.models import CollectorResult, Evidence, TelemetryAvailability
from ..core.platform_info import is_windows
from .base import Collector, PipelineContext

GWL_EXSTYLE = -20
WS_EX_TOPMOST = 0x00000008
WS_EX_TRANSPARENT = 0x00000020
WS_EX_LAYERED = 0x00080000

PANEL_TITLE_RE = re.compile(
    r"(aimbot|headshot|ff\s*panel|panel\s*vip|xiter|ffh4x|chams|wallhack|"
    r"magic\s*bullet|anti[-_ ]?ban|emulator\s*bypass|dll\s*injector|esp\s*overlay|"
    r"silent\s*aim|aimlock|aimfov|regedit\s*ff|spoofer\s*vip|free\s*fire\s*hack|"
    r"keyauth|bypass\s*uid|hwid\s*spoofer|cheat\s*menu|sensi\s*vip|panel\s*v\d)",
    re.I,
)


class OverlayCollector(Collector):
    name = "overlays"
    description = "Read-only top-level window/overlay metadata inspection"
    weight = 0.6
    sources = ["Top-level window styles & titles (user32.EnumWindows)"]

    def collect(self, ctx: PipelineContext) -> CollectorResult:
        r = self._result()
        if not ctx.policy.get("overlay_inspection", True):
            r.availability.append(
                TelemetryAvailability(self.name, False, "disabled by policy", self.weight, self.name)
            )
            return r
        if not is_windows():
            return r

        windows = self._enum_windows()
        if windows is None:
            r.availability.append(
                TelemetryAvailability(self.name, False, "EnumWindows unavailable", self.weight, self.name)
            )
            return r

        procs = {p.get("pid"): p for p in ctx.shared.get("processes") or []}
        for w in windows:
            pid = w["pid"]
            proc = procs.get(pid) or {}
            ppath = proc.get("path") or ""
            pname = (proc.get("name") or "").lower()
            title = w["title"]
            exstyle = w["exstyle"]
            is_topmost = bool(exstyle & WS_EX_TOPMOST)
            is_trans_overlay = is_topmost and bool(exstyle & WS_EX_TRANSPARENT) and bool(exstyle & WS_EX_LAYERED)
            title_hit = bool(PANEL_TITLE_RE.search(title))
            in_user_portable = bool(ppath) and not ppath.lower().startswith(
                ("c:\\windows\\", "c:\\program files\\", "c:\\program files (x86)\\")
            )
            topmost_portable = is_topmost and in_user_portable and bool(title.strip())
            if not is_trans_overlay and not title_hit and not topmost_portable:
                continue
            # Skip core Windows shell/DWM overlays unless title explicitly matches
            if not title_hit and ppath.lower().startswith("c:\\windows\\"):
                continue
            r.evidences.append(
                Evidence(
                    kind="overlay",
                    source="user32:EnumWindows",
                    collector=self.name,
                    pid=pid,
                    process_path=ppath or pname,
                    data={
                        "pid": pid,
                        "process_name": pname,
                        "process_path": ppath,
                        "title": title[:200],
                        "exstyle": hex(exstyle),
                        "topmost": is_topmost,
                        "transparent_layered": is_trans_overlay,
                        "title_match": title_hit,
                    },
                )
            )
        ctx.shared["overlays"] = [e.data for e in r.evidences]
        r.metrics = {"windows_scanned": len(windows), "flagged_overlays": len(r.evidences)}
        return r

    # ------------------------------------------------------------------
    @staticmethod
    def _enum_windows() -> List[Dict] | None:
        try:
            user32 = ctypes.windll.user32  # type: ignore[attr-defined]
        except AttributeError:
            return None
        from ctypes import wintypes

        items: List[Dict] = []
        EnumWindowsProc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

        def cb(hwnd, _lparam):
            if not user32.IsWindowVisible(hwnd):
                return True
            pid = wintypes.DWORD(0)
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            length = user32.GetWindowTextLengthW(hwnd)
            title = ""
            if length > 0:
                buf = ctypes.create_unicode_buffer(min(length + 1, 256))
                user32.GetWindowTextW(hwnd, buf, len(buf))
                title = buf.value
            exstyle = user32.GetWindowLongW(hwnd, GWL_EXSTYLE)
            items.append({"pid": int(pid.value), "title": title, "exstyle": int(exstyle)})
            return True

        try:
            user32.EnumWindows(EnumWindowsProc(cb), 0)
            return items
        except Exception:
            return None
