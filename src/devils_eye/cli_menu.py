"""Interactive Windows/Console Launcher Menu for Devil's Eye.

When double-clicked (no CLI subcommand), Devil's Eye automatically requests
Windows UAC Administrator privileges (falling back gracefully if declined)
and opens this interactive menu instead of jumping blindly into a single flow.
"""

from __future__ import annotations

import json
import os
import socket
import sys
import threading
import time
import webbrowser
from pathlib import Path
from typing import Callable, Optional

from . import APP_NAME, __version__
from .core.config import Policy, default_workspace
from .core.platform_info import hostname, is_elevated, is_windows, os_description, try_elevate_self
from .native import native_available

_ANSI_ENABLED = False


def _setup_console() -> None:
    global _ANSI_ENABLED
    if is_windows() and sys.stdout.isatty():
        try:
            import ctypes

            kernel32 = ctypes.windll.kernel32
            h = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
            mode = ctypes.c_uint32()
            if kernel32.GetConsoleMode(h, ctypes.byref(mode)):
                kernel32.SetConsoleMode(h, mode.value | 0x0004)  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
                _ANSI_ENABLED = True
            role = "Administrator" if is_elevated() else "Standard Mode"
            kernel32.SetConsoleTitleW(f"{APP_NAME} v{__version__} [{role}]")
        except Exception:
            _ANSI_ENABLED = False
    else:
        _ANSI_ENABLED = bool(sys.stdout.isatty() and not is_windows())


def _c(text: str, code: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _ANSI_ENABLED else text


def _pick_free_port(start: int = 8080) -> int:
    for port in range(start, start + 25):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    return start


def _pause(prompt: str = "Press Enter to return to menu...") -> None:
    try:
        input(f"\n{_c(prompt, '90')}")
    except (EOFError, OSError):
        pass


def _print_banner(elevated_declined: bool = False) -> None:
    ws = default_workspace()
    elev = is_elevated()
    nat = native_available()
    admin_badge = _c("ELEVATED (Administrator)", "92;1") if elev else _c("LIMITED (Standard User)", "93;1")
    nat_badge = _c("LOADED (DevilsEyeNative.dll)", "96") if nat else _c("Pure-Python Fallback", "90")

    print()
    print(_c("=" * 72, "36"))
    print(_c(f"  {APP_NAME.upper()} v{__version__}  —  Anti-Cheat & Full Forensic Suite", "97;1"))
    print(_c(f"  Host: {hostname()}   |   OS: {os_description()}", "37"))
    print(f"  Privileges: {admin_badge}   |   Native C++: {nat_badge}")
    print(_c(f"  Workspace:  {ws}", "90"))
    print(_c("=" * 72, "36"))
    if elevated_declined and not elev:
        print(_c("  [!] UAC elevation was declined/unavailable; kernel/USN/MFT/RAM scopes are limited.", "93"))
    elif not elev and is_windows():
        print(_c("  [!] Tip: Press [A] to relaunch with Administrator rights for full forensics.", "93"))
    print()
    print(f"  {_c('[1]', '96;1')} Quick Scan + Open Liquid Glass Dashboard")
    print(f"  {_c('[2]', '96;1')} Full A-to-Z Forensic Audit + Open Dashboard {_c('(Recommended)', '92')}")
    print(f"  {_c('[3]', '95;1')} Ultra Power Mode {_c('(Forensic + ETW Live + ADB + Threat Intel)', '90')}")
    print(f"  {_c('[4]', '96;1')} Live Real-Time Monitor Loop {_c('(10s continuous sweep)', '90')}")
    print(f"  {_c('[5]', '96;1')} Open Liquid Glass Web Dashboard Only")
    off_hint = _c(r"(E:\, backup folder)", "90")
    print(f"  {_c('[6]', '96;1')} Offline Mounted Drive / Triage Image Scan {off_hint}")
    print(f"  {_c('[7]', '96;1')} Export Forensic Evidence ZIP Bundle {_c('(latest scan)', '90')}")
    print(f"  {_c('[8]', '96;1')} Verify Report Seal / Forensic ZIP / Evidence DB Integrity")
    print(f"  {_c('[9]', '96;1')} Console-Only Forensic Summary {_c('(no browser)', '90')}")
    if not elev and is_windows():
        print(f"  {_c('[A]', '93;1')} Relaunch as Administrator (UAC)")
    print(f"  {_c('[0]', '91;1')} Exit")
    print()


def _print_verdict(session) -> None:
    v = session.verdict
    color = {
        "CLEAN": "92;1", "LOW RISK": "92", "SUSPICIOUS": "93;1",
        "HIGH RISK": "91;1", "CRITICAL": "91;1",
    }.get(v.level, "97;1")
    print(_c("-" * 68, "90"))
    print(f"  Scan ID:   {session.scan_id} ({session.mode})")
    print(f"  VERDICT:   {_c(v.level, color)}   |   Score: {v.score:.1f}/100   |   Conf: {v.confidence:.0%}   |   Cov: {v.telemetry_coverage:.0%}")
    for line in (v.rationale or [])[:6]:
        if v.level != "CLEAN" and "No indicators fired" not in line:
            print(_c(f"   * {line}", "91;1"))
        else:
            print(f"   * {line}")
    for rp in session.report_paths:
        print(_c(f"  report: {rp}", "90"))
    print(_c("-" * 68, "90"))


def _run_animated_scan(orch, mode: str, offline_root: Optional[Path] = None):
    """Run a scan with an honest, indeterminate eye animation on interactive terminals."""
    if not getattr(sys.stdout, "isatty", lambda: False)():
        return orch.run(mode=mode, offline_root=offline_root)

    stop = threading.Event()

    def animate() -> None:
        start = time.monotonic()
        frame = 0
        eyes = ("◉", "◎", "◉", "◎")
        width = 18
        while not stop.wait(0.12):
            step = frame % (2 * (width - 1))
            pos = step if step < width else 2 * (width - 1) - step
            bar = "·" * pos + "◆" + "·" * (width - 1 - pos)
            elapsed = int(time.monotonic() - start)
            clock = f"{elapsed // 60:02d}:{elapsed % 60:02d}"
            line = f"  {eyes[frame % len(eyes)]} DEVIL'S EYE  {mode.upper():<8} [{bar}] {clock}"
            sys.stdout.write("\r" + _c(line, "96;1"))
            sys.stdout.flush()
            frame += 1

    worker = threading.Thread(target=animate, name="devils-eye-progress", daemon=True)
    worker.start()
    try:
        return orch.run(mode=mode, offline_root=offline_root)
    finally:
        stop.set()
        worker.join(timeout=1.0)
        sys.stdout.write("\r" + (" " * 80) + "\r")
        sys.stdout.flush()


def _launch_dashboard_for(orch, seed_sessions=None, initial_scan: bool = False) -> None:
    from .api.server import serve

    port = _pick_free_port()
    url = f"http://127.0.0.1:{port}/"
    print(_c(f"\n  Opening Liquid Glass Dashboard at {url}", "96;1"))
    print(_c("  Press Ctrl+C in this window to stop the server and return to menu.\n", "90"))
    threading.Timer(1.0, lambda: webbrowser.open(url)).start()
    try:
        serve(
            host="127.0.0.1", port=port, policy=orch.policy,
            initial_scan=initial_scan, orchestrator=orch, seed_sessions=seed_sessions,
        )
    except KeyboardInterrupt:
        print("\n  Dashboard stopped.")


def _run_scan_flow(
    mode: str = "scan",
    etw: bool = False,
    adb: bool = False,
    threat_intel: bool = False,
    open_browser: bool = True,
    policy: Optional[Policy] = None,
    vt_key: str = "",
    secret: str = "",
) -> None:
    from .pipeline.orchestrator import Orchestrator

    orch = Orchestrator(
        policy=policy or Policy.load(),
        etw=etw,
        adb_check=True if adb else None,
        threat_intel=True if threat_intel else None,
        vt_api_key=vt_key,
        tournament_secret=secret,
    )
    try:
        print(_c(f"\n  Running {mode} inspection (read-only)...", "96"))
        session = _run_animated_scan(orch, mode=mode)
        _print_verdict(session)
        if open_browser:
            _launch_dashboard_for(orch, seed_sessions=[session], initial_scan=False)
        else:
            _pause()
    finally:
        orch.store.close()


def _action_ultra(policy: Optional[Policy]) -> None:
    try:
        secret = input("  Tournament Admin HMAC Secret (Enter to skip): ").strip()
        vt_key = input("  Optional VirusTotal API key (Enter to skip): ").strip()
    except (EOFError, OSError):
        return
    _run_scan_flow(
        mode="forensic", etw=True, adb=True, threat_intel=True,
        open_browser=True, policy=policy, vt_key=vt_key, secret=secret,
    )


def _action_monitor(policy: Optional[Policy]) -> None:
    from .pipeline.orchestrator import Orchestrator

    orch = Orchestrator(policy=policy or Policy.load())
    print(_c("\n  Live Monitor started (10s sweep, Ctrl+C to return to menu)...", "96"))
    try:
        while True:
            sess = _run_animated_scan(orch, mode="monitor")
            v = sess.verdict
            new = ", ".join(sess.new_subjects) or "none"
            print(f"  [monitor] {sess.scan_id}  {v.level} ({v.score:.1f}/100)  new: {new}")
            time.sleep(10.0)
    except KeyboardInterrupt:
        print("\n  Monitor stopped.")
    finally:
        orch.store.close()
    _pause()


def _action_dashboard_only(policy: Optional[Policy]) -> None:
    from .pipeline.orchestrator import Orchestrator

    orch = Orchestrator(policy=policy or Policy.load())
    try:
        _launch_dashboard_for(orch, seed_sessions=None, initial_scan=False)
    finally:
        orch.store.close()


def _action_offline(policy: Optional[Policy]) -> None:
    from .pipeline.orchestrator import Orchestrator

    try:
        raw_root = input(r"  Mounted Windows root or triage folder (e.g. E:\): ").strip().strip('"')
    except (EOFError, OSError):
        return
    if not raw_root:
        return
    root = Path(raw_root)
    if not root.is_dir():
        print(_c(f"  Directory not found: {root}", "91"))
        _pause()
        return
    orch = Orchestrator(policy=policy or Policy.load())
    try:
        sess = _run_animated_scan(orch, mode="offline", offline_root=root)
        _print_verdict(sess)
    finally:
        orch.store.close()
    _pause()


def _action_export() -> None:
    from .evidence.store import EvidenceStore
    from .reporting.exporter import export_forensic_bundle

    ws = default_workspace()
    store = EvidenceStore(ws / "evidence.db")
    try:
        scans = store.query("SELECT id FROM scans ORDER BY started DESC LIMIT 1")
        if not scans:
            print(_c("  No scans recorded yet. Run option [1] or [2] first.", "93"))
            _pause()
            return
        sid = scans[0]["id"]
        rjson = ws / "reports" / f"report-{sid}.json"
        rhtml = ws / "reports" / f"report-{sid}.html"
        if not rjson.exists() or not rhtml.exists():
            print(_c(f"  Report files missing for scan {sid}.", "91"))
            _pause()
            return
        out = export_forensic_bundle(sid, rjson, rhtml, store, ws / "exports")
        print(_c(f"\n  Exported tamper-evident bundle: {out}", "92;1"))
    finally:
        store.close()
    _pause()


def _action_verify() -> None:
    from .evidence.store import EvidenceStore
    from .reporting.exporter import verify_forensic_bundle, verify_report_file

    ws = default_workspace()
    try:
        target = input("  Path to report-*.json or DevilsEye-Forensic-*.zip (Enter to verify DB chain): ").strip().strip('"')
        secret = input("  Tournament Admin Secret if sealed with HMAC (Enter to skip): ").strip()
    except (EOFError, OSError):
        return
    if not target:
        store = EvidenceStore(ws / "evidence.db")
        try:
            res = store.verify_integrity_chain()
        finally:
            store.close()
    elif target.lower().endswith(".zip"):
        res = verify_forensic_bundle(Path(target), secret=secret)
    else:
        res = verify_report_file(Path(target), secret=secret, db_path=ws / "evidence.db")
    print("\n" + json.dumps(res, indent=2))
    _pause()


def run_interactive_menu(
    policy: Optional[Policy] = None,
    elevated_declined: bool = False,
    input_fn: Callable[[str], str] = input,
) -> int:
    """Interactive console menu for double-clicked DevilsEye.exe sessions."""
    _setup_console()
    frozen = getattr(sys, "frozen", False)

    while True:
        _print_banner(elevated_declined=elevated_declined)
        try:
            choice = input_fn(_c("  Select an option [0-9]: ", "97;1")).strip().lower()
        except (EOFError, KeyboardInterrupt, OSError):
            print()
            return 0

        try:
            if choice in ("0", "q", "exit"):
                return 0
            if choice == "a" and is_windows() and not is_elevated():
                if try_elevate_self():
                    return 0
                elevated_declined = True
                continue
            if choice == "1":
                _run_scan_flow(mode="scan", open_browser=True, policy=policy)
            elif choice == "2":
                _run_scan_flow(mode="forensic", open_browser=True, policy=policy)
            elif choice == "3":
                _action_ultra(policy)
            elif choice == "4":
                _action_monitor(policy)
            elif choice == "5":
                _action_dashboard_only(policy)
            elif choice == "6":
                _action_offline(policy)
            elif choice == "7":
                _action_export()
            elif choice == "8":
                _action_verify()
            elif choice == "9":
                _run_scan_flow(mode="forensic", open_browser=False, policy=policy)
            else:
                print(_c("  Unknown choice. Enter 0-9.", "93"))
        except Exception as exc:  # noqa: BLE001 — keep interactive EXE open on error
            print(_c(f"\n  [Devil's Eye] error: {exc}", "91"))
            if frozen:
                _pause()
