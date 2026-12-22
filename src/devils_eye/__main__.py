"""Devil's Eye CLI.

Examples:
    python -m devils_eye                      # ONE-CLICK: full scan + dashboard + browser
    python -m devils_eye scan                 # full scan only
    python -m devils_eye monitor --interval 10
    python -m devils_eye scan --forensic      # post-session forensic mode
    python -m devils_eye serve --port 8080
    python -m devils_eye selftest

When packaged as DevilsEye.exe, double-clicking it runs the one-click
workflow: environment check → telemetry availability → full inspection →
correlation → scoring → report, then opens the dashboard in the browser.
"""

from __future__ import annotations

import argparse
import json
import sys

from . import APP_NAME, __version__
from .core.config import Policy, default_workspace
from .core.logging_setup import setup_logging


def _load_policy(args) -> Policy:
    return Policy.load(args.policy) if args.policy else Policy.load()


def cmd_scan(args) -> int:
    from .pipeline.orchestrator import Orchestrator

    orch = Orchestrator(
        policy=_load_policy(args),
        etw=args.etw,
        adb_check=True if getattr(args, "adb_check", False) else None,
        threat_intel=True if getattr(args, "threat_intel", False) else None,
        vt_api_key=getattr(args, "vt_api_key", "") or "",
        tournament_secret=getattr(args, "tournament_secret", "") or "",
    )
    try:
        from .cli_menu import _run_animated_scan

        mode = "forensic" if getattr(args, "forensic", False) else "scan"
        session = _run_animated_scan(orch, mode=mode)
        v = session.verdict
        print(f"\n{'=' * 62}\n{APP_NAME} v{__version__} — scan {session.scan_id} ({mode})")
        print(f"VERDICT:  {v.level}   score={v.score:.1f}/100   confidence={v.confidence:.0%}   coverage={v.telemetry_coverage:.0%}")
        print("-" * 62)
        for line in v.rationale:
            print(" •", line)
        if session.limitations:
            print("-" * 62)
            print(f"telemetry limitations ({len(session.limitations)}):")
            for lim in session.limitations[:8]:
                print(f"  - {lim.source}: {lim.reason}")
        print("-" * 62)
        for path in session.report_paths:
            print("report:", path)
        if args.json_out:
            with open(args.json_out, "w", encoding="utf-8") as fh:
                json.dump(session.to_dict(), fh, indent=2, default=str)
            print("json:", args.json_out)
        return 0
    finally:
        orch.store.close()


def cmd_monitor(args) -> int:
    import time

    from .pipeline.orchestrator import Orchestrator

    orch = Orchestrator(policy=_load_policy(args), etw=args.etw,
                        tournament_secret=getattr(args, "tournament_secret", "") or "")
    try:
        from .cli_menu import _run_animated_scan

        count = 0
        while args.iterations is None or count < args.iterations:
            session = _run_animated_scan(orch, mode="monitor")
            v = session.verdict
            new = ", ".join(session.new_subjects) or "none"
            print(f"[monitor] {session.scan_id} {v.level} score={v.score:.1f} new_subjects: {new}")
            count += 1
            if args.iterations is None or count < args.iterations:
                time.sleep(args.interval)
        return 0
    finally:
        orch.store.close()


def cmd_serve(args) -> int:
    from .api.server import serve

    serve(host=args.host, port=args.port, policy=_load_policy(args),
          initial_scan=not args.no_scan)
    return 0


def cmd_selftest(args) -> int:
    from .integrity.self_check import self_check

    report = self_check(default_workspace())
    print(json.dumps(report, indent=2))
    return 0 if not (report["changed"] or report["removed"]) else 1


def cmd_offline(args) -> int:
    from pathlib import Path
    from .pipeline.orchestrator import Orchestrator

    orch = Orchestrator(policy=_load_policy(args),
                        tournament_secret=getattr(args, "tournament_secret", "") or "")
    try:
        from .cli_menu import _run_animated_scan

        session = _run_animated_scan(orch, mode="offline", offline_root=Path(args.root))
        v = session.verdict
        print(f"\n{APP_NAME} v{__version__} — offline scan {session.scan_id} ({args.root})")
        print(f"VERDICT: {v.level}  score={v.score:.1f}/100  evidence={session.evidence_count}")
        for path in session.report_paths:
            print("report:", path)
        if args.json_out:
            with open(args.json_out, "w", encoding="utf-8") as fh:
                json.dump(session.to_dict(), fh, indent=2, default=str)
        return 0
    finally:
        orch.store.close()


def cmd_export(args) -> int:
    from pathlib import Path
    from .evidence.store import EvidenceStore
    from .reporting.exporter import export_forensic_bundle

    ws = default_workspace()
    store = EvidenceStore(ws / "evidence.db")
    try:
        scans = store.query("SELECT id FROM scans ORDER BY started DESC LIMIT 1") if not args.scan_id else [{"id": args.scan_id}]
        if not scans:
            print("No scans found in EvidenceStore.")
            return 1
        sid = scans[0]["id"]
        out_dir = Path(args.out_dir) if args.out_dir else (ws / "exports")
        rjson = ws / "reports" / f"report-{sid}.json"
        rhtml = ws / "reports" / f"report-{sid}.html"
        if not rjson.exists() or not rhtml.exists():
            print(f"Missing report files for scan {sid}")
            return 1
        zip_path = export_forensic_bundle(sid, rjson, rhtml, store, out_dir)
        print("exported:", zip_path)
        return 0
    finally:
        store.close()


def cmd_verify_bundle(args) -> int:
    from pathlib import Path
    from .reporting.exporter import verify_forensic_bundle

    res = verify_forensic_bundle(Path(args.bundle), secret=getattr(args, "tournament_secret", "") or "")
    print(json.dumps(res, indent=2))
    return 0 if res.get("valid") else 1


def cmd_verify_report(args) -> int:
    from pathlib import Path
    from .reporting.exporter import verify_report_file

    ws = default_workspace()
    res = verify_report_file(
        Path(args.report),
        secret=getattr(args, "tournament_secret", "") or "",
        db_path=ws / "evidence.db",
    )
    print(json.dumps(res, indent=2))
    return 0 if res.get("valid") else 1


def cmd_verify_db(args) -> int:
    from .evidence.store import EvidenceStore

    store = EvidenceStore(default_workspace() / "evidence.db")
    try:
        res = store.verify_integrity_chain()
        print(json.dumps(res, indent=2))
        return 0 if res.get("valid") else 1
    finally:
        store.close()


def cmd_oneclick(elevated_declined: bool = False) -> int:
    """Double-click experience: auto-elevates to Administrator via Windows UAC
    and opens the interactive console menu with all scan & forensic options.
    """
    from .cli_menu import run_interactive_menu

    return run_interactive_menu(elevated_declined=elevated_declined)


def main(argv=None) -> int:
    import os

    for stream in (sys.stdout, sys.stderr):
        reconf = getattr(stream, "reconfigure", None)
        if reconf is not None:
            try:
                reconf(encoding="utf-8", errors="replace")
            except Exception:
                pass

    parser = argparse.ArgumentParser(prog="devils-eye", description=f"{APP_NAME} — defensive Windows integrity monitor")
    parser.add_argument("--version", action="version", version=f"{APP_NAME} {__version__}")
    parser.add_argument("--no-elevate", action="store_true", help="do not request UAC elevation on double-click")
    parser.add_argument("--elevated-attempt", action="store_true", help=argparse.SUPPRESS)
    sub = parser.add_subparsers(dest="command", required=False)

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--policy", type=str, default=None, help="path to a policy JSON file")
    common.add_argument("--etw", action="store_true", help="opt-in: enable ETW trace capture")
    common.add_argument("--adb-check", action="store_true", help="opt-in: read-only Android emulator ADB check")
    common.add_argument("--threat-intel", action="store_true", help="opt-in: online SHA-256 MalwareBazaar lookup")
    common.add_argument("--vt-api-key", type=str, default="", help="opt-in: VirusTotal API key for hash lookup")
    common.add_argument("--tournament-secret", type=str, default="", help="optional HMAC key to seal/verify reports")
    common.add_argument("--elevate", action="store_true", help="request Windows UAC elevation if not admin")
    common.add_argument("--elevated-attempt", action="store_true", help=argparse.SUPPRESS)
    common.add_argument("--verbose", action="store_true")

    p_scan = sub.add_parser("scan", parents=[common], help="one-shot full scan")
    p_scan.add_argument("--forensic", action="store_true", help="post-session forensic mode")
    p_scan.add_argument("--json-out", type=str, default=None)
    p_scan.set_defaults(func=cmd_scan)

    p_for = sub.add_parser("forensic", parents=[common], help="full A-to-Z forensic scan (since Day-1 install)")
    p_for.add_argument("--json-out", type=str, default=None)
    p_for.set_defaults(func=lambda a: (setattr(a, "forensic", True) or cmd_scan(a)))

    p_mon = sub.add_parser("monitor", parents=[common], help="real-time monitoring loop")
    p_mon.add_argument("--interval", type=float, default=10.0)
    p_mon.add_argument("--iterations", type=int, default=None, help="stop after N passes (tests)")
    p_mon.set_defaults(func=cmd_monitor)

    p_serve = sub.add_parser("serve", parents=[common], help="dashboard (runs a scan first)")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8080)
    p_serve.add_argument("--no-scan", action="store_true")
    p_serve.set_defaults(func=cmd_serve)

    p_self = sub.add_parser("selftest", help="self-integrity check")
    p_self.set_defaults(func=cmd_selftest)

    p_off = sub.add_parser("offline", parents=[common], help="offline forensic scan of mounted Windows root")
    p_off.add_argument("--root", required=True, help="path to mounted Windows root (e.g. E:\\ or /mnt/win)")
    p_off.add_argument("--json-out", type=str, default=None)
    p_off.set_defaults(func=cmd_offline)

    p_exp = sub.add_parser("export", help="export tamper-evident forensic ZIP bundle")
    p_exp.add_argument("--scan-id", default=None)
    p_exp.add_argument("--out-dir", default=None)
    p_exp.set_defaults(func=cmd_export)

    p_ver = sub.add_parser("verify-bundle", help="verify SHA-256 manifest, chain, and seal of a forensic ZIP")
    p_ver.add_argument("bundle", help="path to DevilsEye-Forensic-*.zip")
    p_ver.add_argument("--tournament-secret", type=str, default="", help="HMAC key if sealed with tournament secret")
    p_ver.set_defaults(func=cmd_verify_bundle)

    p_vrep = sub.add_parser("verify-report", help="verify cryptographic seal & DB chain of report-*.json")
    p_vrep.add_argument("report", help="path to report-<scan_id>.json")
    p_vrep.add_argument("--tournament-secret", type=str, default="", help="HMAC key if sealed with tournament secret")
    p_vrep.set_defaults(func=cmd_verify_report)

    p_vdb = sub.add_parser("verify-db", help="verify tamper-evident hash chain in evidence.db")
    p_vdb.set_defaults(func=cmd_verify_db)

    args = parser.parse_args(argv)
    import logging

    from .core.platform_info import is_elevated, is_windows, try_elevate_self

    setup_logging(logging.DEBUG if getattr(args, "verbose", False) else logging.INFO)
    raw_argv = list(argv) if argv is not None else sys.argv[1:]

    if getattr(args, "elevate", False):
        if is_windows() and not is_elevated() and not getattr(args, "elevated_attempt", False):
            if try_elevate_self(raw_argv):
                return 0
    if getattr(args, "func", None) is None:
        # Double-click / no subcommand → auto-elevate to Administrator, then open menu.
        declined = False
        auto_ok = (
            not getattr(args, "no_elevate", False)
            and not getattr(args, "elevated_attempt", False)
            and os.environ.get("DEVILSEYE_NO_ELEVATE") != "1"
        )
        if auto_ok and is_windows() and not is_elevated():
            if try_elevate_self(raw_argv):
                return 0
            declined = True
        return cmd_oneclick(elevated_declined=declined)
    try:
        return args.func(args)
    except Exception as exc:  # noqa: BLE001 — keep frozen double-click console readable on error
        print(f"\n[Devil's Eye] error: {exc}")
        if getattr(sys, "frozen", False):
            try:
                input("\nPress Enter to exit...")
            except (EOFError, OSError):
                pass
        return 1


if __name__ == "__main__":
    sys.exit(main())
