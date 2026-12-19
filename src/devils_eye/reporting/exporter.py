"""Forensic Evidence Exporter & Cryptographic Bundle Verifier.

Exports a self-contained, tamper-evident forensic archive (ZIP) containing:
* report.json & report.html
* evidence.json (full raw evidence records for the scan)
* timeline.csv (A-to-Z chronological timeline)
* kernel_drivers.csv (driver provenance & signature audit)
* forensic_chain.jsonl (tamper-evident SHA-256 log entries)
* manifest_sha256.json (SHA-256 checksums for every exported file)
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import zipfile
from pathlib import Path
from typing import Any, Dict

from ..evidence.store import EvidenceStore


def _csv_bytes(headers: list[str], rows: list[list[Any]]) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(headers)
    for r in rows:
        writer.writerow(["" if v is None else str(v) for v in r])
    return buf.getvalue().encode("utf-8")


def export_forensic_bundle(
    scan_id: str,
    report_json_path: Path,
    report_html_path: Path,
    store: EvidenceStore,
    out_dir: Path,
) -> Path:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    bundle_path = out_dir / f"DevilsEye-Forensic-{scan_id}.zip"

    report_payload = json.loads(Path(report_json_path).read_text(encoding="utf-8"))
    evidence_rows = store.query("SELECT * FROM evidence WHERE scan_id=?", (scan_id,))
    chain_rows = store.query("SELECT * FROM forensic_log WHERE scan_id=? ORDER BY seq ASC", (scan_id,))
    chain_status = store.verify_integrity_chain(scan_id)

    files: Dict[str, bytes] = {
        "report.json": Path(report_json_path).read_bytes(),
        "report.html": Path(report_html_path).read_bytes(),
        "evidence.json": json.dumps(evidence_rows, indent=2, ensure_ascii=False, default=str).encode("utf-8"),
        "timeline.csv": _csv_bytes(
            ["Timestamp (UTC)", "Category", "Source", "Detail"],
            [[t.get("time_iso"), t.get("category"), t.get("source"), t.get("detail")]
             for t in report_payload.get("forensic_timeline", [])],
        ),
        "kernel_drivers.csv": _csv_bytes(
            ["Name", "Path", "State", "Signature", "Publisher", "SHA256"],
            [[d.get("name"), d.get("path"), d.get("state"), d.get("signature"), d.get("publisher", ""), d.get("sha256", "")]
             for d in report_payload.get("drivers", [])],
        ),
        "forensic_chain.jsonl": "\n".join(
            json.dumps(r, ensure_ascii=False, default=str) for r in chain_rows
        ).encode("utf-8"),
    }

    manifest = {
        "scan_id": scan_id,
        "chain_verification": chain_status,
        "files": {name: hashlib.sha256(data).hexdigest() for name, data in files.items()},
    }
    manifest_bytes = json.dumps(manifest, indent=2).encode("utf-8")

    with zipfile.ZipFile(bundle_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
        zf.writestr("manifest_sha256.json", manifest_bytes)
    return bundle_path


def verify_forensic_bundle(bundle_path: Path) -> Dict[str, Any]:
    """Verify SHA-256 manifest integrity for an exported forensic ZIP bundle."""
    bundle_path = Path(bundle_path)
    if not bundle_path.is_file():
        return {"valid": False, "error": f"bundle not found: {bundle_path}"}
    with zipfile.ZipFile(bundle_path, "r") as zf:
        if "manifest_sha256.json" not in zf.namelist():
            return {"valid": False, "error": "manifest_sha256.json missing"}
        manifest = json.loads(zf.read("manifest_sha256.json").decode("utf-8"))
        mismatches = []
        missing = []
        for fname, expected_sha in (manifest.get("files") or {}).items():
            if fname not in zf.namelist():
                missing.append(fname)
                continue
            actual = hashlib.sha256(zf.read(fname)).hexdigest()
            if actual != expected_sha:
                mismatches.append({"file": fname, "expected": expected_sha, "actual": actual})
        return {
            "valid": not mismatches and not missing and bool((manifest.get("chain_verification") or {}).get("valid", True)),
            "scan_id": manifest.get("scan_id"),
            "checked_files": len(manifest.get("files") or {}),
            "missing": missing,
            "mismatches": mismatches,
            "chain_verification": manifest.get("chain_verification"),
        }
