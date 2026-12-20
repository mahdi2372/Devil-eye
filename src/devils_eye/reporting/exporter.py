"""Forensic Evidence Exporter, Cryptographic Report Seal & Bundle Verifier.

Exports a self-contained, tamper-evident forensic archive (ZIP) containing:
* report.json & report.html (with embedded SHA-256 / optional HMAC-SHA256 seal)
* evidence.json (full raw evidence records for the scan)
* timeline.csv (A-to-Z chronological timeline)
* kernel_drivers.csv (driver provenance & signature audit)
* forensic_chain.jsonl (tamper-evident SHA-256 log entries)
* manifest_sha256.json (SHA-256 checksums for every exported file)
"""

from __future__ import annotations

import copy
import csv
import hashlib
import hmac
import io
import json
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..evidence.store import EvidenceStore


def _csv_bytes(headers: list[str], rows: list[list[Any]]) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(headers)
    for r in rows:
        writer.writerow(["" if v is None else str(v) for v in r])
    return buf.getvalue().encode("utf-8")


def compute_report_seal(payload: Dict[str, Any], chain_head: str = "", secret: str = "") -> Dict[str, Any]:
    """Compute canonical SHA-256 + verdict-digest + optional HMAC-SHA256 seal for a report payload."""
    body = {k: v for k, v in payload.items() if k != "report_seal"}
    canonical = json.dumps(body, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str).encode("utf-8")
    report_sha256 = hashlib.sha256(canonical).hexdigest()
    verdict_obj = body.get("verdict") or {}
    verdict_summary = {
        "scan_id": (body.get("scan") or {}).get("scan_id"),
        "level": verdict_obj.get("level"),
        "score": verdict_obj.get("score"),
        "indicators": [
            (i.get("id"), i.get("rule_id"), round(float(i.get("risk_contribution") or 0.0), 4))
            for i in (body.get("indicators") or [])
        ],
    }
    verdict_digest = hashlib.sha256(
        json.dumps(verdict_summary, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    binding_msg = f"{report_sha256}|{verdict_digest}|{chain_head}".encode("utf-8")
    seal_fp = hashlib.sha256(binding_msg).hexdigest()[:16].upper()
    out: Dict[str, Any] = {
        "algorithm": "HMAC-SHA256" if secret else "SHA256-CHAIN",
        "fingerprint": seal_fp,
        "report_sha256": report_sha256,
        "verdict_digest": verdict_digest,
        "chain_head": chain_head,
        "hmac_sha256": "",
    }
    if secret:
        out["hmac_sha256"] = hmac.new(secret.encode("utf-8"), binding_msg, hashlib.sha256).hexdigest()
    return out


def verify_report_payload(payload: Dict[str, Any], secret: str = "") -> Dict[str, Any]:
    """Independently verify report_seal inside a parsed report JSON dict."""
    seal = payload.get("report_seal")
    if not isinstance(seal, dict):
        return {"valid": False, "error": "report_seal missing"}
    expected_fp = seal.get("fingerprint") or ""
    chain_head = seal.get("chain_head") or ""
    recomputed = compute_report_seal(payload, chain_head=chain_head, secret=secret)

    sha_ok = hmac.compare_digest(recomputed["report_sha256"], str(seal.get("report_sha256") or ""))
    ver_ok = hmac.compare_digest(recomputed["verdict_digest"], str(seal.get("verdict_digest") or ""))
    fp_ok = hmac.compare_digest(recomputed["fingerprint"], str(expected_fp))

    hmac_ok = True
    if seal.get("algorithm") == "HMAC-SHA256" or secret:
        if not secret or not seal.get("hmac_sha256"):
            hmac_ok = False
        else:
            hmac_ok = hmac.compare_digest(recomputed["hmac_sha256"], str(seal.get("hmac_sha256") or ""))

    valid = bool(sha_ok and ver_ok and fp_ok and hmac_ok)
    reasons = []
    if not sha_ok:
        reasons.append("report JSON modified (SHA-256 mismatch)")
    if not ver_ok:
        reasons.append("verdict/indicators tampered")
    if not fp_ok:
        reasons.append("seal fingerprint mismatch")
    if not hmac_ok:
        reasons.append("HMAC signature mismatch or wrong tournament secret")
    return {
        "valid": valid,
        "algorithm": seal.get("algorithm"),
        "fingerprint": expected_fp,
        "sha_ok": sha_ok,
        "verdict_ok": ver_ok,
        "hmac_ok": hmac_ok,
        "chain_head": chain_head,
        "reasons": reasons,
    }


def verify_report_file(report_json_path: Path, secret: str = "", db_path: Optional[Path] = None) -> Dict[str, Any]:
    """Verify a standalone report-<scan_id>.json file and optionally cross-check against evidence.db."""
    p = Path(report_json_path)
    if not p.is_file():
        return {"valid": False, "error": f"report not found: {p}"}
    try:
        payload = copy.deepcopy(json.loads(p.read_text(encoding="utf-8")))
    except (OSError, json.JSONDecodeError) as exc:
        return {"valid": False, "error": str(exc)}
    res = verify_report_payload(payload, secret=secret)
    res["scan_id"] = (payload.get("scan") or {}).get("scan_id")
    if db_path and Path(db_path).is_file() and res.get("scan_id"):
        store = EvidenceStore(Path(db_path))
        try:
            chain = store.verify_integrity_chain(res["scan_id"])
            res["db_chain_valid"] = chain.get("valid")
            if not chain.get("valid"):
                res["valid"] = False
                res.setdefault("reasons", []).append("evidence.db forensic_log chain broken")
        finally:
            store.close()
    return res


def _verify_chain_rows(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    broken: List[int] = []
    prev_expected: Optional[str] = None
    last_hash = ""
    for i, row in enumerate(rows):
        row_prev = str(row.get("prev_hash") or "")
        if i == 0:
            prev_expected = row_prev or ("0" * 64)
        if row_prev != prev_expected:
            broken.append(int(row.get("seq") or i))
        body = (
            f"{row_prev}|{row.get('scan_id')}|{float(row.get('ts') or 0.0):.6f}"
            f"|{row.get('event_type')}|{row.get('payload_json')}"
        ).encode("utf-8")
        expected_entry = hashlib.sha256(body).hexdigest()
        if str(row.get("entry_hash") or "") != expected_entry:
            broken.append(int(row.get("seq") or i))
        prev_expected = str(row.get("entry_hash") or "")
        last_hash = prev_expected
    return {
        "valid": len(broken) == 0 and len(rows) > 0,
        "entries": len(rows),
        "broken_seqs": sorted(set(broken)),
        "chain_head": last_hash,
    }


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
        "report_seal": report_payload.get("report_seal") or {},
        "files": {name: hashlib.sha256(data).hexdigest() for name, data in files.items()},
    }
    manifest_bytes = json.dumps(manifest, indent=2).encode("utf-8")

    with zipfile.ZipFile(bundle_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
        zf.writestr("manifest_sha256.json", manifest_bytes)
    return bundle_path


def verify_forensic_bundle(bundle_path: Path, secret: str = "") -> Dict[str, Any]:
    """Verify ZIP SHA-256 manifest, independently re-verify forensic_chain.jsonl, and check report_seal."""
    bundle_path = Path(bundle_path)
    if not bundle_path.is_file():
        return {"valid": False, "error": f"bundle not found: {bundle_path}"}
    with zipfile.ZipFile(bundle_path, "r") as zf:
        names = set(zf.namelist())
        if "manifest_sha256.json" not in names:
            return {"valid": False, "error": "manifest_sha256.json missing"}
        manifest = json.loads(zf.read("manifest_sha256.json").decode("utf-8"))
        mismatches = []
        missing = []
        for fname, expected_sha in (manifest.get("files") or {}).items():
            if fname not in names:
                missing.append(fname)
                continue
            actual = hashlib.sha256(zf.read(fname)).hexdigest()
            if actual != expected_sha:
                mismatches.append({"file": fname, "expected": expected_sha, "actual": actual})

        # Independently re-hash every link inside forensic_chain.jsonl (do NOT trust manifest metadata alone)
        chain_reverified = {"valid": False, "entries": 0, "broken_seqs": []}
        if "forensic_chain.jsonl" in names:
            raw_chain = zf.read("forensic_chain.jsonl").decode("utf-8", "replace")
            rows = [json.loads(line) for line in raw_chain.splitlines() if line.strip()]
            chain_reverified = _verify_chain_rows(rows)

        # Independently verify report.json seal if present
        seal_res = {"valid": True}
        if "report.json" in names:
            rep = json.loads(zf.read("report.json").decode("utf-8", "replace"))
            if "report_seal" in rep:
                seal_res = verify_report_payload(rep, secret=secret)

        chain_ok = bool(chain_reverified.get("valid")) and bool((manifest.get("chain_verification") or {}).get("valid", True))
        return {
            "valid": not mismatches and not missing and chain_ok and bool(seal_res.get("valid", True)),
            "scan_id": manifest.get("scan_id"),
            "checked_files": len(manifest.get("files") or {}),
            "missing": missing,
            "mismatches": mismatches,
            "chain_verification": chain_reverified,
            "seal_verification": seal_res,
        }
