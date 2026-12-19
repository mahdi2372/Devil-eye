"""Code signing + SHA-256 + static PE metadata collector.

Uses ``Get-AuthenticodeSignature`` (batched) to obtain status/publisher/
timestamp for every unique binary path observed across processes, loaded
modules, services, and drivers. Computes SHA-256 and runs lightweight static PE
inspection on non-OS / unsigned binaries so packers, injection imports,
masquerades, and Free Fire panel indicators are captured cleanly.
"""

from __future__ import annotations

from pathlib import Path
from typing import Dict, List

from ..core.models import CollectorResult, Evidence
from ..core.platform_info import is_windows
from .base import Collector, PipelineContext
from .helpers import expand_windows_path, hash_file, is_self_meipass, is_self_process, powershell_json, ps_quote
from .kernel_boot import load_byovd_catalog
from .pe_inspect import inspect_pe

TRUSTED_OS_PREFIXES = (
    "c:\\windows\\system32\\",
    "c:\\windows\\syswow64\\",
    "c:\\windows\\winsxs\\",
)


class SignatureCollector(Collector):
    name = "signatures"
    description = "Authenticode status, publisher, SHA-256, and static PE metadata"
    weight = 0.9
    sources = [
        "Authenticode Signature",
        "WinVerifyTrust Result",
        "Certificate Chain",
        "TrustedPublisher Store (consulted)",
        "Static PE Header & Import Inspection",
    ]

    def collect(self, ctx: PipelineContext) -> CollectorResult:
        r = self._result()
        if not is_windows():
            return r
        paths = self._unique_paths(ctx)
        if not paths:
            return r
        status_by_path: Dict[str, dict] = {}
        # Batch in chunks to keep the PowerShell command line sane.
        for i in range(0, len(paths), 48):
            chunk = paths[i : i + 48]
            arr = "@(" + ",".join(ps_quote(p) for p in chunk) + ")"
            rows = powershell_json(
                f"{arr} | ForEach-Object {{ if (Test-Path -LiteralPath $_) {{ "
                "$s = Get-AuthenticodeSignature -LiteralPath $_; "
                "[pscustomobject]@{ Path=$_; Status=$s.Status.ToString(); "
                "Publisher=if($s.SignerCertificate){$s.SignerCertificate.Subject}else{''}; "
                "NotAfter=if($s.SignerCertificate){$s.SignerCertificate.NotAfter.ToString('o')}else{''}; "
                "Timestamp=if($s.TimeStamperCertificate){$s.TimeStamperCertificate.NotAfter.ToString('o')}else{''} } "
                "} else { [pscustomobject]@{ Path=$_; Status='FileMissing'; Publisher=''; NotAfter=''; Timestamp='' } } }",
                timeout=90,
            )
            if rows is None:
                r.errors.append("Authenticode query failed for a batch")
                continue
            for row in rows:
                status_by_path[(row.get("Path") or "").lower()] = row

        do_pe = bool(ctx.policy.get("pe_inspection", True))
        byovd_names, _byovd_hashes = load_byovd_catalog()
        pe_cache: Dict[str, dict] = {}
        for p in paths:
            low = p.lower()
            row = status_by_path.get(low) or {"Status": "UnknownError"}
            status = row.get("Status") or "UnknownError"
            publisher = row.get("Publisher") or ""
            chain_valid = status == "Valid"
            exists = status != "FileMissing" and Path(p).is_file()
            sha = ""
            if exists:
                try:
                    if Path(p).stat().st_size <= 100 * 1024 * 1024:
                        sha = hash_file(p)
                except OSError:
                    sha = ""
            pe_info: dict = {}
            in_os = low.startswith(TRUSTED_OS_PREFIXES)
            is_self = is_self_meipass(p) or is_self_process(path=p)
            is_sys = low.endswith(".sys")
            is_ms_pub = "microsoft" in publisher.lower()
            is_byovd_name = Path(low).name in byovd_names
            # Inspect unsigned/invalid, non-OS, BYOVD-named, or non-Microsoft kernel .sys drivers
            if do_pe and exists and not is_self and (not chain_valid or not in_os or (is_sys and not is_ms_pub) or is_byovd_name):
                pe_info = inspect_pe(p, scan_strings=(not chain_valid or is_sys))
                pe_cache[low] = pe_info
            ev = Evidence(
                kind="signature",
                source="Get-AuthenticodeSignature",
                collector=self.name,
                process_path=p,
                hash_sha256=sha,
                data={
                    "path": p,
                    "status": status,
                    "publisher": publisher,
                    "timestamp": row.get("Timestamp") or "",
                    "chain_valid": chain_valid,
                    "sha256": sha,
                    "exists": exists,
                    "pe": pe_info,
                },
            )
            r.evidences.append(ev)
        ctx.shared["signatures"] = {
            e.data["path"].lower(): e.data for e in r.evidences
        }
        ctx.shared["pe_files"] = pe_cache
        r.metrics = {"checked": len(paths), "pe_inspected": len(pe_cache)}
        return r

    # ------------------------------------------------------------------
    def _unique_paths(self, ctx: PipelineContext) -> List[str]:
        seen: Dict[str, None] = {}
        for proc in ctx.shared.get("processes") or []:
            p = expand_windows_path(proc.get("path") or "")
            if p and not is_self_process(proc.get("pid"), p):
                seen.setdefault(p)
        for ev_kind in ("module", "service", "driver"):
            for item in ctx.shared.get(f"{ev_kind}s") or []:
                p = expand_windows_path(item.get("module_path") or item.get("image_path") or "")
                if p and not is_self_meipass(p):
                    seen.setdefault(p)
        for ov in ctx.shared.get("overlays") or []:
            p = expand_windows_path(ov.get("process_path") or "")
            if p:
                seen.setdefault(p)
        for ep in ctx.shared.get("extra_binary_paths") or []:
            p = expand_windows_path(ep)
            if p and not is_self_meipass(p):
                seen.setdefault(p)
        return list(seen)
