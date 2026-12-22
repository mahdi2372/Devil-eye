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
from .helpers import expand_windows_path, hash_file, is_self_meipass, is_self_process, verify_signatures_batch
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
        status_by_path, failed_batches = verify_signatures_batch(paths)
        if failed_batches:
            r.errors.append(f"Authenticode query failed for {failed_batches} batch(es)")

        do_pe = bool(ctx.policy.get("pe_inspection", True))
        byovd_names, _byovd_hashes = load_byovd_catalog()
        pe_cache: Dict[str, dict] = {}
        for p in paths:
            low = p.lower()
            row = status_by_path.get(low) or {}
            status = row.get("Status") or "Unchecked"
            publisher = row.get("Publisher") or ""
            chain_valid = row.get("chain_valid")
            exists = status != "FileMissing" and Path(p).is_file()
            sha = ""
            if exists:
                try:
                    if Path(p).stat().st_size <= 25 * 1024 * 1024:
                        sha = hash_file(p)
                except OSError:
                    sha = ""
            pe_info: dict = {}
            in_os = low.startswith(TRUSTED_OS_PREFIXES)
            is_self = is_self_meipass(p) or is_self_process(path=p)
            is_sys = low.endswith(".sys")
            is_ms_pub = "microsoft" in publisher.lower()
            is_byovd_name = Path(low).name in byovd_names
            # Inspect unsigned/invalid, non-OS, non-trusted-publisher user binaries, BYOVD, or non-MS drivers
            in_prog_files = low.startswith(("c:\\program files\\", "c:\\program files (x86)\\"))
            is_trusted_pub = any(tp in publisher.lower() for tp in ctx.policy.trusted_publishers)
            if do_pe and exists and not is_self and (not chain_valid or not in_os or (is_sys and not is_ms_pub) or is_byovd_name):
                want_strings = bool(not chain_valid or is_sys or (not in_os and not in_prog_files and not is_trusted_pub))
                pe_info = inspect_pe(p, scan_strings=want_strings)
                pe_cache[low] = pe_info
            ev = Evidence(
                kind="signature",
                source="WinVerifyTrust/Authenticode",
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
        seen: Dict[str, str] = {}

        def _add(raw_path: str) -> None:
            p = expand_windows_path(raw_path)
            if p and not is_self_meipass(p):
                seen.setdefault(p.lower(), p)

        protected_pids = {
            int(proc.get("pid") or -1)
            for proc in (ctx.shared.get("processes") or [])
            if proc.get("pid") and ctx.policy.is_protected_name((proc.get("name") or "").lower())
        }
        for proc in ctx.shared.get("processes") or []:
            p = expand_windows_path(proc.get("path") or "")
            if p and not is_self_process(proc.get("pid"), p):
                seen.setdefault(p.lower(), p)
        for item in ctx.shared.get("modules") or []:
            mpath = expand_windows_path(item.get("module_path") or "")
            if not mpath or is_self_meipass(mpath):
                continue
            low = mpath.lower()
            # Verify all non-OS modules everywhere + OS modules inside protected processes;
            # skip hundreds of redundant WinSxS/System32 OS DLLs loaded into unrelated tools.
            if not low.startswith(TRUSTED_OS_PREFIXES) or int(item.get("pid") or -1) in protected_pids:
                seen.setdefault(low, mpath)
        for ev_kind in ("service", "driver"):
            for item in ctx.shared.get(f"{ev_kind}s") or []:
                _add(item.get("module_path") or item.get("image_path") or "")
        for ov in ctx.shared.get("overlays") or []:
            _add(ov.get("process_path") or "")
        for ep in ctx.shared.get("extra_binary_paths") or []:
            _add(ep)
        return list(seen.values())
