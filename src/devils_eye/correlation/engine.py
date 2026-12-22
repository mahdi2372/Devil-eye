"""Correlation Engine.

Responsibilities:
1. cluster indicators by subject (binary hash/path);
2. count *independent evidence sources* backing each cluster → corroboration
   factor (the core anti-false-positive lever);
3. link parent/child subjects so chains (loader → injector → game) can be
   escalated as a unit;
4. NEVER decide verdicts — that is the Verdict Engine's job.
"""

from __future__ import annotations

from typing import Dict, List

from ..core.models import CorrelationGroup, Indicator
from ..normalization.normalizer import HostSnapshot

CORROBORATION_STEP = 0.15
CORROBORATION_CAP = 1.6


class CorrelationEngine:
    def run(self, snapshot: HostSnapshot, indicators: List[Indicator]) -> Dict[str, CorrelationGroup]:
        groups: Dict[str, CorrelationGroup] = {}
        for ind in indicators:
            if ind.suppressed:
                continue
            key = ind.subject_key or ind.process_path.lower() or "(host)"
            g = groups.setdefault(
                key,
                CorrelationGroup(subject_key=key, process_path=ind.process_path, pid=ind.pid),
            )
            g.indicator_ids.append(ind.id)
        # Count distinct evidence sources per subject from the snapshot.
        source_map = self._evidence_source_map(snapshot)
        for key, g in groups.items():
            sources = source_map.get(key, set())
            g.evidence_sources = sorted(sources)
            n = max(1, len(sources))
            g.corroboration_factor = min(CORROBORATION_CAP, 1.0 + CORROBORATION_STEP * (n - 1))
        # Link process tree using snapshot ancestry.
        key_by_path = {}
        for view in snapshot.processes.values():
            if view.path:
                key_by_path[view.path.lower()] = view.key
        for key, g in groups.items():
            view = snapshot.find_process_by_path(g.process_path)
            if view and view.parent_path:
                parent_key = key_by_path.get(view.parent_path.lower(), "")
                if parent_key and parent_key in groups:
                    g.parent_key = parent_key
                    groups[parent_key].child_keys.append(key)
        return groups

    # ------------------------------------------------------------------
    @staticmethod
    def _evidence_source_map(snapshot: HostSnapshot) -> Dict[str, set]:
        m: Dict[str, set] = {}

        def add(key: str, source: str) -> None:
            if key:
                m.setdefault(key, set()).add(source)

        for view in snapshot.processes.values():
            add(view.key, "process_inventory")
            if view.signature_status and view.signature_status != "Valid":
                add(view.key, f"signature:{view.signature_status}")
            if view.cmdline:
                add(view.key, "command_line")
            for mod in view.modules:
                mpath = (mod.data.get("module_path") or "").lower()
                add(mpath, "module_inventory")
                if mod.data.get("signature_status"):
                    add(mpath, f"signature:{mod.data.get('signature_status')}")
            if any(mem.data.get("suspicious") for mem in view.memory_regions):
                add(view.key, "memory_regions")
            for t in view.threads:
                if not t.data.get("backed_by_image", True):
                    add(view.key, "thread_metadata")
            for _ in view.network:
                add(view.key, "network_endpoints")
            for ev in view.related_events:
                add(view.key, f"event:{ev.source}#{ev.data.get('event_id')}")
        for ev in snapshot.persistence:
            add((ev.process_path or ev.data.get("data") or "").lower(), f"persistence:{ev.source}")
            add((ev.data.get("data") or "").split(" ")[0].lower(), f"persistence:{ev.source}")
        for ev in snapshot.services + snapshot.drivers:
            dpath = (ev.data.get("image_path") or "").lower()
            add(dpath, f"{ev.kind}:{ev.source}")
            if ev.kind == "driver":
                if ev.data.get("cross_view_hidden_wmi") or ev.data.get("exists_on_disk") is False:
                    add(dpath, "cross_view:kernel")
                if ev.data.get("start") in ("BOOT", "SYSTEM", "AUTO"):
                    add(dpath, "boot_driver_registry")
        for ev in snapshot.tasks:
            action = (ev.data.get("actions") or "").split(";")[0].strip().strip('"')
            add((action.split(" ")[0] if action else "").lower(), f"task:{ev.source}")
        for ev in snapshot.events:
            for key_field in ("Image", "SourceImage", "TargetImage", "NewProcessName", "ImageLoaded", "FilePath"):
                p = (ev.data.get("fields") or {}).get(key_field)
                if p:
                    add(p.lower(), f"event:{ev.source}#{ev.data.get('event_id')}")
        for p, pe in snapshot.pe_files.items():
            if pe.get("packers") or pe.get("cheat_keywords") or pe.get("injection_apis") or pe.get("memory_rw_apis") or pe.get("masquerade_original") or pe.get("auth_sdk_hits") or pe.get("kernel_apis") or pe.get("custom_sig_hits"):
                view = snapshot.find_process_by_path(p)
                add(view.key if view else p, "pe_analysis")
        for ov in snapshot.overlays:
            pp = (ov.data.get("process_path") or ov.process_path or "").lower()
            view = snapshot.find_process_by_path(pp)
            add(view.key if view else pp, "overlay_window")
        for art in snapshot.artifacts:
            akind = art.data.get("artifact") or ""
            apath = (art.data.get("path") or art.process_path or "").lower()
            ash = (art.data.get("sha256") or art.hash_sha256 or "").lower()
            view = snapshot.find_process_by_path(apath)
            tkey = view.key if view else (ash or apath)
            if akind in (
                "prefetch", "bam", "userassist", "staged_binary",
                "shimcache", "muicache", "recycle_bin", "browser_download",
                "recent_lnk", "comdlg_mru", "run_mru", "amcache", "usn_journal",
                "macro_script", "pca", "srum", "zone_identifier", "macro_suite_dir",
            ) and tkey:
                add(tkey, f"artifact:{akind}")
        for df in snapshot.defender:
            comp = df.data.get("component") or ""
            if comp in ("defender_detection", "defender_exclusion"):
                dpath = (df.data.get("path") or df.data.get("value") or df.process_path or "").lower()
                view = snapshot.find_process_by_path(dpath)
                add(view.key if view else dpath, f"defender:{comp}")
            elif comp in ("boot_config", "uefi_secure_boot", "code_integrity_hvci_elam", "cross_view_process"):
                add((df.process_path or comp).lower(), f"kernel_telemetry:{comp}")
            elif comp in (
                "live_handle_access", "threat_intel_hit", "macro_tool",
                "ram_string_hit", "module_hook_or_reflective",
                "ntfs_timestomp", "ntfs_ads", "clock_tamper",
                "etw_session_health", "mitm_proxy", "mitm_cert", "scan_tamper_watchdog",
            ):
                tpath = (df.data.get("source_path") or df.data.get("process_path") or df.data.get("path") or df.process_path or comp).lower()
                view = snapshot.find_process_by_path(tpath)
                add(view.key if view else tpath, f"telemetry:{comp}")
        return m
