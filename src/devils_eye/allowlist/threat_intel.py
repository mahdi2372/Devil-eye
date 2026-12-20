"""Opt-in online Threat-Intel hash reputation lookup (MalwareBazaar / VirusTotal).

Disabled by default to preserve Devil's Eye's zero-network offline posture.
Enabled only when ``--threat-intel`` (or ``--vt-api-key``) is passed by the
operator. Only sends SHA-256 hashes of unsigned/non-OS binaries (never uploads
files).
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Optional

from ..core.config import Policy
from ..core.models import Evidence
from ..normalization.normalizer import HostSnapshot


class ThreatIntelService:
    def __init__(self, policy: Policy):
        self.policy = policy
        self.enabled = bool(policy.get("threat_intel_enabled", False))
        self.vt_key = str(policy.get("vt_api_key") or os.environ.get("VT_API_KEY") or "").strip()
        self._cache: Dict[str, Dict[str, Any]] = {}

    def enrich(self, snapshot: HostSnapshot) -> List[Evidence]:
        if not self.enabled:
            return []
        targets: Dict[str, str] = {}  # sha256 -> path
        for view in snapshot.processes.values():
            if view.signed is False and view.sha256:
                targets.setdefault(view.sha256.lower(), view.path)
        for path, sig in snapshot.signatures.items():
            sha = (sig.data.get("sha256") or sig.hash_sha256 or "").lower()
            if sha and sig.data.get("chain_valid") is False:
                targets.setdefault(sha, path)

        out: List[Evidence] = []
        pairs = list(targets.items())[:15]
        if not pairs:
            return out

        def _query_one(pair: tuple[str, str]):
            sha, p = pair
            return sha, p, self._lookup(sha)

        with ThreadPoolExecutor(max_workers=5) as pool:
            for sha, path, info in pool.map(_query_one, pairs):
                if info and info.get("malicious"):
                    ev = Evidence(
                        kind="telemetry",
                        source=f"ThreatIntel:{info.get('provider')}",
                        collector="threat_intel",
                        process_path=path,
                        hash_sha256=sha,
                        data={"component": "threat_intel_hit", "path": path, "sha256": sha, **info},
                    )
                    snapshot.defender.append(ev)
                    out.append(ev)
        return out

    def _lookup(self, sha256: str) -> Optional[Dict[str, Any]]:
        if sha256 in self._cache:
            return self._cache[sha256]
        res = self._query_malwarebazaar(sha256)
        if not res and self.vt_key:
            res = self._query_virustotal(sha256)
        if res is not None:
            self._cache[sha256] = res
        return res

    @staticmethod
    def _query_malwarebazaar(sha256: str) -> Optional[Dict[str, Any]]:
        try:
            data = urllib.parse.urlencode({"query": "get_info", "hash": sha256}).encode("utf-8")
            req = urllib.request.Request(
                "https://mb-api.abuse.ch/api/v1/",
                data=data,
                headers={"User-Agent": "DevilsEye/0.6"},
            )
            with urllib.request.urlopen(req, timeout=3) as resp:
                obj = json.loads(resp.read().decode("utf-8", "replace"))
            if obj.get("query_status") == "ok" and obj.get("data"):
                item = obj["data"][0]
                return {
                    "provider": "MalwareBazaar",
                    "malicious": True,
                    "family": item.get("signature") or "flagged",
                    "tags": item.get("tags") or [],
                }
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError, ValueError):
            return None
        return None

    def _query_virustotal(self, sha256: str) -> Optional[Dict[str, Any]]:
        try:
            req = urllib.request.Request(
                f"https://www.virustotal.com/api/v3/files/{sha256}",
                headers={"x-apikey": self.vt_key, "User-Agent": "DevilsEye/0.6"},
            )
            with urllib.request.urlopen(req, timeout=3) as resp:
                obj = json.loads(resp.read().decode("utf-8", "replace"))
            stats = (((obj.get("data") or {}).get("attributes") or {}).get("last_analysis_stats") or {})
            mal = int(stats.get("malicious") or 0)
            if mal >= 2:
                return {
                    "provider": "VirusTotal",
                    "malicious": True,
                    "family": f"{mal} AV engines flagged",
                    "stats": stats,
                }
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError, ValueError):
            return None
        return None
