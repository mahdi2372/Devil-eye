"""Report builder: JSON (machine) + self-contained HTML (human) reports.

Both reports contain every section demanded by requirement 15: system
overview, protected application info, process tree, loaded modules, signature
results, file hashes, drivers, persistence findings, network correlation,
telemetry availability, suspicious indicators, risk/confidence scores and the
final verdict — each indicator rendered in the mandatory 5-part format
(What → Where → Evidence → Confidence → Risk contribution).
"""

from __future__ import annotations

import html
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

from ..collectors.forensic_parsers import format_iso
from ..core.config import Policy
from ..core.models import Indicator
from .exporter import compute_report_seal

VERDICT_COLOR = {
    "CLEAN": ("#22c55e", "rgba(34,197,94,.25)"),
    "LOW RISK": ("#a3e635", "rgba(163,230,53,.22)"),
    "SUSPICIOUS": ("#facc15", "rgba(250,204,21,.22)"),
    "HIGH RISK": ("#fb923c", "rgba(251,146,60,.25)"),
    "CRITICAL": ("#ef4444", "rgba(239,68,68,.3)"),
}
CATEGORY_COLOR = {
    "memory_integrity": "#f472b6", "module_integrity": "#c084fc",
    "driver": "#ef4444", "signature": "#fb923c", "persistence": "#facc15",
    "process_integrity": "#60a5fa", "ancestry": "#38bdf8", "command_line": "#22d3ee",
    "network": "#34d399", "telemetry": "#a78bfa", "wmi": "#fbbf24",
    "service": "#f97316", "scheduled_task": "#fde047", "file_integrity": "#4ade80",
}


class ReportBuilder:
    def __init__(self, workspace: Path, policy: Policy):
        self.workspace = Path(workspace)
        self.policy = policy

    # ------------------------------------------------------------------
    def build(self, session, snapshot, indicators: List[Indicator], scoring, groups, store) -> List[str]:
        out_dir = self.workspace / "reports"
        out_dir.mkdir(parents=True, exist_ok=True)
        payload = self._payload(session, snapshot, indicators, scoring, groups, store)
        chain_head = str(((payload.get("kernel_posture") or {}).get("tamper_chain") or {}).get("chain_head") or "")
        secret = str(self.policy.get("tournament_secret") or "")
        payload["report_seal"] = compute_report_seal(payload, chain_head=chain_head, secret=secret)
        json_path = out_dir / f"report-{session.scan_id}.json"
        json_path.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
        html_path = out_dir / f"report-{session.scan_id}.html"
        html_path.write_text(self._html(payload), encoding="utf-8")
        return [str(json_path), str(html_path)]

    # ------------------------------------------------------------------
    def _payload(self, session, snapshot, indicators, scoring, groups, store) -> Dict:
        processes = sorted(snapshot.processes.values(), key=lambda p: p.pid)
        tree_lines = []
        for p in processes:
            depth = 0
            cur = p
            seen = set()
            while cur.ppid and cur.ppid in snapshot.processes and cur.pid not in seen:
                seen.add(cur.pid)
                cur = snapshot.processes[cur.ppid]
                depth += 1
                if depth > 12:
                    break
            sig = p.signature_status or ("Valid" if p.signed else "NotSigned")
            tree_lines.append("  " * min(depth, 8) + f"[{p.pid}] {p.name or p.path}  ·  {sig}")
        active = [i for i in indicators if not i.suppressed]
        sys0 = snapshot.system[0].data if snapshot.system else {}
        return {
            "scan": session.to_dict(),
            "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
            "policy": {
                "protected_processes": self.policy.get("protected_processes"),
                "sensitivity": self.policy.get("sensitivity"),
                "trusted_publishers_count": len(self.policy.trusted_publishers),
                "trusted_directories_count": len(self.policy.trusted_directories),
            },
            "system_overview": {
                "hostname": sys0.get("hostname") or "unavailable",
                "os": sys0.get("os") or "unavailable",
                "product_name": sys0.get("product_name") or "",
                "display_version": sys0.get("display_version") or "",
                "build": sys0.get("build") or "",
                "registered_owner": sys0.get("registered_owner") or "",
                "user": sys0.get("user") or "",
                "elevated": sys0.get("elevated"),
                "machine_guid": sys0.get("machine_guid") or "",
                "bios": sys0.get("bios") or "",
                "install_iso": sys0.get("install_iso") or "",
                "days_since_install": sys0.get("days_since_install"),
                "last_boot_iso": sys0.get("last_boot_iso") or "",
                "user_profiles": sys0.get("user_profiles") or [],
                "process_count": len(processes),
                "module_count": sum(len(p.modules) for p in processes),
            },
            "process_tree": tree_lines,
            "modules": [
                {
                    "process": f"[{m.pid}] {m.name}",
                    "items": [
                        {
                            "module": md.data.get("name"),
                            "path": md.data.get("module_path"),
                            "signature": md.data.get("signature_status") or ("Valid" if md.data.get("signed") else "NotSigned" if md.data.get("signed") is False else "unknown"),
                            "publisher": md.data.get("publisher") or "",
                            "sha256": md.data.get("sha256") or "",
                        }
                        for md in m.modules
                    ],
                }
                for m in processes if m.modules
            ],
            "signatures": [
                {"path": ev.data.get("path"), "status": ev.data.get("status"),
                 "publisher": ev.data.get("publisher"), "chain_valid": ev.data.get("chain_valid"),
                 "sha256": ev.data.get("sha256") or ""}
                for ev in snapshot.signatures.values()
            ],
            "third_party_binaries": self._third_party_inventory(snapshot, processes),
            "forensic_traces": self._forensic_traces(snapshot),
            "forensic_timeline": self._forensic_timeline(session, snapshot, processes),
            "forensic_deleted": self._forensic_deleted(snapshot),
            "forensic_downloads": self._forensic_downloads_and_mru(snapshot),
            "installed_software": self._installed_software(snapshot),
            "usb_devices": self._usb_devices(snapshot),
            "firewall_rules": self._firewall_rules(snapshot),
            "deep_forensics": self._deep_forensics_summary(snapshot),
            "tournament_summary": self._tournament_summary(session, snapshot, processes, active),
            "drivers": [
                {"name": ev.data.get("name"), "path": ev.data.get("image_path"),
                 "state": ev.data.get("state"), "start": ev.data.get("start"),
                 "publisher": ev.data.get("publisher") or "",
                 "sha256": ev.data.get("sha256") or "",
                 "cross_view_hidden": bool(ev.data.get("cross_view_hidden_wmi")),
                 "signature": ev.data.get("signature_status") or ("Valid" if ev.data.get("signed") else "NotSigned" if ev.data.get("signed") is False else "Unknown")}
                for ev in snapshot.drivers
            ],
            "kernel_posture": self._kernel_posture(snapshot, store, session.scan_id),
            "minifilters": [
                a.data for a in snapshot.artifacts if a.data.get("artifact") == "minifilter"
            ],
            "persistence": [
                {"category": ev.data.get("category"), "key": f"{ev.data.get('hive')}\\{ev.data.get('key')}",
                 "value": ev.data.get("value"), "data": ev.data.get("data")}
                for ev in snapshot.persistence
            ],
            "network": [
                {"pid": n.pid, "process": n.process_path, "remote": n.data.get("remote"),
                 "state": n.data.get("state")}
                for p in processes for n in p.network
            ],
            "telemetry_availability": [a.to_dict() for a in session.availability],
            "telemetry_limitations": [l.to_dict() for l in session.limitations],
            "indicators": [i.to_dict() for i in active],
            "suppressed_indicators": [
                {"id": i.id, "rule": i.rule_id, "title": i.title, "reason": i.suppressed_reason}
                for i in indicators if i.suppressed
            ],
            "correlation_groups": [g.to_dict() for g in groups.values() if g.indicator_ids],
            "verdict": session.verdict.to_dict() if session.verdict else None,
        }

    # ------------------------------------------------------------------
    def _html(self, p: Dict) -> str:
        esc = html.escape
        v = p.get("verdict") or {"level": "UNKNOWN", "score": 0, "confidence": 0,
                                 "telemetry_coverage": 0, "rationale": []}
        color, glow = VERDICT_COLOR.get(v["level"], ("#95a5a6", "rgba(149,165,166,.2)"))
        score = max(0.0, min(100.0, float(v.get("score") or 0)))
        circ = 2 * 3.141592653589793 * 54
        dash = circ * (1 - score / 100.0)

        # --- verdict hero -------------------------------------------------
        has_hits = len(p["indicators"]) > 0
        rationale = "".join(
            f'<li class="{"threat-item" if has_hits else ""}"><span class="dot"></span>{esc(r)}</li>' for r in v.get("rationale", [])
        ) or '<li class="muted">No indicators fired above allowlist/reputation suppression.</li>'

        kpis = (
            ("Evidence items", p["scan"]["evidence_count"]),
            ("Indicators", len(p["indicators"])),
            ("Suppressed", len(p["suppressed_indicators"])),
            ("Telemetry coverage", f"{100 * float(v.get('telemetry_coverage') or 0):.0f}%"),
            ("Confidence", f"{100 * float(v.get('confidence') or 0):.0f}%"),
            ("Host processes", p["system_overview"]["process_count"]),
        )
        kpi_html = "".join(
            f'<div class="kpi"><span>{esc(str(k))}</span><b>{esc(str(val))}</b></div>'
            for k, val in kpis
        )

        # --- indicator cards ----------------------------------------------
        def sev_color(s: float) -> str:
            return "#ef4444" if s >= 8 else "#fb923c" if s >= 6 else "#facc15" if s >= 4 else "#a3e635"

        cards = []
        for i in p["indicators"]:
            c = CATEGORY_COLOR.get(i["category"], "#94a3b8")
            cards.append(f'''
            <div class="card ind">
              <div class="ind-top">
                <span class="badge" style="--c:{c}">{esc(i["category"])}</span>
                <span class="rid">{esc(i["rule_id"])}</span>
                <span class="spacer"></span>
                <span class="chip">conf {100 * float(i["confidence"]):.0f}%</span>
                <span class="chip">+{float(i["risk_contribution"]):.1f} pts</span>
                <span class="chip">\u00d7{float(i["corroboration"]):.2f}</span>
              </div>
              <div class="sevbar"><i style="width:{10 * float(i["severity"])}%;background:{sev_color(float(i["severity"]))}"></i></div>
              <h3 class="threat-text">{esc(i["title"])}</h3>
              <p class="muted">{esc(i["description"])}</p>
              <div class="ind-meta">
                <span title="Where">Target: {esc(i["location"] or i["process_path"] or "host-wide")}</span>
                <span title="Evidence">Evidence: {len(i["evidence_ids"])} item{"" if len(i["evidence_ids"]) == 1 else "s"}</span>
                <span title="Severity">Severity: {float(i["severity"]):.1f}/10</span>
              </div>
            </div>''')
        indicators_html = "".join(cards) or '<div class="card"><p class="muted">No suspicious indicators — everything inspected checked out cleanly.</p></div>'

        # --- tables ---------------------------------------------------------
        def table(headers: List[str], rows: List[List[str]], empty: str = "none", highlight_rows: Optional[List[bool]] = None) -> str:
            body_parts = []
            for idx, r in enumerate(rows):
                cls = ' class="threat-row"' if (highlight_rows and idx < len(highlight_rows) and highlight_rows[idx]) else ""
                body_parts.append(f"<tr{cls}>" + "".join(f"<td>{esc(str(c))}</td>" for c in r) + "</tr>")
            body = "".join(body_parts) or f'<tr><td colspan="{len(headers)}" class="muted">{esc(empty)}</td></tr>'
            return ("<table><thead><tr>" + "".join(f"<th>{esc(h)}</th>" for h in headers) +
                    "</tr></thead><tbody>" + body + "</tbody></table>")

        sig_rows = [
            [s["path"], s["status"], s["publisher"] or "—", "Valid" if s["chain_valid"] else "Failed"]
            for s in p["signatures"]
        ]
        tp_rows = [
            [t["kind"], t["name"], t["path"], t["status"], t["pe_flags"] or "—", (t["sha256"][:12] + "…") if t["sha256"] else "—"]
            for t in p.get("third_party_binaries", [])
        ]
        forensic_rows = [
            [f["source"], f["item"], f["detail"], f["on_disk"]]
            for f in p.get("forensic_traces", [])
        ]
        tl_rows = [
            [t["time_iso"], t["category"], t["source"], t["detail"]]
            for t in p.get("forensic_timeline", [])[:400]
        ]
        del_rows = [
            [d["time_iso"], d["source"], d["item"], d["detail"]]
            for d in p.get("forensic_deleted", [])
        ]
        dl_rows = [
            [d["time_iso"], d["source"], d["item"], d["detail"], d["on_disk"]]
            for d in p.get("forensic_downloads", [])
        ]
        sw_rows = [
            [s["install_iso"] or s["install_date"] or "—", s["name"], s["version"], s["publisher"], s["location"]]
            for s in p.get("installed_software", [])[:200]
        ]
        usb_rows = [
            [u["last_seen_iso"] or "—", u["device"], u["serial"]]
            for u in p.get("usb_devices", [])
        ]
        fw_rows = [
            [f["action"], f["dir"], f["name"], f["path"], f["on_disk"]]
            for f in p.get("firewall_rules", [])
        ]
        kp = p.get("kernel_posture") or {}
        mf_rows = [
            [m.get("name", ""), m.get("altitude", ""), m.get("instances", ""), m.get("frame", "")]
            for m in p.get("minifilters", [])
        ]
        sys_ov = p.get("system_overview", {})
        tsum = p.get("tournament_summary") or {}
        profiles_txt = ", ".join(pr.get("user", "") for pr in (sys_ov.get("user_profiles") or [])) or "—"
        drv_rows = [
            [d["name"], d["path"], d["state"], d["signature"]] for d in p["drivers"]
        ]
        pers_rows = [
            [x["category"], x["key"], x["value"], str(x["data"])[:120]] for x in p["persistence"]
        ]
        net_rows = [
            [n["pid"], n["process"], n["remote"], n["state"]] for n in p["network"]
        ]
        tel_rows = [
            [a["name"], ("Available" if a["available"] else "Unavailable"), a["reason"]]
            for a in p["telemetry_availability"]
        ]
        df = p.get("deep_forensics") or {}
        ram_rows = [
            [r.get("process_name", ""), r.get("pid", ""), r.get("pattern", ""), r.get("addr", ""), r.get("context", "")[:100]]
            for r in df.get("ram_string_hits", [])
        ]
        hook_rows = [
            [h.get("process_name", ""), h.get("module", ""), h.get("hook_kind", ""), h.get("addr", ""), h.get("detail", "")]
            for h in df.get("module_hooks", [])
        ]
        mft_rows = [
            [m.get("kind", ""), m.get("path", ""), m.get("detail", "")]
            for m in df.get("ntfs_anomalies", [])
        ]
        seal = p.get("report_seal") or {}
        sup_rows = [
            [s["rule"], s["title"], s["reason"]] for s in p["suppressed_indicators"]
        ]
        corr_rows = [
            [g["subject_key"], len(g["indicator_ids"]), f"{float(g['score']):.1f}", f"\u00d7{float(g['corroboration_factor']):.2f}"]
            for g in p["correlation_groups"]
        ]

        limits = "".join(
            f'<li><b>{esc(l["source"])}</b> — {esc(l["reason"])} <span class="muted">({esc(l["impact"])})</span></li>'
            for l in p["telemetry_limitations"]
        ) or '<li class="muted">none</li>'
        tree = "\n".join(p["process_tree"]) or "(no processes captured)"

        protected = ", ".join(
            (pr.get("name") or "?") for pr in (p["policy"].get("protected_processes") or [])
        ) or "—"
        cov = float(v.get("telemetry_coverage") or 0)

        return f'''<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Devil's Eye — Integrity Report {esc(p["scan"]["scan_id"])}</title>
<style>
:root {{
  --bg:#06080f; --panel:linear-gradient(155deg,rgba(255,255,255,.075),rgba(255,255,255,.02));
  --panel2:rgba(255,255,255,.07);
  --border:rgba(255,255,255,.13); --text:#eef2ff; --muted:#94a3b8;
  --accent:{color}; --glow:{glow};
}}
* {{ box-sizing:border-box; }}
body {{
  margin:0; background:var(--bg); color:var(--text);
  font:14px/1.6 "Segoe UI",system-ui,-apple-system,sans-serif;
}}
body::before {{
  content:""; position:fixed; inset:0; z-index:-1;
  background:
    radial-gradient(900px 520px at 86% -8%, rgba(239,68,68,.18), transparent 60%),
    radial-gradient(760px 480px at -8% 28%, rgba(124,58,237,.17), transparent 60%),
    radial-gradient(820px 520px at 52% 112%, rgba(6,182,212,.14), transparent 60%);
}}
.wrap {{ max-width:1120px; margin:0 auto; padding:34px 26px 80px; }}
header.hero {{
  display:flex; align-items:center; gap:16px; padding:12px 18px 20px;
  background:var(--panel); border:1px solid var(--border); border-radius:20px;
  backdrop-filter:blur(22px) saturate(160%); -webkit-backdrop-filter:blur(22px) saturate(160%);
  box-shadow:0 20px 50px rgba(0,0,0,.4), inset 0 1px 0 rgba(255,255,255,.22);
  margin-bottom:24px;
}}
.logo {{
  width:52px; height:52px; border-radius:15px; display:grid; place-items:center;
  background:linear-gradient(145deg,rgba(239,68,68,.24),rgba(124,58,237,.22));
  border:1px solid rgba(255,255,255,.18); box-shadow:0 0 34px rgba(239,68,68,.32), inset 0 1px 0 rgba(255,255,255,.25);
}}
.hero h1 {{ margin:0; font-size:21px; letter-spacing:.02em; }}
.hero h1 b {{ background:linear-gradient(90deg,#ff6b6b,#c084fc,#38bdf8); -webkit-background-clip:text; background-clip:text; color:transparent; }}
.hero .sub {{ color:var(--muted); font-size:12.5px; letter-spacing:.05em; }}
.verdict-hero {{
  display:grid; grid-template-columns:1fr 240px; gap:22px; margin-bottom:26px;
}}
.card {{
  background:var(--panel); border:1px solid var(--border); border-radius:20px;
  padding:20px 22px; backdrop-filter:blur(22px) saturate(160%); -webkit-backdrop-filter:blur(22px) saturate(160%);
  box-shadow:0 18px 42px rgba(0,0,0,.38), inset 0 1px 0 rgba(255,255,255,.2);
}}
.verdict-card {{ position:relative; overflow:hidden; }}
.verdict-card::after {{
  content:""; position:absolute; inset:auto -30% -70% -30%; height:160px;
  background:var(--glow); filter:blur(50px); pointer-events:none;
}}
.verdict-label {{ font-size:12px; letter-spacing:.22em; text-transform:uppercase; color:var(--muted); }}
.verdict-level {{
  font-size:44px; font-weight:800; line-height:1.15; color:var(--accent);
  text-shadow:0 0 42px var(--glow); margin:4px 0 14px;
}}
.verdict-pill {{
  display:inline-block; padding:5px 14px; border-radius:999px; font-size:12.5px;
  font-weight:700; letter-spacing:.06em; color:#07090f; background:var(--accent);
  box-shadow:0 0 26px var(--glow);
}}
.rationale {{ margin:18px 0 0; padding:0; list-style:none; }}
.rationale li {{ padding:7px 0; border-top:1px dashed var(--border); font-size:13.5px; }}
.rationale .dot {{
  display:inline-block; width:7px; height:7px; border-radius:50%;
  background:var(--accent); margin-right:10px; box-shadow:0 0 10px var(--glow);
}}
.ring-box {{ display:grid; place-items:center; }}
.ring {{ position:relative; width:180px; height:180px; }}
.ring svg {{ transform:rotate(-90deg); }}
.ring .track {{ stroke:rgba(255,255,255,.07); }}
.ring .val {{
  stroke:var(--accent); stroke-linecap:round;
  filter:drop-shadow(0 0 10px var(--glow));
  transition:stroke-dashoffset .8s ease;
}}
.ring .center {{
  position:absolute; inset:0; display:grid; place-items:center; text-align:center;
}}
.ring .center b {{ font-size:34px; }}
.ring .center span {{ color:var(--muted); font-size:11.5px; letter-spacing:.14em; text-transform:uppercase; }}
.kpis {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:12px; margin-bottom:30px; }}
.kpi {{
  background:var(--panel); border:1px solid var(--border); border-radius:14px;
  padding:13px 16px;
}}
.kpi span {{ color:var(--muted); font-size:11px; letter-spacing:.12em; text-transform:uppercase; }}
.kpi b {{ display:block; font-size:21px; margin-top:2px; }}
h2 {{
  font-size:13px; letter-spacing:.18em; text-transform:uppercase; color:var(--muted);
  margin:38px 0 14px; display:flex; align-items:center; gap:10px;
}}
h2::before {{
  content:""; width:22px; height:2px; border-radius:2px;
  background:linear-gradient(90deg,var(--accent),transparent);
}}
.ind {{ margin-bottom:14px; }}
.ind-top {{ display:flex; align-items:center; gap:8px; flex-wrap:wrap; }}
.badge {{
  --c:#94a3b8; font-size:11px; font-weight:700; letter-spacing:.08em;
  padding:3px 10px; border-radius:999px; color:var(--c);
  background:color-mix(in srgb, var(--c) 14%, transparent);
  border:1px solid color-mix(in srgb, var(--c) 38%, transparent);
}}
.rid {{ font-family:ui-monospace,Consolas,monospace; font-size:11.5px; color:var(--muted); }}
.spacer {{ flex:1; }}
.chip {{
  font-size:11.5px; padding:3px 9px; border-radius:8px; background:var(--panel2);
  border:1px solid var(--border); color:var(--text);
}}
.sevbar {{ height:4px; border-radius:3px; background:rgba(255,255,255,.06); margin:12px 0 10px; overflow:hidden; }}
.sevbar i {{ display:block; height:100%; border-radius:3px; box-shadow:0 0 12px rgba(239,68,68,.45); }}
.ind h3 {{ margin:2px 0 4px; font-size:16px; }}
.ind-meta {{ display:flex; gap:18px; flex-wrap:wrap; font-size:12.5px; color:var(--muted); margin-top:8px; }}
table {{ width:100%; border-collapse:separate; border-spacing:0; overflow:hidden; border-radius:14px; border:1px solid var(--border); }}
th, td {{ padding:9px 13px; text-align:left; font-size:13px; border-bottom:1px solid var(--border); vertical-align:top; }}
th {{ background:var(--panel2); color:var(--muted); font-size:11.5px; letter-spacing:.1em; text-transform:uppercase; }}
tbody tr:last-child td {{ border-bottom:none; }}
tbody tr:hover td {{ background:rgba(255,255,255,.03); }}
pre {{
  background:rgba(0,0,0,.35); border:1px solid var(--border); border-radius:14px;
  padding:16px 18px; overflow:auto; font-size:12.5px; line-height:1.7;
}}
.muted {{ color:var(--muted); }}
.threat-text {{ color:#ff4d6d !important; font-weight:700; }}
li.threat-item {{ color:#ff5c72; font-weight:600; }}
tr.threat-row td {{ color:#ff6b81; background:rgba(255,71,87,.09); }}
tr.threat-row td:first-child {{ border-left:3px solid #ff4757; color:#ff4d6d; font-weight:700; }}
ul.plain {{ padding-left:18px; }}
ul.plain li {{ margin:5px 0; }}
footer {{
  margin-top:46px; padding-top:18px; border-top:1px solid var(--border);
  color:var(--muted); font-size:12px; display:flex; justify-content:space-between; gap:12px; flex-wrap:wrap;
}}
@media (max-width:820px) {{ .verdict-hero {{ grid-template-columns:1fr; }} }}
</style></head><body><div class="wrap">

<header class="hero">
  <div class="logo"><svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="#ff6b6b" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3.2" fill="rgba(192,132,252,.35)" stroke="#c084fc"/><path d="M5 4l3 3M19 4l-3 3"/></svg></div>
  <div>
    <h1><b>Devil's Eye</b> — Integrity &amp; Forensic Report</h1>
    <div class="sub">
      SCAN {esc(p["scan"]["scan_id"])} · MODE {esc(p["scan"]["mode"].upper())} · {esc(p["generated"])} ·
      HOST {esc(str(p["system_overview"]["hostname"]))} · {esc(str(p["system_overview"]["os"]))}
    </div>
  </div>
</header>

<section class="verdict-hero">
  <div class="card verdict-card">
    <div class="verdict-label">Final verdict</div>
    <div class="verdict-level">{esc(v["level"])}</div>
    <span class="verdict-pill">evidence-driven · explainable</span>
    <ul class="rationale">{rationale}</ul>
  </div>
  <div class="card ring-box">
    <div class="ring">
      <svg width="180" height="180">
        <circle class="track" cx="90" cy="90" r="54" fill="none" stroke-width="10"/>
        <circle class="val" cx="90" cy="90" r="54" fill="none" stroke-width="10"
                stroke-dasharray="{circ:.2f}" stroke-dashoffset="{dash:.2f}"/>
      </svg>
      <div class="center"><div><b>{score:.1f}</b><span>risk / 100</span></div></div>
    </div>
  </div>
</section>

<section class="kpis">{kpi_html}</section>

<h2>Tournament PC-Check Summary</h2>
<div class="card"><p style="margin:0">
  <b>PC-Check Status:</b> <span class="verdict-pill">{esc(str(tsum.get("status", "PASS")))}</span> ·
  <b>Elevated Admin:</b> {esc(str(tsum.get("elevated")))} ·
  <b>Running Emulators:</b> {esc(", ".join(tsum.get("running_emulators") or []) or "none")} ·
  <b>Panel / KeyAuth / DLL Hits:</b> {esc(str(tsum.get("panel_or_keyauth_hits", 0)))} ·
  <b>RAM / Hook Hits:</b> {esc(str(tsum.get("ram_or_hook_hits", 0)))} ·
  <b>Kernel / BYOVD / Driver Hits:</b> {esc(str(tsum.get("kernel_or_byovd_hits", 0)))} ·
  <b>Deleted / Wipe / Clock Traces:</b> {esc(str(tsum.get("deleted_or_wipe_hits", 0)))}<br>
  <b>Report Seal ({esc(str(seal.get("algorithm") or "SHA256-CHAIN"))}):</b> <code>{esc(str(seal.get("fingerprint") or "UNSEALED"))}</code> ·
  <b>Chain Head:</b> <code>{esc(str(seal.get("chain_head") or "")[:16])}</code>
</p></div>

<h2>PC Day-1 Baseline &amp; Identity</h2>
<div class="card"><p style="margin:0">
  <b>First Installed / Day 1:</b> {esc(str(sys_ov.get("install_iso") or "unavailable"))}
  {f"({sys_ov['days_since_install']} days ago)" if sys_ov.get("days_since_install") is not None else ""} ·
  <b>Last Boot:</b> {esc(str(sys_ov.get("last_boot_iso") or "unavailable"))} ·
  <b>Build:</b> {esc(str(sys_ov.get("product_name") or sys_ov.get("os") or "—"))} {esc(str(sys_ov.get("display_version") or ""))} ({esc(str(sys_ov.get("build") or "—"))})<br>
  <b>MachineGuid:</b> <code>{esc(str(sys_ov.get("machine_guid") or "—"))}</code> ·
  <b>BIOS:</b> {esc(str(sys_ov.get("bios") or "—"))} ·
  <b>Profiles:</b> {esc(profiles_txt)}
</p></div>

<h2>Protected application policy</h2>
<div class="card"><p style="margin:0">
  Monitoring targets: <b>{esc(protected)}</b> · sensitivity <b>{esc(str(p["policy"].get("sensitivity")))}</b>
  · trusted publishers <b>{p["policy"]["trusted_publishers_count"]}</b>
  · trusted directories <b>{p["policy"]["trusted_directories_count"]}</b>
</p></div>

<h2>Suspicious indicators — What → Where → Evidence → Confidence → Risk</h2>
{indicators_html}

<h2>Correlation groups</h2>
{table(["Subject (hash / path)", "Indicators", "Risk pts", "Corroboration"], corr_rows, "no correlated subjects")}

<h2>Process tree</h2>
<pre>{esc(tree)}</pre>

<h2>Code signatures</h2>
{table(["Path", "Status", "Publisher", "Chain"], sig_rows, "no binaries checked")}

<h2>3rd-Party EXEs, DLLs & staged binaries</h2>
{table(["Type", "Name", "Path", "Status", "PE / Cheat traits", "SHA-256"], tp_rows, "no 3rd-party/unsigned binaries flagged", [bool(t.get("pe_flags") or (t.get("status") and t.get("status") != "Valid")) for t in p.get("third_party_binaries", [])])}

<h2>Forensic execution traces &amp; exclusions</h2>
{table(["Source", "Executable / Value", "Detail", "On disk"], forensic_rows, "no forensic traces recorded", [f.get("on_disk") in ("Deleted", "No (deleted)") or f.get("source") == "Defender Exclusion" for f in p.get("forensic_traces", [])])}

<h2>A-to-Z Chronological Forensic Timeline (Since PC Day 1)</h2>
{table(["Timestamp (UTC)", "Category", "Source", "Event / Path"], tl_rows, "no timestamped forensic events recorded")}

<h2>Deleted files, Recycle Bin &amp; anti-forensic tamper</h2>
{table(["Timestamp", "Source", "Item", "Detail"], del_rows, "no deleted executable or tamper events recorded", [True] * len(del_rows))}

<h2>Downloads, RunMRU, Explorer MRU &amp; PowerShell History</h2>
{table(["Timestamp", "Source", "Item", "URL / Command / Path", "On disk"], dl_rows, "no download or explorer history recorded")}

<h2>Installed Software History</h2>
{table(["Install Date", "Program", "Version", "Publisher", "Location"], sw_rows, "no installed software records")}

<h2>USB / External Storage History</h2>
{table(["Last Seen", "Device", "Serial"], usb_rows, "no USB storage devices recorded")}

<h2>Non-OS Firewall Rules</h2>
{table(["Action", "Dir", "Rule Name", "Application", "On disk"], fw_rows, "no non-OS firewall rules recorded")}

<h2>Kernel, UEFI Secure Boot, HVCI, ELAM &amp; Tamper-Evident Chain</h2>
<div class="card"><p style="margin:0">
  <b>Firmware / Secure Boot:</b> {esc(str(kp.get("firmware_type") or "unavailable"))} ·
  SecureBoot={esc(str(kp.get("secure_boot_enabled")))} ·
  <b>Boot Config:</b> testsigning={esc(str(kp.get("testsigning", "unknown")))},
  nointegritychecks={esc(str(kp.get("nointegritychecks", "unknown")))},
  debug={esc(str(kp.get("debug", "unknown")))}<br>
  <b>Code Integrity / HVCI / Blocklist:</b> HVCI={esc(str(kp.get("hvci_running")))},
  VBS={esc(str(kp.get("vbs_running")))},
  VulnerableDriverBlocklist={esc(str(kp.get("vulnerable_driver_blocklist")))} ·
  <b>ELAM Drivers:</b> {esc(", ".join(kp.get("elam_drivers") or []) or "none reported")}<br>
  <b>Evidence Log Hash Chain:</b> valid={esc(str((kp.get("tamper_chain") or {}).get("valid")))}
  ({esc(str((kp.get("tamper_chain") or {}).get("total_entries", 0)))} entries,
  head <code>{esc(str((kp.get("tamper_chain") or {}).get("chain_head", ""))[:16])}…</code>)
</p></div>

<h2>Process RAM String Hits &amp; Module .text Hooks (v0.6.0 Native C++)</h2>
{table(["Process", "PID", "Matched Pattern", "Address", "RAM Context"], ram_rows, "no cheat/panel string hits in process RAM", [True] * len(ram_rows))}
{table(["Process", "Module", "Anomaly Kind", "Address", "Detail"], hook_rows, "no inline hooks or reflective PEs detected", [True] * len(hook_rows))}

<h2>NTFS $MFT Timestomping, ADS, Clock Tamper &amp; ETW Health</h2>
<div class="card"><p style="margin:0">
  <b>ETW Active Sessions:</b> {esc(str((df.get("etw_health") or {}).get("active_count", "n/a")))} ·
  <b>Missing Expected AutoLoggers:</b> {esc(", ".join((df.get("etw_health") or {}).get("missing_expected") or []) or "none")} ·
  <b>Clock Tamper Jumps:</b> {esc(str(len(df.get("clock_jumps") or [])))} ·
  <b>MitM Proxy / Root CA Flags:</b> {esc(str(len(df.get("mitm_flags") or [])))}
</p></div>
{table(["Type", "Path", "Detail"], mft_rows, "no NTFS timestomp, hidden stream, or cheat Zone.Identifier findings", [True] * len(mft_rows))}

<h2>Drivers &amp; Minifilters</h2>
{table(["Name", "Path", "State", "Signature"], drv_rows, "no drivers captured")}
{table(["Minifilter", "Altitude", "Instances", "Frame"], mf_rows, "no minifilters captured")}

<h2>Persistence findings</h2>
{table(["Category", "Key", "Value", "Data"], pers_rows, "no persistence entries captured")}

<h2>Network correlation</h2>
{table(["PID", "Process", "Remote", "State"], net_rows, "no endpoints captured")}

<h2>Telemetry availability</h2>
{table(["Source", "Status", "Note"], tel_rows, "no sources reported")}

<h2>Telemetry limitations</h2>
<div class="card"><ul class="plain">{limits}</ul></div>

<h2>Suppressed by allowlist / reputation (audit trail)</h2>
{table(["Rule", "Indicator", "Why suppressed"], sup_rows, "nothing suppressed")}

<footer>
  <span>Devil's Eye is a defensive, read-only integrity monitor. No verdict here is automatic
  enforcement — it is explainable evidence for an operator.</span>
  <span>coverage {100 * cov:.0f}% · confidence {100 * float(v.get("confidence") or 0):.0f}%</span>
</footer>
</div></body></html>'''

    @staticmethod
    def _deep_forensics_summary(snapshot) -> Dict:
        ram_hits = []
        hooks = []
        ntfs_anoms = []
        clock_jumps = []
        mitm_flags = []
        etw_health = {}
        for ev in snapshot.defender:
            d = ev.data
            comp = d.get("component") or ""
            if comp == "ram_string_hit":
                ram_hits.append(d)
            elif comp == "module_hook_or_reflective":
                hooks.append(d)
            elif comp == "ntfs_timestomp":
                ntfs_anoms.append({"kind": "MFT Timestomp", "path": d.get("path", ""), "detail": f"$SI={d.get('si_create_ft')} < $FN={d.get('fn_create_ft')}"})
            elif comp == "ntfs_ads":
                ntfs_anoms.append({"kind": "Hidden ADS", "path": d.get("path", ""), "detail": ", ".join(d.get("streams") or [])})
            elif comp == "clock_tamper":
                clock_jumps.append(d)
            elif comp in ("mitm_proxy", "mitm_cert"):
                mitm_flags.append(d)
            elif comp == "etw_session_health":
                etw_health = d
        for art in snapshot.artifacts:
            d = art.data
            if d.get("artifact") == "zone_identifier" and d.get("cheat_host_url"):
                ntfs_anoms.append({
                    "kind": "Zone.Identifier",
                    "path": d.get("path", ""),
                    "detail": d.get("host_url") or d.get("referrer_url") or f"ZoneId={d.get('zone_id')}",
                })
        return {
            "ram_string_hits": ram_hits[:120],
            "module_hooks": hooks[:80],
            "ntfs_anomalies": ntfs_anoms[:120],
            "clock_jumps": clock_jumps[:50],
            "mitm_flags": mitm_flags[:30],
            "etw_health": etw_health,
        }

    @staticmethod
    def _tournament_summary(session, snapshot, processes, active_indicators) -> Dict:
        verdict_lvl = session.verdict.level if session.verdict else "CLEAN"
        status = "FAIL" if verdict_lvl in ("HIGH RISK", "CRITICAL") else "REVIEW" if verdict_lvl == "SUSPICIOUS" else "PASS"
        emus = sorted({p.name for p in processes if p.protected})
        panel_hits = sum(1 for i in active_indicators if i.rule_id in ("DE-PE-001", "DE-PE-002", "DE-AUTH-001", "DE-FF-001", "DE-FF-002", "DE-MOD-001", "DE-MOD-004", "DE-MEM-003", "DE-SIG-002"))
        ram_or_hook_hits = sum(1 for i in active_indicators if i.rule_id in ("DE-MEM-001", "DE-MEM-002", "DE-MEM-003", "DE-MEM-004", "DE-MEM-005"))
        kernel_hits = sum(1 for i in active_indicators if i.rule_id.startswith("DE-KRN-") or i.rule_id in ("DE-DRV-001", "DE-MAC-002"))
        wipe_hits = sum(1 for i in active_indicators if i.rule_id in ("DE-FILE-002", "DE-FILE-003", "DE-USN-001", "DE-FOR-001", "DE-FOR-002", "DE-FOR-003", "DE-ETW-001", "DE-TEL-004"))
        elevated = snapshot.system[0].data.get("elevated") if snapshot.system else None
        return {
            "status": status,
            "verdict_level": verdict_lvl,
            "score": session.verdict.score if session.verdict else 0.0,
            "elevated": elevated,
            "running_emulators": emus,
            "panel_or_keyauth_hits": panel_hits,
            "ram_or_hook_hits": ram_or_hook_hits,
            "kernel_or_byovd_hits": kernel_hits,
            "deleted_or_wipe_hits": wipe_hits,
        }

    @staticmethod
    def _kernel_posture(snapshot, store, scan_id: str) -> Dict:
        out: Dict = {
            "tamper_chain": store.verify_integrity_chain(scan_id) if store else {},
        }
        for ev in snapshot.defender:
            comp = ev.data.get("component") or ""
            if comp == "uefi_secure_boot":
                out.update({
                    "firmware_type": ev.data.get("firmware_type"),
                    "secure_boot_enabled": ev.data.get("secure_boot_enabled"),
                    "uefi_chain_sizes": ev.data.get("uefi_chain_sizes"),
                    "tpm": ev.data.get("tpm"),
                    "measured_boot_logs": ev.data.get("measured_boot_logs"),
                })
            elif comp == "boot_config":
                out.update({
                    "testsigning": ev.data.get("testsigning"),
                    "nointegritychecks": ev.data.get("nointegritychecks"),
                    "debug": ev.data.get("debug"),
                    "boot_path": ev.data.get("boot_path"),
                    "nx": ev.data.get("nx"),
                })
            elif comp == "code_integrity_hvci_elam":
                out.update({
                    "vbs_running": ev.data.get("vbs_running"),
                    "hvci_running": ev.data.get("hvci_running"),
                    "ci_enforcement_status": ev.data.get("ci_enforcement_status"),
                    "vulnerable_driver_blocklist": ev.data.get("vulnerable_driver_blocklist"),
                    "elam_drivers": ev.data.get("elam_drivers"),
                    "elam_policy": ev.data.get("elam_policy"),
                })
            elif comp == "efi_partition":
                out["efi_partition"] = ev.data
        return out

    @staticmethod
    def _pe_summary(pe: Dict) -> str:
        if not isinstance(pe, dict) or not pe.get("is_pe"):
            return ""
        tags: List[str] = []
        if pe.get("auth_sdk_hits"):
            tags.append("auth:" + ",".join(pe["auth_sdk_hits"]))
        if pe.get("custom_sig_hits"):
            tags.append("sig:" + ",".join(h.get("id", "") for h in pe["custom_sig_hits"]))
        if pe.get("packers"):
            tags.append("pack:" + ",".join(pe["packers"]))
        if pe.get("cheat_keywords"):
            tags.append("kw:" + ",".join(pe["cheat_keywords"][:4]))
        if pe.get("injection_apis"):
            tags.append("inj:" + ",".join(pe["injection_apis"][:3]))
        if pe.get("memory_rw_apis"):
            tags.append("mem:" + ",".join(pe["memory_rw_apis"][:3]))
        if pe.get("masquerade_original"):
            tags.append("masq:" + pe["masquerade_original"])
        return "; ".join(tags)

    def _third_party_inventory(self, snapshot, processes) -> List[Dict]:
        items: List[Dict] = []
        seen = set()
        for p in processes:
            low = (p.path or "").lower()
            if not low or low.startswith("c:\\windows\\") or p.signed is True:
                continue
            seen.add(low)
            items.append({
                "kind": "EXE (running)",
                "name": p.name,
                "path": p.path,
                "status": p.signature_status or "NotSigned",
                "pe_flags": self._pe_summary(p.pe_info),
                "sha256": p.sha256,
            })
        for p in processes:
            for mod in p.modules:
                d = mod.data
                mpath = d.get("module_path") or ""
                low = mpath.lower()
                if not low or low.startswith("c:\\windows\\") or d.get("signed") is True or low in seen:
                    continue
                seen.add(low)
                items.append({
                    "kind": f"DLL ({p.name})",
                    "name": d.get("name") or "",
                    "path": mpath,
                    "status": d.get("signature_status") or "NotSigned",
                    "pe_flags": self._pe_summary(snapshot.pe_files.get(low, {})),
                    "sha256": d.get("sha256") or "",
                })
        for art in snapshot.artifacts:
            d = art.data
            if d.get("artifact") != "staged_binary":
                continue
            apath = d.get("path") or ""
            low = apath.lower()
            if not low or d.get("signed") is True or low in seen:
                continue
            seen.add(low)
            items.append({
                "kind": f"Staged {d.get('ext', '').upper().lstrip('.')}",
                "name": d.get("name") or "",
                "path": apath,
                "status": d.get("signature_status") or "Unsigned/Unverified",
                "pe_flags": self._pe_summary(d.get("pe") or {}),
                "sha256": d.get("sha256") or "",
            })
        return items[:250]

    @staticmethod
    def _forensic_traces(snapshot) -> List[Dict]:
        rows: List[Dict] = []
        for art in snapshot.artifacts:
            d = art.data
            akind = d.get("artifact") or ""
            if akind in ("prefetch", "bam", "userassist", "shimcache", "muicache", "amcache", "usn_journal", "pca", "srum"):
                exists = d.get("exists_on_disk")
                ts_iso = d.get("last_run_iso") or d.get("last_modified_iso") or d.get("ts_iso") or ""
                detail = d.get("path") or d.get("name") or f"run_count={d.get('run_count', 0)}"
                if akind == "usn_journal":
                    old_n = f" (old={d.get('old_name')})" if d.get("old_name") else ""
                    detail = f"drive={d.get('drive')}: deleted={d.get('deleted')} created={d.get('created')}{old_n}"
                if ts_iso:
                    detail = f"{detail} ({ts_iso})"
                rows.append({
                    "source": akind.upper(),
                    "item": d.get("executable") or d.get("name") or d.get("path") or "",
                    "detail": detail,
                    "on_disk": "Deleted" if d.get("deleted") else ("Yes" if exists is True else "No (deleted)" if exists is False else "Unknown"),
                })
        for df in snapshot.defender:
            if df.data.get("component") == "defender_exclusion":
                rows.append({
                    "source": "Defender Exclusion",
                    "item": df.data.get("exclusion_kind") or "",
                    "detail": df.data.get("value") or "",
                    "on_disk": "—",
                })
        for ov in snapshot.overlays:
            rows.append({
                "source": "Overlay Window",
                "item": ov.data.get("process_name") or "",
                "detail": f"title='{ov.data.get('title')}' exstyle={ov.data.get('exstyle')}",
                "on_disk": "Running",
            })
        return rows[:500]

    @staticmethod
    def _parse_iso_ts(iso_s: str) -> Optional[float]:
        if not iso_s:
            return None
        try:
            return datetime.fromisoformat(iso_s.replace("Z", "+00:00")).timestamp()
        except ValueError:
            return None

    def _forensic_timeline(self, session, snapshot, processes) -> List[Dict]:
        events: List[Dict] = []

        def add(ts: Optional[float], cat: str, src: str, detail: str, time_iso: str = "") -> None:
            if not ts and not time_iso:
                return
            tval = float(ts) if ts else (self._parse_iso_ts(time_iso) or 0.0)
            if tval <= 0:
                return
            events.append({
                "ts": tval,
                "time_iso": time_iso or format_iso(tval),
                "category": cat,
                "source": src,
                "detail": detail[:320],
            })

        if snapshot.system:
            s0 = snapshot.system[0].data
            add(s0.get("install_ts"), "Day-1 Baseline", "OS InstallDate",
                f"Windows installed: {s0.get('product_name') or s0.get('os')} (Owner={s0.get('registered_owner') or 'n/a'})",
                s0.get("install_iso") or "")
            for pr in s0.get("user_profiles") or []:
                add(pr.get("created_ts"), "Day-1 Baseline", "User Profile",
                    f"User profile created: {pr.get('user')} ({pr.get('path')})",
                    pr.get("created_iso") or "")
            if s0.get("last_boot_iso"):
                add(None, "System Boot", "Win32_OS", "System booted", s0["last_boot_iso"])

        for art in snapshot.artifacts:
            d = art.data
            ak = d.get("artifact") or ""
            if ak == "installed_app" and d.get("install_ts"):
                add(d.get("install_ts"), "Software Install", "Uninstall",
                    f"Installed: {d.get('name')} {d.get('version') or ''} ({d.get('publisher') or 'unknown'})",
                    d.get("install_iso") or "")
            elif ak == "usb_device" and d.get("last_seen_ts"):
                add(d.get("last_seen_ts"), "USB Storage", "USBSTOR",
                    f"USB device: {d.get('device')} [serial {d.get('serial')}]",
                    d.get("last_seen_iso") or "")
            elif ak == "setupapi_usb" and (d.get("ts") or d.get("ts_iso")):
                add(d.get("ts"), "USB Plug-In", "SetupAPI",
                    f"USB installed: {d.get('device')}", d.get("ts_iso") or "")
            elif ak == "pca" and (d.get("ts") or d.get("ts_iso")):
                add(d.get("ts"), "Execution (PCA)", d.get("source_file") or "PCA",
                    f"{d.get('path')} (exists={d.get('exists_on_disk')})", d.get("ts_iso") or "")
            elif ak == "browser_download" and d.get("ts"):
                add(d.get("ts"), "Download", f"Browser ({d.get('browser')})",
                    f"{d.get('path')} ← {d.get('url')} (exists={d.get('exists_on_disk')})",
                    d.get("ts_iso") or "")
            elif ak == "prefetch":
                if d.get("created_ts"):
                    add(d.get("created_ts"), "Execution", "Prefetch (1st)",
                        f"{d.get('executable')} first prefetched (runs={d.get('run_count')})",
                        d.get("created_iso") or "")
                if d.get("last_run_ts"):
                    add(d.get("last_run_ts"), "Execution", "Prefetch (Last)",
                        f"{d.get('executable')} executed (runs={d.get('run_count')})",
                        d.get("last_run_iso") or "")
            elif ak in ("bam", "userassist") and d.get("last_run_ts"):
                add(d.get("last_run_ts"), "Execution", ak.upper(),
                    f"{d.get('path') or d.get('executable')} (exists={d.get('exists_on_disk')})",
                    d.get("last_run_iso") or "")
            elif ak == "shimcache" and d.get("last_modified_ts"):
                lowp = (d.get("path") or "").lower()
                if not lowp.startswith("c:\\windows\\"):
                    add(d.get("last_modified_ts"), "Execution/Shim", "ShimCache",
                        f"{d.get('path')} (exists={d.get('exists_on_disk')})",
                        d.get("last_modified_iso") or "")
            elif ak == "recent_lnk" and d.get("ts"):
                add(d.get("ts"), "File Access", "RecentShortcut",
                    f"{d.get('path')} (exists={d.get('exists_on_disk')})", d.get("ts_iso") or "")
            elif ak == "usn_journal" and d.get("ts"):
                add(d.get("ts"), "USN Journal", f"Drive {d.get('drive')}:",
                    f"{d.get('name')} (deleted={d.get('deleted')}, created={d.get('created')})",
                    d.get("ts_iso") or "")
            elif ak == "recycle_bin" and d.get("deleted_ts"):
                add(d.get("deleted_ts"), "Deleted", "RecycleBin ($I)",
                    f"Deleted: {d.get('path')} ({d.get('size')} bytes)",
                    d.get("deleted_iso") or "")

        for ev in snapshot.events:
            tc = ev.data.get("time_created") or ""
            if tc:
                ch = ev.data.get("channel") or ev.source
                eid = ev.data.get("event_id")
                fields = ev.data.get("fields") or {}
                summary = (
                    fields.get("Image") or fields.get("TargetImage") or fields.get("ImageLoaded")
                    or fields.get("NewProcessName") or fields.get("FilePath")
                    or ev.data.get("task") or ((ev.data.get("message") or "").splitlines() or [""])[0]
                )
                add(None, f"EVTX ({ch})", f"Event #{eid}", str(summary), tc)

        for p in processes:
            if p.created and not (p.path or "").lower().startswith("c:\\windows\\"):
                add(p.created, "Live Process", p.name, f"Started: {p.path} (signed={p.signed})")

        add(session.started, "Scan", "Devil's Eye", f"Completed {session.mode} scan ({session.scan_id})")
        events.sort(key=lambda e: e["ts"])
        if len(events) > 1200:
            # Preserve earliest Day-1 anchors + latest events cleanly
            events = events[:200] + events[-1000:]
        return events

    @staticmethod
    def _forensic_deleted(snapshot) -> List[Dict]:
        rows: List[Dict] = []
        for art in snapshot.artifacts:
            d = art.data
            ak = d.get("artifact") or ""
            if ak == "recycle_bin":
                rows.append({
                    "time_iso": d.get("deleted_iso") or "—",
                    "source": "RecycleBin",
                    "item": d.get("executable") or "",
                    "detail": f"{d.get('path')} ({d.get('size')} bytes)",
                })
            elif ak in ("bam", "userassist", "shimcache", "muicache", "browser_download", "recent_lnk", "amcache", "pca", "srum") and d.get("exists_on_disk") is False:
                rows.append({
                    "time_iso": d.get("last_run_iso") or d.get("last_modified_iso") or d.get("ts_iso") or "—",
                    "source": f"{ak.upper()} (deleted)",
                    "item": d.get("executable") or "",
                    "detail": d.get("path") or "",
                })
            elif ak == "usn_journal" and d.get("deleted"):
                rows.append({
                    "time_iso": d.get("ts_iso") or "—",
                    "source": f"USN ({d.get('drive')}:)",
                    "item": d.get("name") or "",
                    "detail": f"NTFS USN deleted (reason={d.get('reason')})",
                })
        for ev in snapshot.events:
            eid = ev.data.get("event_id")
            ch = (ev.data.get("channel") or "").lower()
            if (ch == "security" and eid in (1102, 4719)) or (ch == "system" and eid == 104) or ("defender" in ch and eid == 5001):
                rows.append({
                    "time_iso": ev.data.get("time_created") or "—",
                    "source": f"{ev.data.get('channel')} #{eid}",
                    "item": "Security/Audit Tamper",
                    "detail": (ev.data.get("message") or "")[:240],
                })
        return rows[:300]

    @staticmethod
    def _forensic_downloads_and_mru(snapshot) -> List[Dict]:
        rows: List[Dict] = []
        for art in snapshot.artifacts:
            d = art.data
            ak = d.get("artifact") or ""
            if ak == "browser_download":
                ex = d.get("exists_on_disk")
                rows.append({
                    "time_iso": d.get("ts_iso") or "—",
                    "source": f"Download:{d.get('browser')}",
                    "item": d.get("executable") or "",
                    "detail": f"{d.get('path')} | {d.get('url')}",
                    "on_disk": "Yes" if ex is True else "No (deleted)" if ex is False else "Unknown",
                })
            elif ak in ("run_mru", "ps_history"):
                rows.append({
                    "time_iso": "—",
                    "source": "RunMRU" if ak == "run_mru" else "PSHistory",
                    "item": d.get("executable") or "powershell",
                    "detail": d.get("command") or "",
                    "on_disk": "—",
                })
            elif ak in ("recent_lnk", "comdlg_mru", "zone_identifier"):
                ex = d.get("exists_on_disk")
                det = d.get("host_url") or d.get("path") or ""
                rows.append({
                    "time_iso": d.get("ts_iso") or "—",
                    "source": "Zone.Identifier" if ak == "zone_identifier" else (d.get("subsource") or ak),
                    "item": d.get("executable") or "",
                    "detail": f"{d.get('path')} | {det}" if ak == "zone_identifier" else det,
                    "on_disk": "Yes" if ex is True else "No (deleted)" if ex is False else ("Zone " + str(d.get("zone_id") or "") if ak == "zone_identifier" else "Unknown"),
                })
        return rows[:300]

    @staticmethod
    def _installed_software(snapshot) -> List[Dict]:
        rows = [
            {
                "name": a.data.get("name") or "",
                "version": a.data.get("version") or "",
                "publisher": a.data.get("publisher") or "",
                "install_date": a.data.get("install_date") or "",
                "install_iso": a.data.get("install_iso") or "",
                "location": a.data.get("location") or "",
            }
            for a in snapshot.artifacts if a.data.get("artifact") == "installed_app"
        ]
        rows.sort(key=lambda x: x["install_iso"] or x["install_date"] or "", reverse=True)
        return rows[:400]

    @staticmethod
    def _usb_devices(snapshot) -> List[Dict]:
        rows = [
            {
                "device": a.data.get("device") or "",
                "serial": a.data.get("serial") or "",
                "last_seen_iso": a.data.get("last_seen_iso") or "",
            }
            for a in snapshot.artifacts if a.data.get("artifact") == "usb_device"
        ]
        for a in snapshot.artifacts:
            if a.data.get("artifact") == "setupapi_usb":
                rows.append({
                    "device": f"[SetupAPI] {a.data.get('device') or ''}",
                    "serial": "plug-in log",
                    "last_seen_iso": a.data.get("ts_iso") or "",
                })
        rows.sort(key=lambda r: r.get("last_seen_iso") or "", reverse=True)
        return rows[:250]

    @staticmethod
    def _firewall_rules(snapshot) -> List[Dict]:
        return [
            {
                "name": a.data.get("name") or "",
                "path": a.data.get("path") or "",
                "action": a.data.get("action") or "",
                "dir": a.data.get("dir") or "",
                "on_disk": "Yes" if a.data.get("exists_on_disk") else "No (deleted)",
            }
            for a in snapshot.artifacts if a.data.get("artifact") == "firewall_rule"
        ]
