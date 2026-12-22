/* Devil's Eye dashboard — vanilla JS, liquid glass UI + live auto-monitor. */

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

let liveRows = [];
let cachedTimeline = [];
let autoMonTimer = null;
let lastScanId = "";
let wasRunning = false;
let scanStartedAt = 0;
let scanMode = "scan";

/* ---------- navigation ---------- */
$$("nav a").forEach((a) =>
  a.addEventListener("click", () => {
    $$("nav a").forEach((x) => x.classList.remove("active"));
    $$(".panel").forEach((p) => p.classList.remove("active"));
    a.classList.add("active");
    $("#panel-" + a.dataset.panel).classList.add("active");
    refresh();
  })
);

const THREAT_TEXT_RE = /(panel|aimbot|headshot|xiter|ffh4x|injector|chams|wallhack|bypass|spoofer|antiban|anti[-_ ]?ban|keyauth|auth\.gg|kdmapper|drvmap|reflective|erased_pe|unlinked|inline_hook|timestomp)/i;

/* ---------- actions ---------- */
$("#btn-scan").addEventListener("click", () => startScan("scan"));
$("#btn-forensic").addEventListener("click", () => startScan("forensic"));
if ($("#btn-ultra")) {
  $("#btn-ultra").addEventListener("click", () => {
    $("#chk-etw").checked = true;
    $("#chk-adb").checked = true;
    $("#chk-ti").checked = true;
    startScan("forensic", { etw: true, adb_check: true, threat_intel: true });
  });
}
$("#btn-monitor").addEventListener("click", () => startScan("monitor"));
if ($("#btn-export")) $("#btn-export").addEventListener("click", exportBundleSafe);
if ($("#btn-export-reports")) $("#btn-export-reports").addEventListener("click", exportBundleSafe);
$("#ev-filter").addEventListener("change", () => loadEvidence());
$("#tl-filter").addEventListener("input", () => renderTimeline());
$("#chk-automon").addEventListener("change", (e) => toggleAutoMonitor(e.target.checked));

async function exportBundleSafe() {
  try {
    const st = await getJSON("/api/status");
    if (!st.latest || !st.latest.scan_id) {
      toast("Run Scan, Full Forensic, or Ultra Power first before exporting.");
      return;
    }
    window.location.href = "/api/export";
  } catch (err) {
    toast("Export failed: " + (err.message || String(err)));
  }
}

function toggleAutoMonitor(enabled) {
  clearInterval(autoMonTimer);
  if (!enabled) {
    toast("Auto-monitor paused.");
    return;
  }
  toast("Auto-monitor active (10s interval).");
  startScan("monitor");
  autoMonTimer = setInterval(async () => {
    const st = await getJSON("/api/status").catch(() => null);
    if (st && !st.running) startScan("monitor");
  }, 10000);
}

function playAlertChime() {
  try {
    const ctx = new (window.AudioContext || window.webkitAudioContext)();
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.type = "sine";
    osc.frequency.setValueAtTime(660, ctx.currentTime);
    osc.frequency.exponentialRampToValueAtTime(880, ctx.currentTime + 0.14);
    gain.gain.setValueAtTime(0.08, ctx.currentTime);
    gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.25);
    osc.connect(gain);
    gain.connect(ctx.destination);
    osc.start();
    osc.stop(ctx.currentTime + 0.26);
  } catch (_) { /* audio optional */ }
}

async function startScan(mode, opts = {}) {
  if (wasRunning) {
    toast("A scan is already running.");
    return;
  }
  wasRunning = true;
  scanStartedAt = Date.now() / 1000;
  scanMode = mode;
  renderScanProgress(true);
  toast(`Starting ${mode} pass...`);
  try {
    const res = await fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        mode,
        etw: opts.etw !== undefined ? opts.etw : $("#chk-etw").checked,
        adb_check: opts.adb_check !== undefined ? opts.adb_check : $("#chk-adb").checked,
        threat_intel: opts.threat_intel !== undefined ? opts.threat_intel : $("#chk-ti").checked,
      }),
    });
    const data = await res.json();
    if (!res.ok || data.error) {
      if (res.status === 409) {
        toast("Another scan is already running.");
        await pollScanStatus();
        return;
      }
      throw new Error(data.error || `Request failed (${res.status})`);
    }
    if (data.started_at) scanStartedAt = data.started_at;
    setTimeout(pollScanStatus, 350);
  } catch (err) {
    wasRunning = false;
    renderScanProgress(false);
    toast("Could not start scan: " + (err.message || String(err)));
  }
}

function renderScanProgress(running, mode = scanMode, startedAt = scanStartedAt) {
  const card = $("#scan-progress");
  if (!card) return;
  card.hidden = !running;
  if (!running) return;

  scanMode = mode || scanMode;
  if (startedAt) scanStartedAt = startedAt;
  const label = scanMode === "forensic" ? "Deep forensic pass" : scanMode === "monitor" ? "Live monitor sweep" : "Quick integrity scan";
  $("#scan-progress-title").textContent = label + " in progress";
  $("#scan-progress-detail").textContent = scanMode === "forensic"
    ? "Tracing execution history, files, boot posture and live telemetry."
    : scanMode === "monitor"
      ? "Watching processes, modules, handles and system signals."
      : "Tracing processes, loaded modules and host integrity signals.";
  const elapsed = Math.max(0, Math.floor(Date.now() / 1000 - scanStartedAt));
  const hours = Math.floor(elapsed / 3600);
  const minutes = Math.floor((elapsed % 3600) / 60);
  const seconds = elapsed % 60;
  $("#scan-elapsed").textContent = `${hours ? String(hours).padStart(2, "0") + ":" : ""}${String(minutes).padStart(2, "0")}:${String(seconds).padStart(2, "0")} elapsed`;
}

async function pollScanStatus() {
  let st;
  try {
    st = await getJSON("/api/status");
  } catch (_) {
    return;
  }
  if (st.running) {
    wasRunning = true;
    renderScanProgress(true, st.running_mode, st.started_at);
  } else if (wasRunning) {
    wasRunning = false;
    renderScanProgress(false);
    if (st.last_error) {
      toast("Scan failed: " + st.last_error);
      if ($("#t-sub")) $("#t-sub").textContent = "Scan error: " + st.last_error;
      if ($("#verdict-pill")) {
        $("#verdict-pill").textContent = "ERROR";
        $("#verdict-pill").className = "pill CRITICAL";
      }
    } else {
      await refresh();
      toast("Scan complete.");
    }
  } else {
    renderScanProgress(false);
  }
}

/* ---------- data helpers ---------- */
async function getJSON(url) {
  const r = await fetch(url);
  return r.json();
}
function esc(s) {
  const d = document.createElement("div");
  d.textContent = s == null ? "" : String(s);
  return d.innerHTML;
}
function toast(msg) {
  const t = $("#toast");
  t.textContent = msg;
  t.classList.remove("hidden");
  setTimeout(() => t.classList.add("hidden"), 3500);
}
function verdictClass(level) {
  return (level || "").replace(" ", "").toUpperCase() || "unknown";
}

/* ---------- refresh ---------- */
async function refresh() {
  const st = await getJSON("/api/status");
  if (!st.latest) return;
  const v = st.latest.verdict || {};
  const isNewScan = st.latest.scan_id !== lastScanId;
  lastScanId = st.latest.scan_id;

  if (isNewScan && ["SUSPICIOUS", "HIGH RISK", "CRITICAL"].includes(v.level)) {
    playAlertChime();
  }

  const pill = $("#verdict-pill");
  pill.textContent = v.level || "NO SCAN";
  pill.className = "pill " + verdictClass(v.level);
  $("#header-meta").textContent =
    `scan ${st.latest.scan_id} · ${st.latest.mode} · ` +
    `${st.latest.indicators_total} indicators (${st.latest.indicators_suppressed} suppressed) · ` +
    `coverage ${(100 * (st.latest.coverage || 0)).toFixed(0)}%`;

  /* dashboard KPIs */
  $("#kpis").innerHTML = [
    ["Risk score", (v.score || 0).toFixed(1) + " / 100"],
    ["Confidence", (100 * (v.confidence || 0)).toFixed(0) + "%"],
    ["Coverage", (100 * (v.telemetry_coverage || 0)).toFixed(0) + "%"],
    ["Evidence", st.latest.evidence_count],
    ["Indicators", st.latest.indicators_total],
    ["Suppressed", st.latest.indicators_suppressed],
  ]
    .map(([k, val]) => `<div class="kpi"><span>${k}</span><b>${esc(val)}</b></div>`)
    .join("");
  $("#rationale").innerHTML =
    (v.rationale || [])
      .map((r) => {
        const isHit = r && !r.includes("No indicators fired") && ((v.score || 0) >= 10 || st.latest.indicators_total > 0);
        return `<li class="${isHit ? "threat-item" : ""}">${esc(r)}</li>`;
      })
      .join("") || "<li>—</li>";
  $("#limits").innerHTML =
    (st.latest.limitations || []).map((l) => `<li><b>${esc(l.source)}</b>: ${esc(l.reason)} — <i>${esc(l.impact)}</i></li>`).join("") ||
    "<li>none</li>";
  const si = st.latest.self_integrity || {};
  $("#selfint").textContent =
    [...(si.status || []), ...(si.changed || []).map((x) => "changed: " + x),
     ...(si.removed || []).map((x) => "removed: " + x)].join("\n") || "n/a";

  /* indicators by category */
  const inds = await getJSON("/api/indicators").catch(() => []);
  fillIndicatorTable("#tbl-indicators", inds);
  fillIndicatorTable("#tbl-modules", inds.filter((i) => i.category === "module_integrity" || i.category === "signature"));
  fillIndicatorTable("#tbl-memory", inds.filter((i) => i.category === "memory_integrity"));
  fillIndicatorTable("#tbl-drivers", inds.filter((i) => i.category === "driver" || i.category === "service"));
  fillIndicatorTable(
    "#tbl-persistence",
    inds.filter((i) => ["persistence", "service", "scheduled_task", "wmi"].includes(i.category))
  );

  /* correlation + risk */
  const corr = await getJSON("/api/correlation").catch(() => []);
  $("#tbl-correlation tbody").innerHTML =
    corr
      .map((c) => `<tr class="${Number(c.pts) > 0 ? "threat-row" : ""}"><td>${esc(c.subject_key)}</td><td>${c.n}</td><td>${Number(c.pts).toFixed(1)}</td></tr>`)
      .join("") || "<tr><td colspan=3>no correlated subjects</td></tr>";
  const maxPts = Math.max(1, ...inds.map((i) => i.risk_contribution));
  $("#risk-bars").innerHTML =
    inds
      .slice()
      .sort((a, b) => b.risk_contribution - a.risk_contribution)
      .slice(0, 15)
      .map(
        (i) =>
          `<div class="bar-row"><div class="bar-label" title="${esc(i.title)}">[${esc(i.rule_id)}] ${esc(i.title)}</div>` +
          `<div class="bar" style="width:${(240 * i.risk_contribution) / maxPts}px"></div>` +
          `<div class="bar-val">${i.risk_contribution.toFixed(1)} pts</div></div>`
      )
      .join("") || "<p class='hint'>no risk contributions</p>";

  /* telemetry */
  const tel = await getJSON("/api/telemetry");
  $("#tbl-telemetry tbody").innerHTML = (tel.availability || [])
    .map(
      (t) =>
        `<tr><td>${esc(t.name)}</td><td class="${t.available ? "ok" : "bad"}">${t.available ? "Available" : "Unavailable"}</td><td>${esc(t.reason)}</td></tr>`
    )
    .join("");

  await loadEvidence();

  /* settings + allowlist */
  const policy = await getJSON("/api/policy");
  $("#policy-json").textContent = JSON.stringify(policy, null, 2);
  const allow = await getJSON("/api/allowlist");
  $("#allowlist-json").textContent = JSON.stringify(allow, null, 2);
  $("#tbl-allowlist tbody").innerHTML = allow
    .map((e) => `<tr><td>${esc(e.kind)}</td><td>${esc(e.value)}</td><td>${esc(e.action)}</td><td>${e.factor}</td><td>${esc(e.reason)}</td></tr>`)
    .join("");

  /* live monitor table */
  if (isNewScan) {
    liveRows.unshift({
      time: new Date((st.latest.started || 0) * 1000).toLocaleTimeString(),
      scan: st.latest.scan_id,
      verdict: v.level || "?",
      news: (st.latest.new_subjects || []).join(", ") || "—",
    });
    liveRows = liveRows.slice(0, 30);
  }
  $("#tbl-live tbody").innerHTML = liveRows
    .map((r) => `<tr><td>${esc(r.time)}</td><td>${esc(r.scan)}</td><td>${esc(r.verdict)}</td><td>${esc(r.news)}</td></tr>`)
    .join("");

  /* report JSON feeds 3rd-party, forensic, kernel, and tournament summary */
  try {
    const rep = await (await fetch("/api/report.json")).json().catch(() => null);
    if (rep) {
      if (rep.signatures) {
        $("#tbl-sigs tbody").innerHTML = rep.signatures
          .map((s) => `<tr><td>${esc(s.path)}</td><td>${esc(s.status)}</td><td>${esc(s.publisher)}</td><td>${s.chain_valid ? "Valid" : "Invalid"}</td></tr>`)
          .join("");
      }
      $("#tbl-thirdparty tbody").innerHTML =
        (rep.third_party_binaries || [])
          .map((t) => {
            const bad = Boolean(t.pe_flags) || THREAT_TEXT_RE.test(`${t.name} ${t.path}`) || (t.status && t.status !== "Valid");
            return `<tr class="${bad ? "threat-row" : ""}"><td>${esc(t.kind)}</td><td>${esc(t.name)}</td><td>${esc(t.path)}</td><td>${esc(t.status)}</td><td>${esc(t.pe_flags || "—")}</td><td><code>${esc((t.sha256 || "").slice(0, 12))}</code></td></tr>`;
          })
          .join("") || `<tr><td colspan="6" class="hint">no 3rd-party/unsigned binaries flagged</td></tr>`;
      $("#tbl-forensic tbody").innerHTML =
        (rep.forensic_traces || [])
          .map((f) => {
            const bad = f.on_disk === "Deleted" || f.on_disk === "No (deleted)" || f.source === "Defender Exclusion" || THREAT_TEXT_RE.test(`${f.item} ${f.detail}`);
            return `<tr class="${bad ? "threat-row" : ""}"><td>${esc(f.source)}</td><td>${esc(f.item)}</td><td>${esc(f.detail)}</td><td>${esc(f.on_disk)}</td></tr>`;
          })
          .join("") || `<tr><td colspan="4" class="hint">no forensic traces recorded</td></tr>`;

      renderTournamentCard(rep);
      renderForensicReport(rep);
      renderKernelPanel(rep);
    }
  } catch (_) { /* report not ready yet */ }
  $("#report-list").textContent = (st.latest.report_paths || []).join("\n");
}

function renderTournamentCard(rep) {
  const ts = rep.tournament_summary || {};
  const seal = rep.report_seal || {};
  const stEl = $("#t-status");
  const status = ts.status || "PASS";
  stEl.textContent = status;
  stEl.className = "t-status " + status;
  $("#t-sub").textContent =
    `Verdict: ${ts.verdict_level || "CLEAN"} (${Number(ts.score || 0).toFixed(1)}/100) · ` +
    `Elevated Admin: ${ts.elevated ?? "unknown"} · Seal: ${seal.fingerprint || "UNSEALED"}`;
  $("#t-badges").innerHTML = [
    ["Emulators", (ts.running_emulators || []).join(", ") || "none"],
    ["Panels / KeyAuth / DLL", ts.panel_or_keyauth_hits ?? 0],
    ["RAM / Hook Hits", ts.ram_or_hook_hits ?? 0],
    ["Kernel / BYOVD / Input", ts.kernel_or_byovd_hits ?? 0],
    ["Deleted / Wipe / Clock", ts.deleted_or_wipe_hits ?? 0],
    ["Report Seal", seal.algorithm ? `${seal.algorithm} · ${seal.fingerprint}` : "n/a"],
  ]
    .map(([k, val]) => `<div class="t-chip"><b>${esc(k)}:</b> ${esc(val)}</div>`)
    .join("");
}

function renderForensicReport(rep) {
  const sys = rep.system_overview || {};
  const profiles = (sys.user_profiles || []).map((p) => `${p.user} (${p.created_iso || "n/a"})`).join(", ") || "unavailable";
  $("#forensic-baseline").textContent = [
    `Hostname:         ${sys.hostname || "unavailable"}`,
    `OS:               ${sys.product_name || sys.os || "unavailable"} ${sys.display_version || ""} (build ${sys.build || "n/a"})`,
    `Day-1 Install:    ${sys.install_iso || "unavailable"}${sys.days_since_install != null ? ` (${sys.days_since_install} days ago)` : ""}`,
    `Last Boot:        ${sys.last_boot_iso || "unavailable"}`,
    `MachineGuid:      ${sys.machine_guid || "unavailable"}`,
    `BIOS:             ${sys.bios || "unavailable"}`,
    `Registered Owner: ${sys.registered_owner || "n/a"}`,
    `User Profiles:    ${profiles}`,
  ].join("\n");

  cachedTimeline = rep.forensic_timeline || [];
  renderTimeline();

  $("#tbl-deleted tbody").innerHTML =
    (rep.forensic_deleted || [])
      .map((d) => `<tr class="threat-row"><td>${esc(d.time_iso)}</td><td>${esc(d.source)}</td><td>${esc(d.item)}</td><td>${esc(d.detail)}</td></tr>`)
      .join("") || `<tr><td colspan="4" class="hint">no deleted executable or tamper events recorded</td></tr>`;

  $("#tbl-downloads tbody").innerHTML =
    (rep.forensic_downloads || [])
      .map((d) => {
        const bad = d.on_disk === "No (deleted)" || THREAT_TEXT_RE.test(`${d.item} ${d.detail}`);
        return `<tr class="${bad ? "threat-row" : ""}"><td>${esc(d.time_iso)}</td><td>${esc(d.source)}</td><td>${esc(d.item)}</td><td>${esc(d.detail)}</td><td>${esc(d.on_disk)}</td></tr>`;
      })
      .join("") || `<tr><td colspan="5" class="hint">no download or explorer history recorded</td></tr>`;

  $("#tbl-software tbody").innerHTML =
    (rep.installed_software || [])
      .map((s) => `<tr><td>${esc(s.install_iso || s.install_date || "—")}</td><td>${esc(s.name)}</td><td>${esc(s.version)}</td><td>${esc(s.publisher)}</td><td>${esc(s.location)}</td></tr>`)
      .join("") || `<tr><td colspan="5" class="hint">no installed software records</td></tr>`;

  $("#tbl-usb tbody").innerHTML =
    (rep.usb_devices || [])
      .map((u) => `<tr><td>${esc(u.last_seen_iso || "—")}</td><td>${esc(u.device)}</td><td>${esc(u.serial)}</td></tr>`)
      .join("") || `<tr><td colspan="3" class="hint">no USB storage devices recorded</td></tr>`;

  $("#tbl-fw tbody").innerHTML =
    (rep.firewall_rules || [])
      .map((f) => `<tr><td>${esc(f.action)}</td><td>${esc(f.dir)}</td><td>${esc(f.name)}</td><td>${esc(f.path)}</td><td>${esc(f.on_disk)}</td></tr>`)
      .join("") || `<tr><td colspan="5" class="hint">no non-OS firewall rules recorded</td></tr>`;

  const df = rep.deep_forensics || {};
  $("#tbl-ramstrings tbody").innerHTML =
    (df.ram_string_hits || [])
      .map((r) => `<tr class="threat-row"><td>${esc(r.process_name)}</td><td>${esc(r.pid)}</td><td>${esc(r.pattern)}</td><td><code>${esc(r.addr)}</code></td><td>${esc((r.context || "").slice(0, 100))}</td></tr>`)
      .join("") || `<tr><td colspan="5" class="hint">no cheat/panel strings found in process RAM</td></tr>`;

  $("#tbl-modhooks tbody").innerHTML =
    (df.module_hooks || [])
      .map((h) => `<tr class="threat-row"><td>${esc(h.process_name)}</td><td>${esc(h.module)}</td><td>${esc(h.hook_kind)}</td><td><code>${esc(h.addr)}</code></td><td>${esc(h.detail)}</td></tr>`)
      .join("") || `<tr><td colspan="5" class="hint">no inline export hooks or reflective PEs detected</td></tr>`;

  const etw = df.etw_health || {};
  $("#deep-forensic-health").textContent = [
    `Active ETW Sessions:   ${etw.active_count ?? "n/a"} | Missing Critical AutoLoggers: ${(etw.missing_expected || []).join(", ") || "none"}`,
    `System Clock Jumps:    ${(df.clock_jumps || []).length} large shift(s) detected`,
    `MitM Proxy / Root CAs: ${(df.mitm_flags || []).length} flagged`,
  ].join("\n");

  $("#tbl-ntfs-anom tbody").innerHTML =
    (df.ntfs_anomalies || [])
      .map((a) => `<tr class="threat-row"><td>${esc(a.kind)}</td><td>${esc(a.path)}</td><td>${esc(a.detail)}</td></tr>`)
      .join("") || `<tr><td colspan="3" class="hint">no NTFS timestomping, hidden ADS, or cheat Zone.Identifier alerts</td></tr>`;
}

function renderKernelPanel(rep) {
  const kp = rep.kernel_posture || {};
  const chain = kp.tamper_chain || {};
  $("#kernel-posture").textContent = [
    `Firmware / Secure Boot:  ${kp.firmware_type || "unavailable"} | SecureBoot=${kp.secure_boot_enabled ?? "unavailable"}`,
    `TPM:                     ${JSON.stringify(kp.tpm || {})}`,
    `UEFI Chain Sizes:        ${JSON.stringify(kp.uefi_chain_sizes || {})}`,
    `BCD Boot Config:         testsigning=${kp.testsigning ?? "n/a"}, nointegritychecks=${kp.nointegritychecks ?? "n/a"}, debug=${kp.debug ?? "n/a"}, nx=${kp.nx ?? "n/a"}`,
    `Code Integrity / HVCI:   VBS=${kp.vbs_running ?? "n/a"}, HVCI=${kp.hvci_running ?? "n/a"}, VulnerableDriverBlocklist=${kp.vulnerable_driver_blocklist ?? "n/a"}`,
    `ELAM Drivers / Policy:   ${(kp.elam_drivers || []).join(", ") || "none"} (policy=${kp.elam_policy ?? "n/a"})`,
    `Tamper-Evident Chain:    valid=${chain.valid ?? "n/a"} (${chain.total_entries ?? 0} entries, head=${(chain.chain_head || "").slice(0, 16)}...)`,
  ].join("\n");

  $("#tbl-kernel-drivers tbody").innerHTML =
    (rep.drivers || [])
      .map((d) => {
        const bad = d.cross_view_hidden || (d.signature && d.signature !== "Valid");
        return `<tr class="${bad ? "threat-row" : ""}"><td>${esc(d.name)}</td><td>${esc(d.path)}</td><td>${esc(d.start)}</td><td>${esc(d.state)}</td><td>${esc(d.signature)}</td><td>${esc(d.publisher || "—")}</td><td>${d.cross_view_hidden ? "HIDDEN" : "No"}</td></tr>`;
      })
      .join("") || `<tr><td colspan="7" class="hint">no drivers captured</td></tr>`;

  $("#tbl-minifilters tbody").innerHTML =
    (rep.minifilters || [])
      .map((m) => `<tr><td>${esc(m.name)}</td><td>${esc(m.altitude)}</td><td>${esc(m.instances)}</td><td>${esc(m.frame)}</td></tr>`)
      .join("") || `<tr><td colspan="4" class="hint">no minifilters captured</td></tr>`;
}

function renderTimeline() {
  const q = ($("#tl-filter").value || "").trim().toLowerCase();
  const rows = q
    ? cachedTimeline.filter((t) => `${t.time_iso} ${t.category} ${t.source} ${t.detail}`.toLowerCase().includes(q))
    : cachedTimeline;
  $("#tbl-timeline tbody").innerHTML =
    rows
      .slice(0, 400)
      .map((t) => `<tr><td>${esc(t.time_iso)}</td><td>${esc(t.category)}</td><td>${esc(t.source)}</td><td>${esc(t.detail)}</td></tr>`)
      .join("") || `<tr><td colspan="4" class="hint">no matching timeline events</td></tr>`;
}

function fillIndicatorTable(sel, rows) {
  const tbl = $(sel + " tbody");
  if (!tbl) return;
  tbl.innerHTML =
    rows
      .map((i) => {
        const evLinks = i.evidence_json ? JSON.parse(i.evidence_json).length : 0;
        return (
          `<tr class="threat-row"><td class="threat-text">${esc(i.rule_id)}</td><td class="threat-text">${esc(i.title)}</td><td>${esc(i.location)}</td>` +
          `<td><a href="#" onclick="showEvidence('${esc(i.subject_key)}');return false">${evLinks} items</a></td>` +
          `<td>${Number(i.confidence).toFixed(2)}</td><td class="threat-text">${Number(i.risk_contribution).toFixed(1)}</td>` +
          `<td>×${Number(i.corroboration).toFixed(2)}</td></tr>`
        );
      })
      .join("") || `<tr><td colspan="7" class="hint">no findings</td></tr>`;
}

async function loadEvidence() {
  const subject = $("#ev-filter").value.trim();
  const rows = await getJSON("/api/evidence" + (subject ? "?subject=" + encodeURIComponent(subject) : ""));
  $("#tbl-evidence tbody").innerHTML =
    rows
      .slice(0, 200)
      .map(
        (e) =>
          `<tr><td><code>${esc(e.id)}</code></td><td>${esc(e.kind)}</td><td>${esc(e.source)}</td>` +
          `<td>${esc(e.process_path)}</td><td><pre style="margin:0">${esc(JSON.stringify(e.data).slice(0, 400))}</pre></td></tr>`
      )
      .join("") || `<tr><td colspan="5" class="hint">no evidence${subject ? " for this subject" : ""}</td></tr>`;
}

window.showEvidence = function (subject) {
  $("#ev-filter").value = subject;
  $$("nav a").forEach((x) => x.classList.remove("active"));
  document.querySelector('nav a[data-panel="evidence"]').classList.add("active");
  $$(".panel").forEach((p) => p.classList.remove("active"));
  $("#panel-evidence").classList.add("active");
  loadEvidence();
};

/* ---------- boot ---------- */
refresh();
pollScanStatus();
setInterval(pollScanStatus, 950);
