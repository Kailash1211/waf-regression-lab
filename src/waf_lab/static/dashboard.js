const state = {
  runs: [],
  activeRunId: null,
  activeRun: null,
  outcomeFilter: "",
};

const SCORE_RULES = new Set(["949110", "959100", "980130", "980140"]);

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

function esc(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function fmtPct(val) {
  if (val === null || val === undefined) return "n/a";
  return `${(val * 100).toFixed(1)}%`;
}

function fmtMs(val) {
  if (val === null || val === undefined) return "n/a";
  return `${Number(val).toFixed(2)} ms`;
}

function toast(msg) {
  const el = $("#toast");
  el.textContent = msg;
  el.classList.remove("hidden");
  clearTimeout(toast._t);
  toast._t = setTimeout(() => el.classList.add("hidden"), 2600);
}

async function api(url, opts = {}) {
  const res = await fetch(url, opts);
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }));
    throw new Error(err.detail || "Request failed");
  }
  return res.json();
}

function switchTab(name) {
  $$(".tab").forEach((b) => b.classList.toggle("active", b.dataset.tab === name));
  $$(".tab-panel").forEach((p) => p.classList.toggle("active", p.id === `tab-${name}`));
}

function renderRunSelectors() {
  const options = state.runs
    .map(
      (r) =>
        `<option value="${esc(r.run_id)}">${esc(r.config_id || r.run_id)} · PL${r.blocking_pl} · ${esc(r.corpus_name)} (${r.total_requests})</option>`
    )
    .join("");

  $("#runSelect").innerHTML = options;
  $("#runSelect").value = state.activeRunId || "";

  const prevBase = $("#diffBaseSelect").value;
  const prevTarget = $("#diffTargetSelect").value;
  $("#diffBaseSelect").innerHTML = options;
  $("#diffTargetSelect").innerHTML = options;

  if (state.runs.length >= 2) {
    const fullRuns = state.runs.filter((r) => r.total_requests >= 50);
    const defaultTarget = fullRuns[0]?.run_id || state.runs[0].run_id;
    const defaultBase = fullRuns[1]?.run_id || state.runs[1].run_id;
    $("#diffBaseSelect").value = state.runs.some((r) => r.run_id === prevBase) ? prevBase : defaultBase;
    $("#diffTargetSelect").value = state.runs.some((r) => r.run_id === prevTarget) ? prevTarget : defaultTarget;
  }
}

function renderKpis(run) {
  const s = run.summary;
  const drClass = s.detection_rate === null ? "" : s.detection_rate >= 0.95 ? "kpi-good" : "kpi-warn";
  const fpClass = s.false_positive_rate === null ? "" : s.false_positive_rate === 0 ? "kpi-good" : s.false_positive_rate <= 0.05 ? "kpi-warn" : "kpi-bad";
  const validAtk = s.valid_attacks_total ?? (s.true_positives + s.false_negatives);
  const validBen = s.valid_benign_total ?? (s.false_positives + s.true_negatives);
  const errCount = s.errors_count ?? 0;
  const incCount = s.inconclusive_count ?? 0;
  const errNote = (errCount || incCount)
    ? ` · <span class="${errCount ? "kpi-bad" : "kpi-warn"}">${errCount} err / ${incCount} inc</span>`
    : "";

  $("#kpiGrid").innerHTML = `
    <div class="kpi-card">
      <div class="kpi-label">Detection Rate</div>
      <div class="kpi-value ${drClass}">${fmtPct(s.detection_rate)}</div>
      <div class="kpi-sub">${s.true_positives}/${validAtk} valid attacks blocked · ${s.false_negatives} missed${errNote}</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">False Positive Rate</div>
      <div class="kpi-value ${fpClass}">${fmtPct(s.false_positive_rate)}</div>
      <div class="kpi-sub">${s.false_positives}/${validBen} valid benign blocked</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Paranoia Level</div>
      <div class="kpi-value">PL${esc(run.config.blocking_paranoia_level)}</div>
      <div class="kpi-sub">Threshold ${esc(run.config.inbound_anomaly_threshold)} · CRS ${esc(run.config.crs_version)}${run.config.verified_against_container ? " · verified" : ""}</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Avg WAF Overhead</div>
      <div class="kpi-value">${fmtMs(s.avg_overhead_ms)}</div>
      <div class="kpi-sub">p50 ${fmtMs(s.p50_overhead_ms)} · p95 ${fmtMs(s.p95_overhead_ms)}</div>
    </div>
  `;
}

function renderPlAndRuleMetrics(run) {
  const s = run.summary;
  const cov = s.audit_coverage !== null && s.audit_coverage !== undefined
    ? `${(s.audit_coverage * 100).toFixed(1)}% audit`
    : `${s.audit_matched_requests ?? 0}/${s.total_requests} audit`;
  const est = s.estimated_score_count ? ` · ${s.estimated_score_count} est. scores` : "";
  $("#auditCoverageBadge").textContent = `${cov}${est}`;

  const plEntries = Object.entries(s.by_paranoia_level || {});
  if (!plEntries.length) {
    $("#plBreakdown").innerHTML = `<div class="empty-state">No paranoia-level rule telemetry in this run.</div>`;
  } else {
    const maxMatches = Math.max(...plEntries.map(([, v]) => v.matches || 0), 1);
    $("#plBreakdown").innerHTML = plEntries
      .map(([pl, v]) => {
        const w = Math.max(4, Math.round(((v.matches || 0) / maxMatches) * 100));
        return `
          <div style="margin-bottom:10px;">
            <div style="display:flex;justify-content:space-between;font-size:12.5px;margin-bottom:3px;">
              <span class="mono"><strong>${esc(pl)}</strong></span>
              <span class="muted">${v.matches} matches · ${v.TP} TP · ${v.FP} FP</span>
            </div>
            <div style="height:8px;background:#1e293b;border-radius:999px;overflow:hidden;">
              <div style="height:100%;width:${w}%;background:${v.FP > 0 ? "#f59e0b" : "#38bdf8"};border-radius:999px;"></div>
            </div>
          </div>`;
      })
      .join("");
  }

  const tbody = $("#ruleMetricsTable tbody");
  const metrics = s.rule_metrics || [];
  if (!metrics.length) {
    tbody.innerHTML = `<tr><td colspan="6" class="empty-state">Run a new replay to populate rule-level metrics.</td></tr>`;
    return;
  }
  tbody.innerHTML = metrics
    .map(
      (r) => `
        <tr data-rule="${esc(r.rule_id)}">
          <td><span class="rule-pill">${esc(r.rule_id)}</span></td>
          <td class="mono small">${r.paranoia_level ? `PL${r.paranoia_level}` : "—"}</td>
          <td>${r.match_count}</td>
          <td>${r.tp_count}</td>
          <td>${r.fp_count ? `<span class="badge badge-fp">${r.fp_count}</span>` : "0"}</td>
          <td class="small muted">${esc(r.sample_message)}</td>
        </tr>`
    )
    .join("");
  $$("#ruleMetricsTable tbody tr").forEach((tr) => {
    tr.addEventListener("click", () => {
      state.outcomeFilter = "";
      $$("#outcomeChips .chip").forEach((c) => c.classList.toggle("active", c.dataset.outcome === ""));
      $("#ruleFilter").value = tr.dataset.rule;
      switchTab("requests");
      loadRequests();
    });
  });
}

function renderAttackChart(run) {
  const cats = Object.entries(run.summary.by_category || {}).filter(([, c]) => c.TP + c.FN > 0);
  if (!cats.length) {
    $("#attackChart").innerHTML = `<div class="empty-state">No attack categories in this run.</div>`;
    return;
  }
  const rowH = 34;
  const h = Math.max(140, cats.length * rowH + 24);
  const bars = cats
    .map(([name, c], i) => {
      const dr = c.detection_rate ?? 0;
      const w = Math.max(2, Math.round(dr * 310));
      const y = 16 + i * rowH;
      const color = dr >= 0.99 ? "#10b981" : dr >= 0.9 ? "#38bdf8" : "#f59e0b";
      return `
        <text x="0" y="${y + 15}" fill="#cbd5e1" font-size="12" font-family="ui-monospace, monospace">${esc(name)}</text>
        <rect x="130" y="${y + 2}" width="310" height="18" rx="5" fill="#1e293b"></rect>
        <rect x="130" y="${y + 2}" width="${w}" height="18" rx="5" fill="${color}"></rect>
        <text x="450" y="${y + 15}" fill="#e5ecf6" font-size="12" font-weight="600">${(dr * 100).toFixed(1)}% (${c.TP}/${c.TP + c.FN})</text>
      `;
    })
    .join("");

  $("#attackChart").innerHTML = `<svg viewBox="0 0 560 ${h}" width="100%" height="${h}">${bars}</svg>`;
}

function renderLatencyChart(run) {
  const s = run.summary;
  const points = [
    ["avg", s.avg_overhead_ms],
    ["p50", s.p50_overhead_ms],
    ["p95", s.p95_overhead_ms],
    ["p99", s.p99_overhead_ms],
  ].filter(([, v]) => v !== null && v !== undefined);

  if (!points.length) {
    $("#latencyChart").innerHTML = `<div class="empty-state">Percentile latency stats not recorded for this run.</div>`;
    return;
  }

  const maxVal = Math.max(...points.map(([, v]) => v), 1);
  const bars = points
    .map(([label, v], i) => {
      const y = 18 + i * 38;
      const w = Math.max(4, Math.round((v / maxVal) * 320));
      const color = label === "p99" ? "#f59e0b" : label === "p95" ? "#38bdf8" : "#10b981";
      return `
        <text x="0" y="${y + 15}" fill="#94a3b8" font-size="12" font-family="ui-monospace, monospace">${label.toUpperCase()}</text>
        <rect x="70" y="${y + 2}" width="320" height="19" rx="5" fill="#1e293b"></rect>
        <rect x="70" y="${y + 2}" width="${w}" height="19" rx="5" fill="${color}"></rect>
        <text x="402" y="${y + 16}" fill="#e5ecf6" font-size="12" font-weight="600">${Number(v).toFixed(2)} ms</text>
      `;
    })
    .join("");

  $("#latencyChart").innerHTML = `<svg viewBox="0 0 500 180" width="100%" height="180">${bars}</svg>`;
}

function renderTopFpRules(run) {
  const rules = run.summary.top_fp_rules || [];
  if (!rules.length) {
    $("#topFpRules").innerHTML = `<div class="empty-state">Zero false-positive rules in this run.</div>`;
    return;
  }
  $("#topFpRules").innerHTML = rules
    .map(
      (r) => `
        <div class="fp-rule-row" data-rule="${esc(r.rule_id)}">
          <div>
            <span class="rule-pill">${esc(r.rule_id)}</span>
            <span class="small">${esc(r.sample_message)}</span>
          </div>
          <span class="badge badge-fp">${r.fp_requests} FP</span>
        </div>`
    )
    .join("");

  $$("#topFpRules .fp-rule-row").forEach((el) => {
    el.addEventListener("click", () => {
      state.outcomeFilter = "FP";
      $$("#outcomeChips .chip").forEach((c) => c.classList.toggle("active", c.dataset.outcome === "FP"));
      $("#ruleFilter").value = el.dataset.rule;
      switchTab("requests");
      loadRequests();
    });
  });
}

function renderHistory() {
  $("#runCountLabel").textContent = `${state.runs.length} run(s)`;
  const tbody = $("#historyTable tbody");
  tbody.innerHTML = state.runs
    .map((r) => {
      const cls = r.run_id === state.activeRunId ? "row-active" : "";
      return `
        <tr class="${cls}" data-run-id="${esc(r.run_id)}">
          <td class="mono small">${esc(r.run_id)}</td>
          <td>${esc(r.config_id)}</td>
          <td><span class="badge badge-neutral">PL${r.blocking_pl}</span></td>
          <td>${esc(r.corpus_name)}</td>
          <td>${r.total_requests}</td>
          <td>${fmtPct(r.detection_rate)}</td>
          <td>${fmtPct(r.false_positive_rate)}</td>
          <td>${fmtMs(r.avg_overhead_ms)}</td>
          <td>${fmtMs(r.p95_overhead_ms)}</td>
        </tr>`;
    })
    .join("");

  $$("#historyTable tbody tr").forEach((tr) => {
    tr.style.cursor = "pointer";
    tr.addEventListener("click", () => selectRun(tr.dataset.runId));
  });
}

function populateCategoryFilter(run) {
  const select = $("#categoryFilter");
  const current = select.value;
  const cats = Object.keys(run.summary.by_category || {}).sort();
  select.innerHTML = `<option value="">All categories</option>` + cats.map((c) => `<option value="${esc(c)}">${esc(c)}</option>`).join("");
  if (cats.includes(current)) select.value = current;
}

async function loadRequests() {
  if (!state.activeRunId) return;
  const params = new URLSearchParams();
  if (state.outcomeFilter) params.set("outcome", state.outcomeFilter);
  const cat = $("#categoryFilter").value;
  const rule = $("#ruleFilter").value.trim();
  const q = $("#searchFilter").value.trim();
  if (cat) params.set("category", cat);
  if (rule) params.set("rule_id", rule);
  if (q) params.set("q", q);

  const data = await api(`/api/runs/${encodeURIComponent(state.activeRunId)}/results?${params}`);
  $("#resultsCount").textContent = `Showing ${data.count} request(s)`;
  const tbody = $("#requestsTable tbody");
  if (!data.results.length) {
    tbody.innerHTML = `<tr><td colspan="9" class="empty-state">No requests match the current filters.</td></tr>`;
    return;
  }

  tbody.innerHTML = data.results
    .map((r) => {
      const ruleIds = [...new Set((r.matched_rules || []).map((m) => m.rule_id).filter((id) => id && !SCORE_RULES.has(id)))];
      const rulesHtml = ruleIds.length
        ? ruleIds.slice(0, 5).map((id) => `<span class="rule-pill">${esc(id)}</span>`).join("") + (ruleIds.length > 5 ? `<span class="muted">+${ruleIds.length - 5}</span>` : "")
        : `<span class="muted">—</span>`;
      return `
        <tr data-req-id="${esc(r.request_id)}">
          <td class="mono small">${esc(r.request_id)}</td>
          <td><span class="badge badge-${r.outcome.toLowerCase()}">${esc(r.outcome)}</span></td>
          <td>${esc(r.category)}</td>
          <td class="mono small"><strong>${esc(r.method)}</strong> ${esc(r.path)}</td>
          <td>${r.baseline_status ?? "—"}</td>
          <td>${r.waf_status ?? "—"}</td>
          <td>${r.inbound_anomaly_score}</td>
          <td>${fmtMs(r.latency_overhead_ms)}</td>
          <td>${rulesHtml}</td>
        </tr>`;
    })
    .join("");

  $$("#requestsTable tbody tr").forEach((tr) => {
    tr.addEventListener("click", () => openDrawer(tr.dataset.reqId));
  });
}

async function openDrawer(requestId) {
  const detail = await api(
    `/api/runs/${encodeURIComponent(state.activeRunId)}/results/${encodeURIComponent(requestId)}`
  );
  $("#drawerTitle").textContent = `${detail.request_id}`;
  $("#drawerSubtitle").textContent = `${detail.method} ${detail.path} · ${detail.category} · ${detail.label.toUpperCase()}`;

  const rulesHtml = (detail.matched_rules || []).length
    ? detail.matched_rules
        .map(
          (m) => `
          <div class="rule-detail">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
              <div>
                <span class="rule-pill">${esc(m.rule_id)}</span>
                ${m.paranoia_level ? `<span class="badge badge-neutral">PL${m.paranoia_level}</span>` : ""}
              </div>
              <span class="muted small">sev ${esc(m.severity || "—")}</span>
            </div>
            <div style="margin-top:6px;font-size:13px;">${esc(m.message)}</div>
            ${m.variable ? `<div class="muted small mono" style="margin-top:4px;">var: ${esc(m.variable)}</div>` : ""}
            ${m.matched_data ? `<pre class="code-block">${esc(m.matched_data)}</pre>` : ""}
            ${m.file ? `<div class="muted small mono">${esc(m.file)}:${esc(m.line)}</div>` : ""}
          </div>`
        )
        .join("")
    : `<div class="empty-state">No ModSecurity rules triggered for this transaction.</div>`;

  const payloadSourceLabel = detail.payload_source === "stored_snapshot"
    ? "Immutable snapshot stored with run"
    : detail.payload_source === "corpus_fallback"
      ? "Legacy corpus fallback (pre-v1.2.0 run)"
      : "Unavailable";

  const payloadHtml = detail.request_payload
    ? `<div class="muted small" style="margin-bottom:4px;">Source: ${esc(payloadSourceLabel)}</div><pre class="code-block">${esc(JSON.stringify(detail.request_payload, null, 2))}</pre>`
    : `<div class="muted small">Original request payload unavailable.</div>`;

  const scoreBadge = detail.score_estimated
    ? `<span class="badge badge-fn">estimated</span>`
    : `<span class="muted small">direct CRS</span>`;

  $("#drawerBody").innerHTML = `
    <div style="margin-bottom:12px;">
      <span class="badge badge-${detail.outcome.toLowerCase()}">${esc(detail.outcome)}</span>
      <span class="badge badge-neutral">Inbound Score: ${detail.inbound_anomaly_score}</span>
      ${scoreBadge}
      ${detail.classification_reason ? `<div class="muted small mono" style="margin-top:6px;">reason: ${esc(detail.classification_reason)}</div>` : ""}
    </div>
    <div class="kv-grid">
      <div class="kv-item"><span>Baseline Status / Latency</span><strong>${detail.baseline_status ?? "—"} · ${fmtMs(detail.baseline_latency_ms)}</strong></div>
      <div class="kv-item"><span>WAF Status / Latency</span><strong>${detail.waf_status ?? "—"} · ${fmtMs(detail.waf_latency_ms)}</strong></div>
      <div class="kv-item"><span>Latency Overhead</span><strong>${fmtMs(detail.latency_overhead_ms)}</strong></div>
    </div>
    <h3>Triggered ModSecurity Rules (${(detail.matched_rules || []).length})</h3>
    ${rulesHtml}
    <h3>Request Payload</h3>
    ${payloadHtml}
  `;

  $("#drawerBackdrop").classList.remove("hidden");
  $("#detailDrawer").classList.remove("hidden");
}

function closeDrawer() {
  $("#drawerBackdrop").classList.add("hidden");
  $("#detailDrawer").classList.add("hidden");
}

async function loadExclusions() {
  if (!state.activeRunId) return;
  const data = await api(`/api/runs/${encodeURIComponent(state.activeRunId)}/exclusions`);
  if (!data.suggestions.length) {
    $("#exclusionsContent").innerHTML = `<div class="empty-state">No false positives in this run — no exclusions needed.</div>`;
    return;
  }

  $("#exclusionsContent").innerHTML = data.suggestions
    .map(
      (s, i) => `
        <div class="exclusion-card">
          <div class="exclusion-top">
            <div>
              <span class="rule-pill">${esc(s.rule_id)}</span>
              <strong style="margin-left:6px;">${esc(s.path)}</strong>
              <span class="muted mono small" style="margin-left:6px;">${esc(s.variable)}</span>
            </div>
            <div style="display:flex;gap:8px;align-items:center;">
              <span class="badge badge-${s.risk}">${esc(s.risk.toUpperCase())} RISK</span>
              <span class="badge badge-fp">${s.fp_count} FP</span>
              <span class="badge ${s.tp_overlap_count ? "badge-fn" : "badge-low"}">${s.tp_overlap_count} TP overlap</span>
            </div>
          </div>
          <p style="margin:6px 0 8px;font-size:13px;line-height:1.5;">${esc(s.justification)}</p>
          <div class="muted small">Target file: <span class="mono">${esc(s.placement)}</span></div>
          <pre class="code-block" id="snip-${i}">${esc(s.snippet)}</pre>
          <button class="btn btn-secondary copy-btn" data-idx="${i}" type="button">Copy Rule Snippet</button>
        </div>`
    )
    .join("");

  $$(".copy-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const text = $(`#snip-${btn.dataset.idx}`).textContent;
      await navigator.clipboard.writeText(text).catch(() => {});
      toast("Exclusion snippet copied to clipboard.");
    });
  });
}

function fmtDelta(val, isPct = false, invertGood = false) {
  if (val === null || val === undefined) return `<span class="delta-flat">n/a</span>`;
  if (val === 0) return `<span class="delta-flat">0</span>`;
  const sign = val > 0 ? "+" : "";
  const formatted = isPct ? `${sign}${(val * 100).toFixed(1)}%` : `${sign}${val}`;
  const isGood = invertGood ? val < 0 : val > 0;
  return `<span class="${isGood ? "delta-pos" : "delta-neg"}">${formatted}</span>`;
}

function renderDiffList(title, items, badgeClass) {
  if (!items.length) return `<div class="muted small" style="margin-top:8px;"><strong>${esc(title)}:</strong> None</div>`;
  const rows = items
    .map(
      (x) => `
        <tr>
          <td class="mono small">${esc(x.request_id)}</td>
          <td>${esc(x.category)}</td>
          <td class="mono small">${esc(x.method)} ${esc(x.path)}</td>
          <td><span class="badge ${badgeClass}">${esc(x.before_outcome)} → ${esc(x.after_outcome)}</span></td>
          <td class="mono small">${x.before_score} → ${x.after_score}</td>
          <td class="mono small">${esc((x.after_rules || []).join(", ") || "—")}</td>
        </tr>`
    )
    .join("");
  return `
    <h3>${esc(title)} (${items.length})</h3>
    <div class="table-scroll">
      <table class="data-table">
        <thead><tr><th>ID</th><th>Category</th><th>Endpoint</th><th>Transition</th><th>Score</th><th>Target Rules</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>
    </div>`;
}

async function runDiff() {
  const base = $("#diffBaseSelect").value;
  const target = $("#diffTargetSelect").value;
  if (!base || !target) return;
  const d = await api(`/api/diff?base=${encodeURIComponent(base)}&target=${encodeURIComponent(target)}`);
  const md = d.metric_deltas;

  const cfgRows = d.config_diff.length
    ? d.config_diff
        .map(
          (c) => `<tr><td class="mono">${esc(c.field)}</td><td class="mono small">${esc(JSON.stringify(c.before))}</td><td class="mono small">${esc(JSON.stringify(c.after))}</td></tr>`
        )
        .join("")
    : `<tr><td colspan="3" class="empty-state">Identical WAF configuration.</td></tr>`;

  const catRows = d.category_deltas
    .filter((c) => c.dr_delta || c.fpr_delta || c.before_fn || c.after_fn || c.before_fp || c.after_fp)
    .map(
      (c) => `
        <tr>
          <td class="mono">${esc(c.category)}</td>
          <td>${fmtPct(c.before_dr)} → ${fmtPct(c.after_dr)} (${fmtDelta(c.dr_delta, true, false)})</td>
          <td>${fmtPct(c.before_fpr)} → ${fmtPct(c.after_fpr)} (${fmtDelta(c.fpr_delta, true, true)})</td>
          <td>${c.before_fn} → ${c.after_fn}</td>
          <td>${c.before_fp} → ${c.after_fp}</td>
        </tr>`
    )
    .join("");

  const rc = d.request_changes;
  const ed = d.exclusions_diff || {};
  const renderUnifiedDiff = (lines) => {
    if (!lines || !lines.length) return `<div class="muted small">No exclusion file line changes.</div>`;
    const body = lines
      .map((line) => {
        const cls = line.startsWith("+++") || line.startsWith("---") || line.startsWith("@@")
          ? "diff-hdr"
          : line.startsWith("+")
            ? "diff-add"
            : line.startsWith("-")
              ? "diff-rem"
              : "";
        return `<span class="${cls}">${esc(line)}</span>`;
      })
      .join("\n");
    return `<pre class="code-block">${body}</pre>`;
  };
  const exclDiffHtml = ((ed.before_crs && ed.before_crs.length) || (ed.after_crs && ed.after_crs.length))
    ? `<div class="card"><h2>Applied Exclusion File Diff</h2>${ed.before_crs?.length ? `<h3>REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf</h3>${renderUnifiedDiff(ed.before_crs)}` : ""}${ed.after_crs?.length ? `<h3>RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf</h3>${renderUnifiedDiff(ed.after_crs)}` : ""}</div>`
    : "";

  $("#diffContent").innerHTML = `
    <div class="kpi-grid">
      <div class="kpi-card"><div class="kpi-label">Detection Δ</div><div class="kpi-value">${fmtDelta(md.detection_rate.delta, true, false)}</div><div class="kpi-sub">${fmtPct(md.detection_rate.before)} → ${fmtPct(md.detection_rate.after)}</div></div>
      <div class="kpi-card"><div class="kpi-label">FP Rate Δ</div><div class="kpi-value">${fmtDelta(md.false_positive_rate.delta, true, true)}</div><div class="kpi-sub">${fmtPct(md.false_positive_rate.before)} → ${fmtPct(md.false_positive_rate.after)}</div></div>
      <div class="kpi-card"><div class="kpi-label">Newly Caught (FN→TP)</div><div class="kpi-value kpi-good">${rc.newly_caught_attacks.length}</div><div class="kpi-sub">Shared requests: ${d.shared_requests}</div></div>
      <div class="kpi-card"><div class="kpi-label">New False Positives</div><div class="kpi-value ${rc.new_false_positives.length ? "kpi-bad" : "kpi-good"}">${rc.new_false_positives.length}</div><div class="kpi-sub">Resolved FPs: ${rc.resolved_false_positives.length}</div></div>
      <div class="kpi-card"><div class="kpi-label">Avg Overhead Δ</div><div class="kpi-value">${fmtDelta(md.avg_overhead_ms.delta, false, true)} ms</div><div class="kpi-sub">${fmtMs(md.avg_overhead_ms.before)} → ${fmtMs(md.avg_overhead_ms.after)}</div></div>
    </div>

    <div class="grid-2">
      <div class="card">
        <h2>Configuration Diff</h2>
        <div class="table-scroll">
          <table class="data-table"><thead><tr><th>Field</th><th>Before</th><th>After</th></tr></thead><tbody>${cfgRows}</tbody></table>
        </div>
      </div>
      <div class="card">
        <h2>Category Deltas (Affected Classes)</h2>
        <div class="table-scroll">
          <table class="data-table"><thead><tr><th>Category</th><th>DR Δ</th><th>FPR Δ</th><th>FN</th><th>FP</th></tr></thead><tbody>${catRows || `<tr><td colspan="5" class="empty-state">No category changes.</td></tr>`}</tbody></table>
        </div>
      </div>
    </div>
    ${exclDiffHtml}

    <div class="card">
      <h2>Per-Request Regressions &amp; Improvements</h2>
      ${renderDiffList("Newly Missed Attacks (Regressions)", rc.newly_missed_attacks, "badge-fn")}
      ${renderDiffList("New False Positives (Regressions)", rc.new_false_positives, "badge-fp")}
      ${renderDiffList("Newly Caught Attacks (Improvements)", rc.newly_caught_attacks, "badge-tp")}
      ${renderDiffList("Resolved False Positives (Improvements)", rc.resolved_false_positives, "badge-tp")}
    </div>
  `;
}

async function selectRun(runId) {
  state.activeRunId = runId;
  $("#runSelect").value = runId;
  state.activeRun = await api(`/api/runs/${encodeURIComponent(runId)}`);
  renderKpis(state.activeRun);
  renderAttackChart(state.activeRun);
  renderLatencyChart(state.activeRun);
  renderTopFpRules(state.activeRun);
  renderPlAndRuleMetrics(state.activeRun);
  renderHistory();
  populateCategoryFilter(state.activeRun);
  await Promise.all([loadRequests(), loadExclusions()]);
}

async function bootstrap() {
  const data = await api("/api/runs");
  state.runs = data.runs || [];
  if (!state.runs.length) {
    $("#kpiGrid").innerHTML = `<div class="card empty-state">No runs yet. Run <code>waf-lab run</code>, then click Import Results.</div>`;
    return;
  }
  const preferred = state.runs.find((r) => r.total_requests >= 50) || state.runs[0];
  state.activeRunId = preferred.run_id;
  renderRunSelectors();
  await selectRun(state.activeRunId);
  if (state.runs.length >= 2) await runDiff();
}

function wireEvents() {
  $$(".tab").forEach((b) =>
    b.addEventListener("click", () => {
      switchTab(b.dataset.tab);
      if (b.dataset.tab === "diff" && state.runs.length >= 2) runDiff();
    })
  );
  $("#runSelect").addEventListener("change", (e) => selectRun(e.target.value));
  $("#importBtn").addEventListener("click", async () => {
    const res = await api("/api/runs/import", { method: "POST" });
    toast(`Scanned ${res.scanned}: imported ${res.imported}, skipped ${res.skipped}`);
    await bootstrap();
  });
  $$("#outcomeChips .chip").forEach((c) =>
    c.addEventListener("click", () => {
      state.outcomeFilter = c.dataset.outcome;
      $$("#outcomeChips .chip").forEach((x) => x.classList.toggle("active", x === c));
      loadRequests();
    })
  );
  $("#categoryFilter").addEventListener("change", loadRequests);
  $("#ruleFilter").addEventListener("input", () => loadRequests());
  $("#searchFilter").addEventListener("input", () => loadRequests());
  $("#clearFiltersBtn").addEventListener("click", () => {
    state.outcomeFilter = "";
    $$("#outcomeChips .chip").forEach((x) => x.classList.toggle("active", x.dataset.outcome === ""));
    $("#categoryFilter").value = "";
    $("#ruleFilter").value = "";
    $("#searchFilter").value = "";
    loadRequests();
  });
  $("#compareBtn").addEventListener("click", runDiff);
  $("#closeDrawerBtn").addEventListener("click", closeDrawer);
  $("#drawerBackdrop").addEventListener("click", closeDrawer);
}

wireEvents();
bootstrap().catch((err) => toast(`Error: ${err.message}`));
