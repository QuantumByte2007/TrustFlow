// TrustFlow UI: plain JavaScript, no build step. Data comes from the /api endpoints only.
const $ = (sel, el = document) => el.querySelector(sel);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const api = (path, opts) => fetch(path, opts).then((r) => r.json());
const pct = (x) => `${Math.round(x * 100)}%`;
let cache = {};

async function load(key, path) {
  if (!cache[key]) cache[key] = await api(path);
  return cache[key];
}

// ---------- Overview (dashboard modelled on the RBVM dashboard: same Chart.js 4.4.4, sankey and Sortable) ----------
const TIER_COLORS = { Act: "#dc3545", Attend: "#fd7e14", Track: "#28a745" };
const TIER_ORDER = ["Act", "Attend", "Track"];
const TIER_POINT = { Act: "triangle", Attend: "rectRot", Track: "circle" };
const SLA_STATUS_COLORS = { ON_TRACK: "#2ecc71", DUE_SOON: "#f1c40f", VIOLATED: "#e05260" };
const EVIDENCE_COLORS = { validated: "#2b6cb0", static: "#6f8fb3", conditional: "#c3cfdc", refuted: "#343a40" };
const ORDER_KEY = "trustflow.dashboard.order";
const charts = {};
const GRIP = '<svg viewBox="0 0 10 16" width="9" height="14" aria-hidden="true"><g fill="currentColor"><circle cx="2" cy="2" r="1.5"/><circle cx="8" cy="2" r="1.5"/><circle cx="2" cy="8" r="1.5"/><circle cx="8" cy="8" r="1.5"/><circle cx="2" cy="14" r="1.5"/><circle cx="8" cy="14" r="1.5"/></g></svg>';

function hexToRgba(hex, alpha) {
  const r = parseInt(hex.slice(1, 3), 16), g = parseInt(hex.slice(3, 5), 16), b = parseInt(hex.slice(5, 7), 16);
  return `rgba(${r},${g},${b},${alpha})`;
}
function chart(id, config) {
  const existing = Chart.getChart(id);
  if (existing) existing.destroy();
  const el = document.getElementById(id);
  return el ? (charts[id] = new Chart(el, config)) : null;
}
function widget(id, title, body, wide = false) {
  return `<div class="dashboard-widget${wide ? " dashboard-widget-wide" : ""}" data-widget-id="${id}">
    <div class="dashboard-widget-head">${GRIP}<h4>${title}</h4></div><div class="dashboard-widget-body">${body}</div></div>`;
}
const fmtDays = (d) => (d < 1 ? `${(d * 24).toFixed(1)} h` : `${d.toFixed(1)} d`);

async function overview(main) {
  const [o, sla, hist, ch] = await Promise.all([load("overview", "/api/overview"), api("/api/sla?daysAhead=0"),
    load("history", "/api/history"), load("charts", "/api/charts")]);
  const t = o.tiers, share = o.exposureCeiling ? o.exposure / o.exposureCeiling : 0;
  const barColor = share < 0.25 ? "#28a745" : share < 0.5 ? "#ffc107" : share < 0.75 ? "#fd7e14" : "#dc3545";
  const notValidated = o.edges - (o.edgeStatus.validated || 0);
  const prev = o.previous;
  main.innerHTML = `
    <div class="page-header">
      <span class="page-eyebrow">Continuous exposure management</span>
      <h1>Overview</h1>
      <p class="page-subtitle">Snapshot <b>${esc(o.snapshot)}</b>: ${o.entries} entry points, ${o.jewels} crown jewels, ${o.edges} edges.
        Every number is computed from the graph and traces back to evidence.</p>
    </div>
    <div class="dashboard-hero">
      <div class="ers-card">
        <span class="ers-label">Exposure score</span>
        <span class="ers-value">${o.exposure.toFixed(2)}<span class="ers-max">/ ${o.exposureCeiling.toFixed(1)}</span></span>
        <div class="ers-bar"><div class="ers-bar-fill" style="width:${Math.min(100, share * 100).toFixed(1)}%;background:${barColor}"></div></div>
        <span class="ers-foot">${Math.round(share * 100)}% of the score if every reachable path were certain</span>
      </div>
      <div class="risk-class-strip">
        ${TIER_ORDER.map((k) => `<div class="risk-class-card tier-card-${k}"><span class="risk-class-count">${t[k]}</span>
          <span class="risk-class-name">${k} · ${o.sla.slaDays[k]}-day SLA</span></div>`).join("")}
        <div class="risk-class-card risk-class-black"><span class="risk-class-count">${prev ? (prev.newPaths ? "+" : "") + prev.newPaths : "–"}</span>
          <span class="risk-class-name">${prev ? "New since " + esc(prev.takenAt.slice(0, 16).replace("T", " ")) : "No earlier snapshot"}</span></div>
      </div>
    </div>
    <div class="stat-chip-row">
      <div class="stat-chip"><span class="stat-chip-value">${fmtDays(o.sla.meanAgeDays)}</span><span class="stat-chip-label">Mean age of open paths</span></div>
      <div class="stat-chip"><span class="stat-chip-value">${o.sla.counts.ON_TRACK}</span><span class="stat-chip-label">On track</span></div>
      <div class="stat-chip stat-chip-danger"><span class="stat-chip-value">${o.sla.counts.VIOLATED}</span><span class="stat-chip-label">SLA violated</span></div>
      <div class="stat-chip stat-chip-dark"><span class="stat-chip-value">${notValidated}/${o.edges}</span><span class="stat-chip-label">Edges not validated</span></div>
      <div class="stat-chip stat-chip-shadow"><span class="stat-chip-value">${o.minCut.nodes.length} · ${o.minCut.cost}d</span><span class="stat-chip-label">Cheapest cut (fixes · person-days)</span></div>
    </div>
    <p class="dashboard-dnd-hint">Drag a widget's header to rearrange the dashboard. The layout is remembered in this browser.</p>
    <div class="dashboard-grid" id="dashboard-grid">
      ${widget("slaChart", "SLA compliance: share of SLA used vs path likelihood", `
        <div class="sla-chart-panel">
          <div class="sla-toolbar">
            <div class="sla-chart-legend">
              <span><i style="background:${SLA_STATUS_COLORS.ON_TRACK}"></i> On track</span>
              <span><i style="background:${SLA_STATUS_COLORS.DUE_SOON}"></i> Due soon (≥ 75%)</span>
              <span><i style="background:${SLA_STATUS_COLORS.VIOLATED}"></i> Violated</span>
              <span><i class="sla-legend-dash"></i> SLA limit</span>
              <span class="sla-shapes">▲ Act &nbsp;◆ Attend &nbsp;● Track</span>
            </div>
            <div class="seg" id="sla-ahead" role="group" aria-label="Projection">
              ${[0, 7, 30, 90].map((d) => `<button data-days="${d}" class="${d ? "" : "on"}">${d ? "+" + d + " d" : "Today"}</button>`).join("")}
            </div>
          </div>
          <div class="chart-box" style="height:300px"><canvas id="slaChart"></canvas></div>
          <p class="sla-note" id="sla-note"></p>
        </div>`, true)}
      ${widget("ownerChart", "Paths per crown-jewel owner, by SLA tier", '<div class="chart-box" style="height:220px"><canvas id="ownerChart"></canvas></div>')}
      ${widget("evidenceChart", "Edges by evidence", '<div class="chart-box" style="height:220px"><canvas id="evidenceChart"></canvas></div>')}
      ${widget("sankeyChart", "Attack flow: entry point &rarr; busiest choke point &rarr; crown jewel", '<div class="chart-box" style="height:260px"><canvas id="sankeyChart"></canvas></div>', true)}
      ${widget("historyChart", "Paths by tier and exposure, per snapshot", '<div class="chart-box" style="height:250px"><canvas id="historyChart"></canvas></div>')}
      ${widget("projectionChart", "Projected exposure as ranked fixes land", '<div class="chart-box" style="height:250px"><canvas id="projectionChart"></canvas></div>')}
      ${widget("chokeCard", "Top choke point", `<div class="choke-body"><div class="choke-name">${esc(o.topChoke.name)}</div>
        <div class="choke-meta">On <b>${o.topChoke.pathsThrough}</b> paths · cuts <b>${o.topChoke.pairsCut}</b> entry-to-jewel pairs · effort <b>${esc(o.topChoke.effort)}</b></div>
        <p>${esc(o.topChoke.fix)}</p>
        <div class="choke-meta">Fix ranking stable under ±0.2 likelihood shift: <b class="${o.sensitivityStable ? "ok" : "warn"}">${o.sensitivityStable ? "yes" : "no, validate before trusting the order"}</b></div></div>`, true)}
    </div>`;

  Chart.defaults.font.family = "Inter, 'Segoe UI', system-ui, sans-serif";
  Chart.defaults.color = "#5a6b7d";
  Chart.defaults.maintainAspectRatio = false;
  Chart.defaults.responsive = true;
  renderSla(sla);
  renderOwners(ch.owners);
  renderEvidence(o.edgeStatus);
  renderSankey(ch.flows, ch.names);
  renderHistory(hist);
  renderProjection(o.projection);
  restoreOrder();
  document.querySelectorAll("#sla-ahead button").forEach((b) => b.addEventListener("click", async () => {
    document.querySelectorAll("#sla-ahead button").forEach((x) => x.classList.toggle("on", x === b));
    renderSla(await api(`/api/sla?daysAhead=${b.dataset.days}`));
  }));
}

// Horizontal bands behind the points: on track (< 75%), due soon (75-100%), violated (> 100%).
const slaBandsPlugin = {
  id: "slaBands",
  beforeDatasetsDraw(c) {
    const y = c.scales.y, area = c.chartArea, ctx = c.ctx;
    const bands = [[0, 75, SLA_STATUS_COLORS.ON_TRACK, "ON TRACK"], [75, 100, SLA_STATUS_COLORS.DUE_SOON, "DUE SOON"],
      [100, y.max, SLA_STATUS_COLORS.VIOLATED, "VIOLATED"]];
    ctx.save();
    for (const [lo, hi, color, label] of bands) {
      const top = y.getPixelForValue(Math.min(hi, y.max)), bottom = y.getPixelForValue(lo);
      ctx.fillStyle = hexToRgba(color, 0.12);
      ctx.fillRect(area.left, top, area.right - area.left, bottom - top);
      if (bottom - top > 18) {
        ctx.fillStyle = "rgba(232,235,239,0.8)"; ctx.font = "11px Inter, sans-serif"; ctx.textAlign = "right"; ctx.textBaseline = "top";
        ctx.fillText(label, area.right - 6, top + 5);
      }
    }
    ctx.restore();
  },
};

function renderSla(s) {
  const pts = s.points;
  const maxPct = Math.max(0, ...pts.map((p) => (100 * p.ageDays) / p.slaDays));
  const yMax = Math.min(400, Math.max(130, Math.ceil((maxPct * 1.1) / 10) * 10));
  const note = document.getElementById("sla-note");
  if (note) note.textContent = s.daysAhead
    ? `Projection: the same paths ${s.daysAhead} days after the snapshot, if nothing is fixed. ${s.counts.VIOLATED} of ${pts.length} would be past their SLA.`
    : `As of the snapshot (${s.asOf.slice(0, 16).replace("T", " ")} UTC). Age runs from the moment the path's newest edge was first seen.`;
  chart("slaChart", {
    type: "scatter",
    data: { datasets: [
      { type: "line", label: "SLA limit", data: [{ x: 0, y: 100 }, { x: 1, y: 100 }], borderColor: "#e8ebef", borderWidth: 2,
        borderDash: [6, 4], pointRadius: 0, fill: false },
      { label: "Paths", data: pts.map((p) => { const pct = (100 * p.ageDays) / p.slaDays;
          return { x: p.likelihood, y: Math.min(pct, yMax * 0.97), pct, ...p }; }),
        pointBackgroundColor: (c) => SLA_STATUS_COLORS[(c.raw || {}).status] || SLA_STATUS_COLORS.ON_TRACK,
        pointStyle: (c) => TIER_POINT[(c.raw || {}).tier] || "circle",
        pointBorderColor: "rgba(0,0,0,0.35)", pointRadius: 7, pointHoverRadius: 9, showLine: false },
    ] },
    plugins: [slaBandsPlugin],
    options: {
      animation: false,
      scales: {
        x: { type: "linear", min: 0, max: 1, title: { display: true, text: "Path likelihood →", color: "#c3cad3" },
          ticks: { color: "#8b96a5" }, grid: { color: "rgba(255,255,255,0.06)" } },
        y: { min: 0, max: yMax, title: { display: true, text: "Share of SLA used (%) ↑", color: "#c3cad3" },
          ticks: { color: "#8b96a5", callback: (v) => v + "%" }, grid: { color: "rgba(255,255,255,0.06)" } },
      },
      plugins: { legend: { display: false }, tooltip: { callbacks: { label: (c) => {
        const r = c.raw || {};
        if (r.path === undefined) return "SLA limit";
        return [r.labels.length ? "Path " + r.labels.join(", ") : r.path, r.path.length > 60 ? r.path.slice(0, 60) + "…" : "",
          `${r.tier} (${r.slaDays}-day SLA) · likelihood ${r.likelihood.toFixed(2)}`,
          `age ${fmtDays(r.ageDays)} · ${Math.round(r.pct)}% of SLA · ${r.status.replace("_", " ").toLowerCase()}`].filter(Boolean);
      } } } },
    },
  });
}

function renderOwners(owners) {
  const names = Object.keys(owners);
  chart("ownerChart", {
    type: "bar",
    data: { labels: names, datasets: TIER_ORDER.map((k) => ({ label: k, backgroundColor: TIER_COLORS[k], data: names.map((n) => owners[n][k]) })) },
    options: { indexAxis: "y", scales: { x: { stacked: true, ticks: { precision: 0 } }, y: { stacked: true } } },
  });
}

function renderEvidence(counts) {
  const keys = ["validated", "static", "conditional", "refuted"];
  chart("evidenceChart", {
    type: "doughnut",
    data: { labels: keys.map((k) => `${k} (${counts[k] || 0})`), datasets: [{ data: keys.map((k) => counts[k] || 0), backgroundColor: keys.map((k) => EVIDENCE_COLORS[k]) }] },
    options: { plugins: { legend: { position: "right" } } },
  });
}

function renderSankey(flows, names) {
  if (!Chart.registry.controllers.get("sankey")) return;
  // first-hop links take the worst tier of the paths they feed
  const rank = (t) => TIER_ORDER.length - TIER_ORDER.indexOf(t);
  const worstFrom = {};
  for (const f of flows) if (f.tier && (!worstFrom[f.from] || rank(f.tier) > rank(worstFrom[f.from]))) worstFrom[f.from] = f.tier;
  const color = (c) => { const d = c && c.dataset && c.dataset.data && c.dataset.data[c.dataIndex];
    return d ? TIER_COLORS[d.tier || worstFrom[d.to]] || "#6c757d" : "#6c757d"; };
  chart("sankeyChart", {
    type: "sankey",
    data: { datasets: [{ label: "Paths", data: flows.map((f) => ({ ...f })), colorFrom: color, colorTo: color, colorMode: "to",
      labels: Object.fromEntries(Object.keys(names).map((k) => [k, k])), size: "max" }] },
    options: { animation: false, plugins: { tooltip: { callbacks: { label: (c) => { const d = c.raw; return `${names[d.from]} → ${names[d.to]}: ${d.flow} path${d.flow > 1 ? "s" : ""}`; } } } } },
  });
}

function renderHistory(hist) {
  const labels = hist.map((h) => h.takenAt.slice(0, 16).replace("T", " "));
  chart("historyChart", {
    type: "line",
    data: { labels, datasets: [
      ...TIER_ORDER.map((k, i) => ({ label: k, data: hist.map((h) => h[k]), backgroundColor: hexToRgba(TIER_COLORS[k], 0.45), borderColor: TIER_COLORS[k], fill: i ? "-1" : "origin", tension: 0.2, yAxisID: "y", stack: "tiers" })),
      { label: "Exposure", data: hist.map((h) => h.exposure), borderColor: "#1b2430", borderDash: [5, 4], backgroundColor: "#1b2430", fill: false, yAxisID: "y1" },
    ] },
    options: { scales: { y: { stacked: true, min: 0, title: { display: true, text: "Paths" }, ticks: { precision: 0 } },
      y1: { position: "right", grid: { drawOnChartArea: false }, title: { display: true, text: "Exposure" } } } },
  });
}

function renderProjection(points) {
  chart("projectionChart", {
    type: "line",
    data: { labels: points.map((p) => (p.effort ? `${p.step} [${p.effort}]` : p.step)),
      datasets: [{ label: "Exposure", data: points.map((p) => p.exposure), stepped: true, borderColor: "#2b6cb0", backgroundColor: "rgba(43,108,176,0.12)", fill: true, pointRadius: 4 }] },
    options: { plugins: { legend: { display: false } }, scales: { y: { min: 0, title: { display: true, text: "Exposure" } }, x: { ticks: { maxRotation: 45, minRotation: 35, font: { size: 10.5 } } } } },
  });
}

function restoreOrder() {
  const grid = document.getElementById("dashboard-grid");
  if (!grid) return;
  try {
    const saved = JSON.parse(localStorage.getItem(ORDER_KEY) || "[]");
    saved.forEach((id) => { const el = grid.querySelector(`[data-widget-id="${id}"]`); if (el) grid.appendChild(el); });
  } catch (_) { /* storage unavailable: keep the default order */ }
  if (window.Sortable) Sortable.create(grid, { handle: ".dashboard-widget-head", animation: 150, ghostClass: "dashboard-widget-ghost",
    onEnd: () => { try { localStorage.setItem(ORDER_KEY, JSON.stringify([...grid.children].map((w) => w.dataset.widgetId))); } catch (_) {} } });
}

// ---------- Attack paths ----------
async function paths(main) {
  const [ps, gr] = await Promise.all([load("paths", "/api/paths"), load("graph", "/api/graph")]);
  main.innerHTML = `
    <h1>Attack paths</h1>
    <p class="lead">${ps.length} paths from an entry point to a crown jewel, most likely first. Select one to trace it; the table under the graph gives the evidence for every hop.</p>
    <div id="cy"></div>
    <div class="legend"><span><span class="dot" style="background:#64748b"></span>entry point</span><span><span class="dot" style="background:#7c3aed"></span>pivot</span><span><span class="dot" style="background:#dc2626"></span>crown jewel</span><span><span class="dot" style="background:#fff;border:3px solid #f59e0b"></span>choke point</span><span>dashed edge = conditional</span></div>
    <div class="pathlist">${ps.map((p, i) => `
      <div class="pathitem" data-i="${i}">
        <div class="row"><span><span class="tier ${p.tier}">${p.tier}</span> <b>${esc(p.labels.join(", ") || "path")}</b></span><span class="mono">p = ${p.likelihood.toFixed(3)}</span></div>
        <div class="route">${esc(p.names[0])} → … → ${esc(p.names[p.names.length - 1])} · ${p.nodes.length - 1} hops</div>
      </div>`).join("")}</div>
    <h2 id="hop-title"></h2>
    <div id="hops"></div>`;
  const cy = drawGraph(gr);
  const select = (i) => {
    document.querySelectorAll(".pathitem").forEach((el) => el.classList.toggle("sel", +el.dataset.i === i));
    const p = ps[i];
    cy.elements().addClass("faded").removeClass("on");
    p.nodes.forEach((n, k) => {
      cy.getElementById(n).removeClass("faded").addClass("on");
      if (k) cy.edges(`[source = "${p.nodes[k - 1]}"][target = "${n}"]`).removeClass("faded").addClass("on");
    });
    $("#hop-title").textContent = `Path ${p.labels.join(", ")}: hop by hop`;
    $("#hops").innerHTML = `<table><tr><th>#</th><th>From → to</th><th>Edge</th><th>Status</th><th>p</th><th>ATT&amp;CK</th><th>Evidence</th></tr>${p.hops.map((h, k) => `
      <tr><td>${k + 1}</td><td>${esc(h.from)} → ${esc(h.to)}</td><td class="mono">${esc(h.kind)}</td><td>${esc(h.status)}${h.precondition ? `<div class="muted">needs: ${esc(h.precondition)}</div>` : ""}</td><td class="mono">${h.p}</td><td class="mono">${esc(h.attack.join(", "))}</td><td class="mono">${h.evidence.map(esc).join("<br>")}</td></tr>`).join("")}</table>`;
  };
  document.querySelectorAll(".pathitem").forEach((el) => el.addEventListener("click", () => select(+el.dataset.i)));
  const start = ps.findIndex((p) => p.labels.includes("B"));
  select(start >= 0 ? start : 0);
}

// Left-to-right layout: column = longest distance from an entry point, crown jewels in the last column.
function layout(gr) {
  const depth = Object.fromEntries(gr.nodes.map((n) => [n.id, 0]));
  for (let i = 0; i < gr.nodes.length; i++) {
    for (const e of gr.edges) depth[e.target] = Math.max(depth[e.target], depth[e.source] + 1);
  }
  const last = Math.max(...Object.values(depth));
  gr.nodes.forEach((n) => { if (n.role === "jewel") depth[n.id] = last; if (n.role === "entry") depth[n.id] = 0; });
  const cols = {};
  gr.nodes.forEach((n) => (cols[depth[n.id]] = cols[depth[n.id]] || []).push(n.id));
  const pos = {};
  const tallest = Math.max(...Object.values(cols).map((c) => c.length));
  Object.entries(cols).forEach(([d, ids]) => {
    const off = ((tallest - ids.length) * 78) / 2;
    ids.forEach((id, i) => (pos[id] = { x: +d * 165, y: off + i * 74 }));
  });
  return pos;
}

function drawGraph(gr) {
  const color = { entry: "#64748b", pivot: "#7c3aed", jewel: "#dc2626" };
  const pos = layout(gr);
  return cytoscape({
    container: $("#cy"),
    elements: [
      ...gr.nodes.map((n) => ({ data: { id: n.id, label: n.label.length > 34 ? n.label.slice(0, 32) + "…" : n.label, role: n.role, choke: n.choke } })),
      ...gr.edges.map((e) => ({ data: { id: e.id, source: e.source, target: e.target, label: e.kind, status: e.status } })),
    ],
    layout: { name: "preset", positions: (n) => pos[n.id()], padding: 24 },
    style: [
      { selector: "node", style: { "background-color": (n) => color[n.data("role")], width: 26, height: 26, label: "data(label)", "font-size": 11, color: "#1d2330", "text-wrap": "wrap", "text-max-width": 120, "text-valign": "bottom", "text-margin-y": 4 } },
      { selector: "node[?choke]", style: { "border-width": 4, "border-color": "#f59e0b" } },
      { selector: "edge", style: { width: 1.4, "line-color": "#b8bfcc", "target-arrow-color": "#b8bfcc", "target-arrow-shape": "triangle", "curve-style": "bezier", "arrow-scale": 0.8 } },
      { selector: "edge[status = 'conditional']", style: { "line-style": "dashed" } },
      { selector: ".faded", style: { opacity: 0.18 } },
      { selector: "edge.on", style: { width: 3, "line-color": "#dc2626", "target-arrow-color": "#dc2626", label: "data(label)", "font-size": 9, "text-background-color": "#fff", "text-background-opacity": 1, "text-background-padding": 2 } },
    ],
    userZoomingEnabled: true, wheelSensitivity: 0.2,
  });
}

// ---------- Remediation ----------
async function remediation(main) {
  const f = await load("fixes", "/api/fixes");
  const s = f.sensitivity;
  main.innerHTML = `
    <h1>Remediation</h1>
    <p class="lead">Fixes ranked by exposure removed per person-day, the cheapest set that cuts every path, and whether the order holds when the likelihood assumptions move.</p>
    <h2>Cheapest set of fixes that disconnects every crown jewel (${f.minCut.cost} person-days)</h2>
    <table><tr><th>Pivot removed</th><th>Effort</th><th>Fix</th></tr>${f.minCut.fixes.map((x) => `<tr><td><b>${esc(x.node)}</b></td><td>${esc(x.effort)}</td><td>${esc(x.fix)}</td></tr>`).join("")}</table>
    <h2>Fix ranking</h2>
    <table><tr><th>#</th><th>Pivot</th><th>Effort</th><th>Exposure removed</th><th>Per person-day</th><th>Fix</th></tr>${f.ranking.map((r, i) => `
      <tr><td>${i + 1}</td><td><b>${esc(r.node)}</b><div class="muted">${esc(r.name)}</div></td><td>${esc(r.effort)}</td><td>${pct(r.share)}</td><td class="mono">${r.deltaPerDay.toFixed(2)}</td><td>${esc(r.fix)}</td></tr>`).join("")}</table>
    <h2>Sensitivity: top ${s.top} with every likelihood shifted by ±${s.delta}</h2>
    <div class="card">${s.stable ? "The ranking is stable." : "<b>The ranking changes.</b> Validate the top candidates before committing to an order."}
      <table style="margin-top:10px"><tr><th>Shift</th><th>Top ${s.top}</th></tr>${Object.entries(s.rankings).map(([k, v]) => `<tr><td class="mono">${k}</td><td>${v.map(esc).join(" · ")}</td></tr>`).join("")}</table></div>`;
}

// ---------- Connections ----------
async function connections(main) {
  const cs = await load("connections", "/api/connections");
  const scopeLine = (sc) => Object.entries(sc).filter(([, v]) => v && v.length).map(([k, v]) => `<dt>${esc(k)}</dt><dd class="mono">${v.map(esc).join(", ")}</dd>`).join("");
  main.innerHTML = `
    <h1>Connections</h1>
    <p class="lead">Every target TrustFlow may read or test, how it authenticates (federated identity, no stored keys) and the scope it is limited to. The policy check below runs before every collector call and every validation step.</p>
    <div class="conns">${cs.map((c) => `
      <div class="card">
        <div class="row" style="display:flex;justify-content:space-between"><b>${esc(c.name)}</b></div>
        <div style="margin-top:8px"><span class="badge">${esc(c.type)}</span><span class="badge ${c.mode === "validation" ? "val" : "ro"}">${esc(c.mode)}</span>${c.sandbox ? '<span class="badge">sandbox</span>' : ""}</div>
        <dl><dt>Auth</dt><dd>${esc(c.authDescription)}</dd><dt>Owner</dt><dd>${esc(c.owner)}</dd>${c.approvedBy ? `<dt>Approved by</dt><dd>${esc(c.approvedBy)}</dd>` : ""}${c.expiresAt ? `<dt>Expires</dt><dd>${esc(c.expiresAt.slice(0, 10))}</dd>` : ""}${scopeLine(c.scope)}</dl>
      </div>`).join("")}</div>
    <h2>Check an action against the scope</h2>
    <div class="card">
      <form class="check" id="check">
        <label>Connection<select name="connectionId">${cs.map((c) => `<option>${esc(c.id)}</option>`).join("")}</select></label>
        <label>Operation<select name="operation"><option>validate</option><option>collect</option></select></label>
        <label>Namespace<input name="namespace" value="kube-system"></label>
        <label>Technique<input name="technique" value="k8s.privilege-escalation.privileged-pod"></label>
        <label>Cluster<input name="cluster" placeholder="optional"></label>
        <label>IP<input name="ip" placeholder="optional"></label>
        <label>Live step?<select name="dryRun"><option value="true">no, dry run</option><option value="false">yes, live</option></select></label>
        <button type="submit">Check</button>
      </form>
      <div id="decision"></div>
    </div>`;
  $("#check").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const fd = Object.fromEntries(new FormData(ev.target));
    const body = { connectionId: fd.connectionId, operation: fd.operation, dryRun: fd.dryRun === "true" };
    for (const k of ["namespace", "technique", "cluster", "ip"]) if (fd[k]) body[k] = fd[k];
    if (body.operation === "collect") delete body.technique;
    const d = await api("/api/scope/check", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    $("#decision").innerHTML = `<div class="decision ${d.allow ? "allow" : "deny"}">${d.allow ? "ALLOW" : "DENY"}<ul>${(d.reasons || [JSON.stringify(d)]).map((r) => `<li>${esc(r)}</li>`).join("")}</ul></div>`;
  });
}

// ---------- router ----------
// ---------- Validation ----------
const ROLE_LABEL = { governance: "Governance", approver: "Approver", analyst: "Analyst", validator: "Validator", "remediation-owner": "Remediation owner", admin: "Admin" };

async function validation(main) {
  const avail = await load("validation", "/api/validation");
  if (!avail.enabled) {
    main.innerHTML = `<div class="page-header"><h1>Validation</h1></div><div class="card">This graph has no <code>playbook.yaml</code> and <code>team.yaml</code> next to it, so validation is off. The bundled <code>fixtures/safeops</code> project has both.</div>`;
    return;
  }
  const [actors, pb] = await Promise.all([load("actors", "/api/actors"), load("playbook", "/api/playbook")]);
  const validators = actors.filter((m) => m.roles.includes("validator")).map((m) => m.id);
  const conns = await load("connections", "/api/connections");
  main.innerHTML = `
    <div class="page-header"><span class="page-eyebrow">Technical operators</span><h1>Validation</h1>
      <p class="page-subtitle">Pick who runs and which path to prove. Live checks need an approval from someone holding the approver role, and never the operator (four-eyes). Agents run read-only on their own but cannot approve.</p></div>
    <div class="val-controls card">
      <label>Operator <select id="val-op">${validators.map((v) => `<option>${esc(v)}</option>`).join("")}</select></label>
      <label>Connection <select id="val-conn">${conns.map((c) => `<option>${esc(c.id)}</option>`).join("")}</select></label>
      <label>Path <select id="val-path"><option value="">— all —</option>${[...new Set(pb.checks.flatMap((c) => c.paths))].sort().map((p) => `<option>${esc(p)}</option>`).join("")}</select></label>
      <label class="val-live"><input type="checkbox" id="val-live"> plan live checks</label>
    </div>
    <div id="val-plan"></div>
    <h2>Team</h2>
    <table><thead><tr><th>Member</th><th>Kind</th><th>Roles</th><th>Owns</th></tr></thead><tbody>
      ${actors.map((m) => `<tr><td><b>${esc(m.id)}</b> — ${esc(m.name)}</td><td>${esc(m.kind)}</td>
        <td>${m.roles.map((r) => `<span class="tag">${esc(ROLE_LABEL[r] || r)}</span>`).join(" ")}</td><td>${(m.owns || []).map(esc).join(", ")}</td></tr>`).join("")}
    </tbody></table>
    <h2>Playbook — which check proves which path</h2>
    <table><thead><tr><th>Check</th><th>Mode</th><th>Edges</th><th>Paths</th></tr></thead><tbody>
      ${pb.checks.map((c) => `<tr><td><b>${esc(c.id)}</b> ${esc(c.title)}</td><td><span class="tag ${c.mode === "live" ? "tag-live" : ""}">${esc(c.mode)}</span></td>
        <td>${c.edges.map(esc).join(", ")}</td><td>${c.paths.map((p) => `<span class="tag">${esc(p)}</span>`).join(" ")}</td></tr>`).join("")}
    </tbody></table>`;
  async function refreshPlan() {
    const op = $("#val-op").value, conn = $("#val-conn").value, path = $("#val-path").value, live = $("#val-live").checked;
    const q = `operator=${encodeURIComponent(op)}&connection=${encodeURIComponent(conn)}&live=${live}` + (path ? `&path=${encodeURIComponent(path)}` : "");
    const pl = await api(`/api/validation/plan?${q}`);
    const runnable = pl.checks.filter((c) => c.allowed).length;
    $("#val-plan").innerHTML = `<div class="card"><b>${runnable} of ${pl.checks.length}</b> checks runnable as ${esc(pl.operator)} (${esc(pl.operatorKind)})${pl.live ? ", live" : ", read-only"}.
      <table><thead><tr><th></th><th>Check</th><th>Edges</th><th>Why not</th></tr></thead><tbody>
      ${pl.checks.map((c) => `<tr><td>${c.allowed ? '<span class="tier Track">run</span>' : '<span class="tier Act">skip</span>'}</td>
        <td><b>${esc(c.id)}</b> ${esc(c.title)}${c.needsApproval ? ' <span class="tag tag-live">needs approval</span>' : ""}</td>
        <td>${c.edges.map(esc).join(", ")}</td><td class="muted">${c.denies.map(esc).join("; ")}</td></tr>`).join("")}
      </tbody></table>
      <p class="muted">To run: <code>trustflow validate run --project &lt;dir&gt; --operator ${esc(pl.operator)} --connection ${esc($("#val-conn").value)}${path ? " --path " + esc(path) : ""}${pl.live ? " --live --approved-by &lt;approver&gt;" : ""} --demo</code></p></div>`;
  }
  ["val-op", "val-conn", "val-path", "val-live"].forEach((id) => $("#" + id).addEventListener("change", refreshPlan));
  refreshPlan();
}

async function findings(main) {
  const data = await load("findings", "/api/findings");
  if (!data.latest) {
    main.innerHTML = `<div class="page-header"><h1>Findings</h1></div><div class="card">No validation run yet. Run <code>trustflow validate run … --demo</code> (writes to <code>&lt;project&gt;/runs/</code>), then reload.</div>`;
    return;
  }
  const { findings: fs, run } = data.latest;
  const badge = { proven: "act", "partially-proven": "attend", unproven: "track", refuted: "track" };
  main.innerHTML = `
    <div class="page-header"><span class="page-eyebrow">Run ${esc(run.id)}</span><h1>Findings</h1>
      <p class="page-subtitle">Operator <b>${esc(run.operator)}</b> (${esc(run.operatorKind)})${run.approvedBy ? `, approved by <b>${esc(run.approvedBy)}</b>` : ""}, ${run.live ? "live" : "read-only"}. Evidence holds names, lengths and hashes only — no secret values.</p></div>
    ${fs.map((f) => `<div class="card finding">
      <div class="finding-head"><span class="pill ${badge[f.status]}">${esc(f.status)}</span> <b>${esc(f.title)}</b></div>
      <div class="muted">Crown jewel ${esc(f.jewel)} (${esc(f.jewel_value)}) · owner <b>${esc(f.owner)}</b> · ${esc(f.tier)} · likelihood ${f.likelihood}</div>
      ${f.recommended_fix ? `<div class="finding-fix">Fix: ${esc(f.recommended_fix)}</div>` : ""}
      <table><thead><tr><th>Hop</th><th>Edge</th><th>Status</th><th>Proven this run</th></tr></thead><tbody>
      ${f.hops.map((h) => `<tr><td>${esc(h.from)} → ${esc(h.to)}</td><td>${esc(h.edge)}</td><td>${esc(h.status)}</td><td>${h.proven ? "✓" : ""}</td></tr>`).join("")}
      </tbody></table></div>`).join("")}`;
}

const pages = { overview, paths, remediation, connections, validation, findings, sessions: (m) => sessionsPage(m) };
async function route() {
  const page = (location.hash || "#overview").slice(1);
  document.querySelectorAll(".side a").forEach((a) => a.classList.toggle("active", a.dataset.page === page));
  await (pages[page] || overview)($("#main"));
}
(async () => {
  const o = await load("overview", "/api/overview");
  $("#snap-name").textContent = `Snapshot ${o.snapshot}`;
  const pill = $("#status-pill");
  const worst = o.tiers.Act ? "act" : o.tiers.Attend ? "attend" : "track";
  pill.className = `pill ${worst}`;
  pill.textContent = o.tiers.Act ? `${o.tiers.Act} path to act on` : o.tiers.Attend ? "Attention needed" : "Healthy";
  window.addEventListener("hashchange", route);
  route();
})();
