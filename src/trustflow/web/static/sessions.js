"use strict";
// Sessions page (ADR 0006): log in, request and approve campaigns, start a sandbox session, watch it in a web
// terminal, Stop. Uses $ and esc from app.js. xterm.js is vendored (static/vendor), no CDN.

const SESSION_STATE = {
  provisioning: "Attend", ready: "Track", stopping: "Attend", cleaning_up: "Attend",
  closed: "", failed: "Act", needs_attention: "Act",
};
let sessionsTimer = null;
let openTerm = null;   // { ws, term, id }
let shownData = "";    // what the tables show now: redraw only when it changes, so a click never hits a replaced button

async function call(method, path, body) {
  const r = await fetch(path, {
    method, credentials: "same-origin",
    headers: { "Content-Type": "application/json", "X-TrustFlow": "1" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  let data = null;
  try { data = await r.json(); } catch (e) { /* empty body */ }
  return { ok: r.ok, status: r.status, data };
}

function problem(res) {
  const d = res.data && res.data.detail;
  if (d && d.refused) return "Refused: " + d.refused.join("; ");
  if (typeof d === "string") return d;
  if (Array.isArray(d)) return d.map((x) => x.msg).join("; ");
  return `HTTP ${res.status}`;
}

function flash(msg, bad = true) {
  const el = $("#ses-flash");
  if (!el) return;
  el.className = "card " + (bad ? "flash-bad" : "flash-ok");
  el.textContent = msg;
  el.hidden = false;
}

async function sessionsPage(main) {
  clearInterval(sessionsTimer);
  const me = await call("GET", "/api/me");
  if (me.status === 404) {
    main.innerHTML = `<div class="page-header"><span class="page-eyebrow">Technical operators</span><h1>Sessions</h1></div>
      <div class="card">Validation sessions are off on this server. Start it with
      <code>--team --users --state --key --sandbox</code> (see <code>lab/sandbox/README.md</code>).</div>`;
    return;
  }
  if (!me.ok) return loginForm(main);
  const user = me.data;
  const isValidator = user.roles.includes("validator"), isApprover = user.roles.includes("approver");
  main.innerHTML = `
    <div class="page-header"><span class="page-eyebrow">Technical operators</span><h1>Sessions</h1>
      <p class="page-subtitle">A validator requests a campaign; a different, human approver approves it; a session runs it in a
      disposable sandbox. Manual: you type console commands (<code>launch T1611 --live</code>). Agentic: the agent works,
      you watch and can Stop at any time.</p>
      <div class="whoami">Logged in as <b>${esc(user.name)}</b> (${user.roles.map(esc).join(", ")})
        <button class="btn-link" id="ses-logout">Log out</button></div></div>
    <div id="ses-flash" hidden></div>
    <div id="ses-term" hidden></div>
    <h2>Sessions</h2><div id="ses-sessions"></div>
    <h2>Campaigns</h2><div id="ses-campaigns"></div>
    ${isValidator ? `<h2>Request a campaign</h2><div id="ses-request" class="card"></div>` : ""}`;
  $("#ses-logout").onclick = async () => { await call("POST", "/api/logout"); closeTerminal(); route(); };
  if (isValidator) await requestForm(user);
  await refresh(user, isValidator, isApprover);
  sessionsTimer = setInterval(() => {
    if (location.hash !== "#sessions") return clearInterval(sessionsTimer);
    refresh(user, isValidator, isApprover);
  }, 3000);
}

function loginForm(main) {
  main.innerHTML = `<div class="page-header"><h1>Sessions</h1><p class="page-subtitle">Log in with your team.yaml member id.</p></div>
    <form class="card login" id="ses-login">
      <label>Member <input name="member" autocomplete="username" required></label>
      <label>Password <input name="password" type="password" autocomplete="current-password" required></label>
      <button type="submit">Log in</button><span id="ses-login-err" class="muted"></span></form>`;
  $("#ses-login").onsubmit = async (ev) => {
    ev.preventDefault();
    const f = new FormData(ev.target);
    const r = await call("POST", "/api/login", { member: f.get("member"), password: f.get("password") });
    if (r.ok) sessionsPage(main); else $("#ses-login-err").textContent = problem(r);
  };
}

async function requestForm(user) {
  const conns = (await call("GET", "/api/connections")).data.filter((c) => c.mode === "validation" && c.sandbox);
  const box = $("#ses-request");
  if (!conns.length) { box.textContent = "No sandbox connection in validation mode."; return; }
  box.innerHTML = `<form id="ses-req" class="req-grid">
      <label class="wide">Title <input name="title" required minlength="3" placeholder="Prove escape to host from any pod"></label>
      <label>Connection <select name="connection">${conns.map((c) => `<option>${esc(c.id)}</option>`).join("")}</select></label>
      <label>Mode <select name="mode"><option value="manual">manual (I type)</option><option value="agentic">agentic (the agent works)</option></select></label>
      <label>Valid for <select name="ttl"><option value="4">4 hours</option><option value="24" selected>1 day</option><option value="72">3 days</option></select></label>
      <label class="check"><input type="checkbox" name="live" checked> live: may change the sandbox cluster</label>
      <label class="wide">Paths it sets out to prove <input name="paths" placeholder="labels, comma separated (optional)"></label>
      <fieldset class="wide"><legend>Techniques</legend><div id="ses-techs"></div></fieldset>
      <div class="wide"><button type="submit">Request approval</button></div></form>`;
  const showTechs = () => {
    const c = conns.find((x) => x.id === $("#ses-req").connection.value);
    $("#ses-techs").innerHTML = c.scope.techniques.map((t) =>
      `<label class="tech"><input type="checkbox" name="tech" value="${esc(t)}"> <code>${esc(t)}</code></label>`).join("");
  };
  $("#ses-req").connection.onchange = showTechs;
  showTechs();
  $("#ses-req").onsubmit = async (ev) => {
    ev.preventDefault();
    const f = ev.target;
    const body = {
      title: f.title.value, connectionId: f.connection.value, mode: f.mode.value, live: f.live.checked,
      ttlHours: Number(f.ttl.value),
      techniques: [...f.querySelectorAll("input[name=tech]:checked")].map((x) => x.value),
      paths: f.paths.value.split(",").map((s) => s.trim()).filter(Boolean),
    };
    const r = await call("POST", "/api/campaigns", body);
    if (r.ok) { flash(`Campaign ${r.data.id} requested: an approver must approve it.`, false); f.reset(); showTechs(); }
    else flash(problem(r));
    refresh(user, true, user.roles.includes("approver"));
  };
}

async function refresh(user, isValidator, isApprover) {
  const [camps, sess] = await Promise.all([call("GET", "/api/campaigns"), call("GET", "/api/sessions")]);
  if (!camps.ok || !sess.ok) return;
  const key = JSON.stringify([camps.data, sess.data, user.member]);
  if (key === shownData && $("#ses-campaigns").innerHTML) return;
  shownData = key;
  const running = new Set(sess.data.filter((s) => ["provisioning", "ready"].includes(s.state)).map((s) => s.campaignId));
  $("#ses-campaigns").innerHTML = camps.data.length ? `<table><thead><tr><th>Campaign</th><th>Scope</th><th>Requested</th><th>Status</th><th></th></tr></thead><tbody>
    ${camps.data.map((c) => `<tr><td><b>${esc(c.title)}</b><div class="muted">${esc(c.id)} · expires ${new Date(c.expiresAt).toLocaleString()}</div></td>
      <td>${esc(c.connectionId)} · ${esc(c.mode)} · ${c.live ? '<span class="tag tag-live">live</span>' : "read-only"}
        <div>${c.techniques.map((t) => `<code class="small">${esc(t)}</code>`).join(" ")}</div></td>
      <td>${esc(c.requestedBy)}</td>
      <td>${campaignStatus(c)}</td>
      <td class="actions">${campaignActions(c, user, isValidator, isApprover, running)}</td></tr>`).join("")}
    </tbody></table>` : `<div class="card muted">No campaign yet.</div>`;
  $("#ses-sessions").innerHTML = sess.data.length ? `<table><thead><tr><th>Session</th><th>Campaign</th><th>Mode</th><th>Operator</th><th>State</th><th></th></tr></thead><tbody>
    ${sess.data.map((s) => `<tr><td><code>${esc(s.id)}</code><div class="muted">${new Date(s.history[0].at).toLocaleString()}</div></td>
      <td>${esc(s.campaignId)}</td><td>${esc(s.mode)}</td><td>${esc(s.operator)}</td>
      <td><span class="tier ${SESSION_STATE[s.state] || ""}">${esc(s.state.replace("_", " "))}</span>
        ${s.leftovers.length ? `<div class="bad">left in the cluster: ${s.leftovers.map(esc).join(", ")}</div>` : ""}
        ${s.error ? `<div class="muted">${esc(s.error)}</div>` : ""}</td>
      <td class="actions">${s.state === "ready" ? `<button data-open="${esc(s.id)}">Open terminal</button>
        <button class="danger" data-stop="${esc(s.id)}">Stop</button>` : ""}</td></tr>`).join("")}
    </tbody></table>` : `<div class="card muted">No session yet.</div>`;
  bindActions(user, isValidator, isApprover);
}

function campaignStatus(c) {
  if (c.status === "approved") {
    const bad = c.approvalProblems.length ? `<div class="bad">${c.approvalProblems.map(esc).join("; ")}</div>` : "";
    return `<span class="tier Track">approved</span><div class="muted">by ${esc(c.approval.approver)}</div>${bad}`;
  }
  if (c.status === "rejected") return `<span class="tier Act">rejected</span><div class="muted">${esc(c.rejection.by)}: ${esc(c.rejection.reason)}</div>`;
  return `<span class="tier Attend">waiting for approval</span>`;
}

function campaignActions(c, user, isValidator, isApprover, running) {
  if (c.status === "requested" && isApprover && c.requestedBy !== user.member)
    return `<button data-approve="${esc(c.id)}">Approve</button> <button class="danger" data-reject="${esc(c.id)}">Reject</button>`;
  if (c.status === "approved" && isValidator && !running.has(c.id) && !c.approvalProblems.length)
    return `<button data-start="${esc(c.id)}">Start session</button>`;
  return "";
}

function bindActions(user, isValidator, isApprover) {
  const again = () => refresh(user, isValidator, isApprover);
  document.querySelectorAll("[data-approve]").forEach((b) => b.onclick = async () => {
    const r = await call("POST", `/api/campaigns/${b.dataset.approve}/approve`);
    r.ok ? flash(`Approved ${b.dataset.approve}. The approval is signed and bound to this exact campaign.`, false) : flash(problem(r));
    again();
  });
  document.querySelectorAll("[data-reject]").forEach((b) => b.onclick = async () => {
    const reason = window.prompt("Reason for rejecting?") || "";
    const r = await call("POST", `/api/campaigns/${b.dataset.reject}/reject`, { reason });
    if (!r.ok) flash(problem(r));
    again();
  });
  document.querySelectorAll("[data-start]").forEach((b) => b.onclick = async () => {
    b.disabled = true; b.textContent = "Starting sandbox…";
    const r = await call("POST", "/api/sessions", { campaignId: b.dataset.start });
    if (!r.ok) flash(problem(r));
    else if (r.data.state === "failed") flash(`Session failed to start: ${r.data.error}`);
    else { flash(`Session ${r.data.id} is ready.`, false); openTerminal(r.data.id); }
    again();
  });
  document.querySelectorAll("[data-open]").forEach((b) => b.onclick = () => openTerminal(b.dataset.open));
  document.querySelectorAll("[data-stop]").forEach((b) => b.onclick = () => stopSession(b.dataset.stop, again));
}

async function stopSession(id, after) {
  document.querySelectorAll(`[data-stop="${id}"], #term-stop`).forEach((b) => { b.disabled = true; b.textContent = "Stopping, cleaning up…"; });
  const r = await call("POST", `/api/sessions/${id}/stop`);
  if (r.ok) flash(r.data.state === "closed" ? `Session ${id} closed: everything it created was removed.`
    : `Session ${id}: ${r.data.state}. Left in the cluster: ${r.data.leftovers.join(", ")}`, r.data.state !== "closed");
  else flash(problem(r));
  if (after) after();
}

function closeTerminal() {
  if (openTerm) { try { openTerm.ws.close(); } catch (e) { /* closed */ } openTerm.term.dispose(); openTerm = null; }
  const box = $("#ses-term");
  if (box) { box.hidden = true; box.innerHTML = ""; }
}

function openTerminal(id) {
  closeTerminal();
  const box = $("#ses-term");
  box.hidden = false;
  box.innerHTML = `<div class="term-head"><b>Session <code>${esc(id)}</code></b> <span id="term-mode" class="muted"></span>
    <span class="spacer"></span><button class="danger" id="term-stop">Stop</button> <button id="term-close">Close</button></div>
    <div id="term-screen"></div>`;
  const term = new Terminal({
    convertEol: true, cursorBlink: true, fontSize: 13, rows: 26, scrollback: 5000,
    fontFamily: '"JetBrains Mono", Consolas, monospace',
    theme: { background: "#11151c", foreground: "#d8dee9", cursor: "#9ab3ff" },
  });
  term.open($("#term-screen"));
  const ws = new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/ws/sessions/${encodeURIComponent(id)}/terminal`);
  openTerm = { ws, term, id };
  let canType = false, line = "";
  ws.onmessage = (ev) => {
    const m = JSON.parse(ev.data);
    if (m.type === "hello") {
      canType = m.canType;
      $("#term-mode").textContent = m.mode === "agentic" ? "agentic: read-only, the agent is working"
        : canType ? "manual: type console commands (help)" : `manual: read-only, ${m.operator} is typing`;
      term.options.disableStdin = !canType;
      if (canType) term.focus();
    } else if (m.type === "output") term.write(m.data);
    else if (m.type === "end") term.write("\r\n\x1b[2m[session ended]\x1b[0m\r\n");
  };
  ws.onclose = (ev) => { if (ev.code === 4401) term.write("\r\n[not logged in]\r\n"); };
  // No PTY on the other side: the browser edits the line and sends it whole on Enter.
  term.onData((data) => {
    if (!canType) return;
    for (const ch of data) {
      if (ch === "\r") { ws.send(JSON.stringify({ type: "input", data: line + "\n" })); term.write("\r\n"); line = ""; }
      else if (ch === "\x7f" || ch === "\b") { if (line) { line = line.slice(0, -1); term.write("\b \b"); } }
      else if (ch === "\x03") { line = ""; term.write("^C\r\n"); }
      else if (ch >= " ") { line += ch; term.write(ch); }
    }
  });
  $("#term-stop").onclick = () => stopSession(id, () => route());
  $("#term-close").onclick = closeTerminal;
}
