// Receipt Sentry dashboard — vanilla ES module, no build step.
const $ = (s, r = document) => r.querySelector(s);
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

const ICONS = {
  home: '<path d="M3 10.5 12 3l9 7.5V21H3z"/><path d="M9 21v-6h6v6"/>',
  alert: '<path d="M12 3 2 20h20z"/><path d="M12 10v4"/><path d="M12 17.5v.01"/>',
  hand: '<path d="M7 11V5a1.5 1.5 0 0 1 3 0v5"/><path d="M10 10V3.5a1.5 1.5 0 0 1 3 0V10"/><path d="M13 10V4.5a1.5 1.5 0 0 1 3 0V11"/><path d="M16 11V7.5a1.5 1.5 0 0 1 3 0V14a7 7 0 0 1-7 7h-1a6 6 0 0 1-5-2.7L3.3 14a1.6 1.6 0 0 1 2.5-2L7 13.5"/>',
  pulse: '<path d="M3 12h4l3-8 4 16 3-8h4"/>',
  chain: '<path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1"/><path d="M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1"/>',
  lock: '<rect x="4.5" y="10.5" width="15" height="10" rx="2"/><path d="M8 10.5V7a4 4 0 0 1 8 0v3.5"/>',
  stop: '<rect x="6" y="6" width="12" height="12" rx="2"/>',
  shield: '<path d="M12 3 4.5 6v6c0 4.8 3.2 8.2 7.5 9.5 4.3-1.3 7.5-4.7 7.5-9.5V6z"/><path d="m9 12 2.2 2.2L15.5 10"/>',
  shieldx: '<path d="M12 3 4.5 6v6c0 4.8 3.2 8.2 7.5 9.5 4.3-1.3 7.5-4.7 7.5-9.5V6z"/><path d="M12 8v4.5"/><path d="M12 15.5v.01"/>',
  box: '<path d="M3 7.5 12 3l9 4.5v9L12 21l-9-4.5z"/><path d="M3 7.5 12 12l9-4.5"/><path d="M12 12v9"/>',
  car: '<path d="M5 16V11l2-5h10l2 5v5"/><path d="M3 16h18v3H3z"/><circle cx="7.5" cy="13.5" r="1"/><circle cx="16.5" cy="13.5" r="1"/>',
  browser: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M3 9h18"/><path d="M6.5 6.5h.01M9 6.5h.01"/>',
  check: '<path d="m5 12.5 4.5 4.5L19 7.5"/>',
  x: '<path d="M6 6l12 12M18 6 6 18"/>',
  clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
  file: '<path d="M14 3H6v18h12V7z"/><path d="M14 3v4h4"/>',
  search: '<circle cx="11" cy="11" r="7"/><path d="m20 20-4-4"/>',
  send: '<path d="M21 3 10 14"/><path d="M21 3 14 21l-4-7-7-4z"/>',
  bell: '<path d="M6 16V11a6 6 0 0 1 12 0v5l2 2H4z"/><path d="M10 20a2 2 0 0 0 4 0"/>',
  ext: '<path d="M14 4h6v6"/><path d="M20 4 11 13"/><path d="M19 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V6a1 1 0 0 1 1-1h5"/>',
  download: '<path d="M12 4v11"/><path d="m7 10 5 5 5-5"/><path d="M5 20h14"/>',
  skull: '<path d="M6 6l12 12M18 6 6 18"/>',
};
const icon = (n) => `<svg viewBox="0 0 24 24" aria-hidden="true">${ICONS[n] || ""}</svg>`;
document.querySelectorAll("[data-icon]").forEach((el) => (el.innerHTML = icon(el.dataset.icon)));

const state = { view: "overview", overview: null, approvals: null, guardrails: null, runs: null, auditRun: null, feed: [], feedRun: null };
const TITLES = { overview: "Overview", recalls: "Recalls", approvals: "Approvals", activity: "Agent activity", audit: "Audit log", guardrails: "Guardrails" };

async function api(path, opts) {
  const r = await fetch(path, opts);
  if (!r.ok) throw new Error(`${path} ${r.status}`);
  return r.json();
}
function toast(msg) {
  const t = $("#toast"); t.textContent = msg; t.hidden = false;
  clearTimeout(toast._t); toast._t = setTimeout(() => (t.hidden = true), 2600);
}
const shortTime = (s) => {
  if (!s) return "";
  const d = new Date(s);
  if (!isNaN(d)) return d.toLocaleString([], { month: "short", day: "numeric", hour: "numeric", minute: "2-digit", second: "2-digit" });
  const m = String(s).match(/(\d{1,2}:\d{2}(?::\d{2})?\s*[AP]M)/i); return m ? m[1] : String(s);
};
const clock = (s) => { const d = new Date(s); return isNaN(d) ? shortTime(s) : d.toLocaleTimeString([], { hour: "numeric", minute: "2-digit", second: "2-digit" }); };
const plural = (n, w) => `${n} ${n === 1 ? w : (/(ch|sh|s|x)$/.test(w) ? w + "es" : w + "s")}`;

/* ---------- navigation ---------- */
function show(view) {
  state.view = view;
  document.querySelectorAll(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.view === view));
  document.querySelectorAll(".view").forEach((v) => (v.hidden = v.id !== `view-${view}`));
  $("#view-title").textContent = TITLES[view];
  history.replaceState(null, "", `#${view}`);
  render();
}
$("#nav").addEventListener("click", (e) => { const b = e.target.closest(".nav-item"); if (b) show(b.dataset.view); });

/* ---------- top bar ---------- */
function renderTop() {
  const o = state.overview || {};
  const pill = $("#agent-pill");
  const st = String(o.agent_state || "Idle");
  const running = /running/i.test(st) || o.run_status === "RUNNING";
  const killed = o.run_status === "KILLED" || /kill|stop/i.test(st);
  pill.className = "agent-pill " + (killed ? "killed" : running ? "running" : /watch/i.test(st) ? "watching" : "");
  $("#agent-state").textContent = killed ? "Stopped by kill switch" : running ? `Running · ${o.agent_step || "…"}` : st;
  const mb = $("#mode-badge"); mb.textContent = o.mode || "MOCK"; mb.className = "badge" + (String(o.mode).toUpperCase() === "LIVE" ? " live" : "");
  $("#last-check").textContent = o.last_checked_at ? `Last check ${shortTime(o.last_checked_at)}` : "";
  if (o.household_name) $("#household-name").textContent = o.household_name.replace(/\s*\(.*\)\s*/, "");
  const chain = o.chain || {};
  $("#foot-chain").textContent = chain.event_count ? `Audit chain ${chain.ok ? "verified" : "BROKEN"} · ${chain.event_count} events` : "Audit chain —";
  document.querySelector(".sidebar-foot .dot").className = "dot " + (chain.ok === false ? "bad" : "ok");
  $("#foot-cost").textContent = `Spend so far $${(Number(o.llm_cost_usd || 0) + Number(o.search_cost_usd || 0)).toFixed(5)} (LLM $${Number(o.llm_cost_usd || 0).toFixed(4)} · search $${Number(o.search_cost_usd || 0).toFixed(5)})`;
  const pr = (o.product_recalls || []).length; $("#nav-recalls").textContent = pr ? pr : "";
  const ap = (state.approvals && state.approvals.pending_count) ?? (o.stats && o.stats.awaiting_approval); $("#nav-approvals").textContent = ap ? ap : "";
  const kb = $("#kill-btn");
  if (killed && !running) { kb.innerHTML = `${icon("stop")}Stopped`; kb.disabled = true; }
  else { kb.innerHTML = `${icon("stop")}Stop agent`; kb.disabled = false; }
}
$("#kill-btn").addEventListener("click", () => { $("#kill-confirm").hidden = false; $("#kill-yes").focus(); });
$("#kill-no").addEventListener("click", () => ($("#kill-confirm").hidden = true));
$("#kill-yes").addEventListener("click", async () => {
  $("#kill-confirm").hidden = true;
  try { await api("/kill", { method: "POST" }); toast("Kill switch armed — stopping every pending step"); $("#kill-btn").innerHTML = `${icon("stop")}Stopping…`; $("#kill-btn").disabled = true; }
  catch { toast("Could not reach the agent"); }
});

/* ---------- overview ---------- */
function claimChip(c) {
  if (!c) return "";
  if (c.status === "SUBMITTED_SANDBOX" || c.confirmation_number) return `<span class="chip ok">${icon("check")}Claim filed · ${esc(c.confirmation_number)}</span>`;
  if (c.status === "PARKED_FOR_APPROVAL" || c.approval_status === "PENDING_APPROVAL") return `<span class="chip warn">${icon("hand")}Needs your approval</span>`;
  if (c.approval_status === "APPROVED") return `<span class="chip info">${icon("check")}Approved by you</span>`;
  if (c.approval_status === "DISMISSED") return `<span class="chip">Dismissed</span>`;
  return `<span class="chip">Info only</span>`;
}
const tierChip = (t) => `<span class="chip ${t === "CONFIRMED" ? "danger" : t === "LIKELY" ? "warn" : ""}">${esc(t || "")}</span>`;
const thumb = (url) => url
  ? `<div class="thumb" style="background-image:url('${esc(url)}')"></div>`
  : `<div class="thumb">${icon("box")}</div>`;

function recallRow(r, i) {
  return `<div class="rc" data-recall="${i}" tabindex="0" role="button">
    ${thumb(r.image_url)}
    <div class="rc-main">
      <div class="rc-name">${esc(r.item_name)}</div>
      <div class="rc-hazard">${esc(r.hazard)}</div>
      <div class="rc-meta">${tierChip(r.tier)}<span class="chip">${esc(r.recall_id)}</span>${claimChip(r.claim)}</div>
    </div></div>`;
}

function renderOverview() {
  const el = $("#view-overview"); const o = state.overview;
  if (!o) { el.innerHTML = `<div class="empty">Loading…</div>`; return; }
  if (!o.has_run) {
    el.innerHTML = `<div class="card empty">${icon("shield")}<h3>No runs yet</h3><p>Drop a receipt into <span class="mono">household/inbox</span> or run <span class="mono">python -m recall_sentry demo</span>.</p></div>`;
    return;
  }
  const s = o.stats || {}; const prs = o.product_recalls || [];
  const n = s.actionable_product_recalls ?? prs.length;
  const killed = o.run_status === "KILLED";
  const running = o.run_status === "RUNNING" || /running/i.test(String(o.agent_state || ""));
  const hero = running
    ? `<div class="hero info"><div class="hero-icon">${icon("search")}</div><div><div class="hero-title">Checking your home against live recalls…</div><div class="hero-sub">Reading new receipts and matching them to CPSC and NHTSA records. Step: ${esc(o.agent_step || "starting")}.</div></div></div>`
    : killed
    ? `<div class="hero danger"><div class="hero-icon">${icon("stop")}</div><div><div class="hero-title">The last run was stopped by the kill switch</div><div class="hero-sub">Pending calls were cancelled and the browser closed. The audit log still verifies.</div></div></div>`
    : n > 0
    ? `<div class="hero danger"><div class="hero-icon">${icon("shieldx")}</div><div><div class="hero-title">${plural(n, "product")} in your home ${n === 1 ? "is" : "are"} recalled</div><div class="hero-sub">Stop using ${n === 1 ? "it" : "them"} now. ${plural(s.claims_filed || 0, "claim")} filed for you, ${s.awaiting_approval || 0} waiting on your OK${s.vehicle_recalls ? `, plus ${plural(s.vehicle_recalls, "open vehicle recall")}` : ""}.</div></div><div class="hero-actions"><button class="btn" data-go="recalls">See recalls</button>${s.awaiting_approval ? `<button class="btn btn-primary" data-go="approvals">Review approvals</button>` : ""}</div></div>`
    : `<div class="hero ok"><div class="hero-icon">${icon("shield")}</div><div><div class="hero-title">All clear</div><div class="hero-sub">Nothing you own matches a current CPSC or NHTSA recall.</div></div></div>`;

  const stats = [
    ["Items tracked", s.items_tracked ?? 0, "", "box"],
    ["Active recalls", s.active_recalls ?? 0, (s.active_recalls ? "danger" : "ok"), "alert"],
    ["Claims filed", s.claims_filed ?? 0, (s.claims_filed ? "ok" : ""), "send"],
    ["Awaiting your approval", s.awaiting_approval ?? 0, (s.awaiting_approval ? "warn" : ""), "hand"],
  ].map(([l, v, c, ic]) => `<div class="card stat"><div class="stat-label"><span class="ico">${icon(ic)}</span>${l}</div><div class="stat-val ${c}">${v}</div></div>`).join("");

  const steps = (o.timeline || []).map((st, i) => {
    const cls = st.status === "done" ? "done" : st.status === "active" ? "active" : st.status === "killed" ? "killed" : "";
    const inner = cls === "done" ? icon("check") : cls === "killed" ? icon("x") : i + 1;
    return `<div class="step ${cls}"><div class="step-dot">${inner}</div><div class="step-label">${esc(st.label)}</div><div class="step-count">${esc(st.count_label || "")}</div></div>`;
  }).join("");

  const veh = (o.vehicle_groups || []).map((g) => `<div class="veh"><div class="veh-head" data-toggle><div class="veh-icon">${icon("car")}</div><div style="flex:1"><div style="font-weight:650">${esc(g.vehicle)}</div><div class="muted small">${plural(g.count, "open campaign")} · free dealer remedy</div></div><span class="chip danger">${g.count}</span></div>
    <ul class="veh-list" hidden>${(g.campaigns || []).map((c) => `<li><b>${esc(c.component || c.title)}</b> <span class="muted">· ${esc(c.recall_number)}</span><div class="muted">${esc(c.hazard)}</div></li>`).join("")}</ul></div>`).join("");

  el.innerHTML = `${hero}
    <div class="grid g4">${stats}</div>
    <div class="card section-gap"><div class="card-h"><h2>What the agent did</h2><span class="muted small mono">${esc(o.display_run_id || o.run_id || "")}</span></div><div class="stepper">${steps}</div></div>
    <div class="grid g2 section-gap">
      <div class="card"><div class="card-h"><h2>Recalled products in your home</h2><button class="btn btn-ghost btn-sm" data-go="recalls">View all</button></div>
        ${prs.length ? prs.map(recallRow).join("") : `<div class="empty">No product recalls.</div>`}</div>
      <div class="card"><div class="card-h"><h2>Vehicles</h2><span class="muted small">NHTSA</span></div>${veh || `<div class="empty">No vehicles on file.</div>`}</div>
    </div>
    ${deadlinesCard(o.deadlines)}`;
}

const KIND_LABEL = { RETURN: "Return by", PRICE_PROTECTION: "Price protection until", TRIAL: "Trial renews", WARRANTY: "Warranty until" };
function deadlinesCard(d) {
  if (!d || (!(d.upcoming || []).length && !(d.price_adjustments || []).length)) return "";
  const adj = (d.price_adjustments || []).map((a) => `<div class="dl-row"><span class="chip ok">${icon("check")}Price adjustment filed${a.confirmation_number ? " · " + esc(a.confirmation_number) : ""}</span><span class="muted small">${esc(a.item)}</span></div>`).join("");
  const rows = (d.upcoming || []).map((e) => `<div class="dl-row"><div style="flex:1"><div style="font-weight:600">${esc(KIND_LABEL[e.kind] || e.kind)} ${esc(e.deadline)}</div><div class="muted small">${esc(e.item_name)} · ${esc(String(e.retailer || "").replace(/\.$/, ""))}</div></div><span class="chip ${e.urgent ? "warn" : ""}">${plural(e.days_left, "day")} left</span></div>`).join("");
  return `<div class="card section-gap"><div class="card-h"><h2>Money &amp; deadlines</h2><span class="muted small">${d.soon_count || 0} due in 30 days · sample terms, check the store</span></div>${adj}${rows}</div>`;
}

/* ---------- recalls ---------- */
function renderRecalls() {
  const el = $("#view-recalls"); const o = state.overview || {}; const prs = o.product_recalls || [];
  const veh = (o.vehicle_groups || []).flatMap((g) => (g.campaigns || []).map((c) => ({ ...c, vehicle: g.vehicle })));
  el.innerHTML = `<div class="card"><div class="card-h"><h2>Household products</h2><span class="muted small">${plural(prs.length, "match")} · CPSC</span></div>${prs.length ? prs.map(recallRow).join("") : `<div class="empty">No product recalls.</div>`}</div>
  <div class="card section-gap"><div class="card-h"><h2>Vehicle campaigns</h2><span class="muted small">${plural(veh.length, "campaign")} · NHTSA</span></div>
  <table><thead><tr><th>Campaign</th><th>Vehicle</th><th>Component</th><th>Risk</th></tr></thead><tbody>
  ${veh.map((c) => `<tr><td class="mono">${esc(c.recall_number)}</td><td>${esc(c.vehicle)}</td><td>${esc(c.component)}</td><td>${esc(c.hazard)}</td></tr>`).join("")}</tbody></table></div>`;
}

function openRecall(i) {
  const r = (state.overview?.product_recalls || [])[i]; if (!r) return;
  const c = r.claim || {};
  const tl = (c.timeline || []).map((t) => `<li class="${esc(t.tone)}"><div style="font-weight:600">${esc(t.label)}</div><div class="muted small">${esc(shortTime(t.time))} · ${esc(t.detail)}</div></li>`).join("");
  const d = $("#drawer");
  d.innerHTML = `<div class="drawer-h">${thumb(r.image_url)}<div style="min-width:0"><div style="font-weight:700;font-size:16px">${esc(r.item_name)}</div><div class="rc-meta">${tierChip(r.tier)}<span class="chip">${esc(r.recall_id)}</span>${claimChip(c)}</div></div><button class="close" id="drawer-close" aria-label="Close">${icon("x")}</button></div>
  <div class="drawer-b">
    <h4>Hazard</h4><p>${esc(r.hazard)}</p>
    <h4>What to do</h4><p>${esc(r.remedy)}</p>
    <h4>Why we matched it</h4><p>${esc(r.match_reason)} <span class="muted">(score ${Number(r.score || 0).toFixed(2)})</span></p>
    <h4>Claim progress</h4><ul class="tl">${tl || "<li>No claim activity.</li>"}</ul>
    ${c.screenshot_url ? `<h4>Submitted claim (agent's browser)</h4><img class="shot" src="${esc(c.screenshot_url)}" alt="Claim confirmation screenshot">` : ""}
    ${c.approval_status === "PENDING_APPROVAL" ? `<div class="reason">${icon("hand")}<div>This site is not a sandbox, so the agent filled the claim but did not submit it. <a href="#approvals" data-go="approvals">Review it in Approvals</a>.</div></div>` : ""}
    <h4>Official notice</h4><p><a href="${esc(r.official_url)}" target="_blank" rel="noopener">${esc(r.title || r.official_url)} ${icon("ext")}</a></p>
  </div>`;
  d.hidden = false; $("#drawer-backdrop").hidden = false;
  $("#drawer-close").onclick = closeDrawer; $("#drawer-close").focus();
}
function closeDrawer() { $("#drawer").hidden = true; $("#drawer-backdrop").hidden = true; }
$("#drawer-backdrop").addEventListener("click", closeDrawer);
document.addEventListener("keydown", (e) => { if (e.key === "Escape") { closeDrawer(); $("#kill-confirm").hidden = true; } });

/* ---------- approvals ---------- */
function renderApprovals() {
  const el = $("#view-approvals"); const a = state.approvals;
  if (!a) { el.innerHTML = `<div class="empty">Loading…</div>`; return; }
  const items = a.approvals || [];
  if (!items.length) { el.innerHTML = `<div class="card empty">${icon("check")}<h3>Nothing waiting on you</h3><p>The agent parks any claim on a real website here before submitting.</p></div>`; return; }
  el.innerHTML = `<div class="card"><div class="card-h"><h2>Claims waiting on you</h2><span class="muted small">${a.pending_count} pending · the agent never submits these itself</span></div>
  ${items.map((x) => {
    const p = x.masked_payload || {};
    const rows = ["full_name", "contact_email", "phone", "postal_code", "product_name", "asin", "sku", "purchase_date", "retailer", "remedy_choice"].filter((k) => p[k]).map((k) => `<dt>${esc(k.replace(/_/g, " "))}</dt><dd>${esc(p[k])}</dd>`).join("");
    const decided = x.status !== "PENDING_APPROVAL";
    return `<div class="ap"><div>
      <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap"><span style="font-weight:700;font-size:15px">${esc(x.item_name)}</span><span class="chip">${esc(x.recall_id)}</span>${decided ? `<span class="chip ${x.status === "APPROVED" ? "info" : ""}">${esc(x.status)}</span>` : `<span class="chip warn">Pending</span>`}</div>
      <div class="muted small" style="margin-top:4px">Pre-filled for <b>${esc(x.site)}</b> · ${esc(shortTime(x.created_at))}${x.older_runs_count ? ` · also parked by ${plural(x.older_runs_count, "earlier run")}` : ""}</div>
      <div class="reason">${icon("lock")}<div><b>Why it's parked:</b> ${esc(x.reason)}</div></div>
      <div class="ap-actions">${decided ? "" : `<button class="btn btn-primary" data-approve="${esc(x.id)}" data-url="${esc(x.portal_url)}">${icon("check")}Approve &amp; open site</button><button class="btn" data-dismiss="${esc(x.id)}">Dismiss</button>`}</div>
    </div><dl class="kv">${rows}</dl></div>`;
  }).join("")}</div>`;
}
async function decide(id, action, url) {
  try {
    await api(`/api/approvals/${encodeURIComponent(id)}/${action}`, { method: "POST" });
    if (action === "approve" && url) window.open(url, "_blank", "noopener");
    toast(action === "approve" ? "Approved — submit it yourself on the official site" : "Dismissed");
    await loadApprovals(); render();
  } catch { toast("That didn't go through"); }
}

/* ---------- activity feed (SSE) ---------- */
function describe(e) {
  const d = e.data || {}; const t = e.event_type;
  const host = (u) => { try { return new URL(u).host; } catch { return u || ""; } };
  switch (t) {
    case "run_started": return ["pulse", "info", `Run started (${String(d.mode || "").toUpperCase()} mode)`, d.llm_enabled ? "LLM enabled" : "Deterministic extraction, no LLM"];
    case "profile_loaded": return ["home", "", `Loaded household profile`, `${d.household_name || ""} · ${plural(d.vehicles || 0, "vehicle")}`];
    case "file_ingested": return ["file", (d.sanitization_flags || []).length ? "warn" : "", `Read ${d.source}`, (d.sanitization_flags || []).length ? `Stripped untrusted content: ${(d.sanitization_flags || []).join(", ")}` : `${d.byte_len} bytes · ${d.encoding}`];
    case "items_extracted": return ["box", (d.anomalies || []).length ? "warn" : "", `Found ${plural(d.item_count || 0, "item")} from ${d.retailer || d.source}`, (d.anomalies || []).length ? `Flagged: ${(d.anomalies || []).join(", ")}` : (d.source || "")];
    case "recalls_checked": return ["search", "info", `Checked CPSC + NHTSA`, `${d.cpsc_count} CPSC recalls · ${d.nhtsa_count} NHTSA campaigns · ${(d.keywords || []).length} brands`];
    case "recall_match": return ["alert", d.actionable ? "danger" : "", `${d.tier} match: ${d.item_name}`, `${d.recall_id} · ${d.reason}`];
    case "browser_page_inspected": return ["browser", "info", `Browser filled ${d.filled_count} fields on ${host(d.url)}`, (d.page_flags || []).length ? `Ignored page content: ${(d.page_flags || []).join(", ")}` : `${d.visible_controls} visible fields`];
    case "browser_claim_submitted": return ["send", "ok", `Submitted sandbox claim ${d.confirmation_number}`, host(d.portal_url)];
    case "approval_parked": case "browser_claim_parked": return ["hand", "warn", `Parked claim for your approval`, d.recall_id || d.portal_url || ""];
    case "kill_switch_triggered": return ["stop", "danger", `Kill switch triggered`, `Reason: ${d.reason || "STOP"}`];
    case "run_killed": return ["stop", "danger", `Run stopped — pending calls cancelled`, `Status ${d.status}`];
    case "run_completed": return ["check", "ok", `Run complete`, `${d.files_scanned} files · ${d.product_matches} product + ${d.vehicle_matches} vehicle recalls · ${d.claims} claims`];
    case "policy_check": {
      const v = d.verdict;
      if (v === "ALLOW") return null;
      return ["lock", v === "BLOCK" ? "danger" : "warn", `PolicyGate ${v === "BLOCK" ? "blocked" : "requires approval for"} ${String(d.action || "").replace(/_/g, " ")}`, `${d.rule}: ${d.reason || host(d.target)}`];
    }
    default: return ["pulse", "", t.replace(/_/g, " "), e.step || ""];
  }
}
function renderActivity() {
  const el = $("#view-activity"); const o = state.overview || {};
  const items = state.feed.slice().reverse().map((e) => { const d = describe(e); if (!d) return ""; const [ic, tone, title, sub] = d;
    return `<li class="${e._new ? "new" : ""}"><div class="feed-ico ${tone}">${icon(ic)}</div><div class="feed-text"><div class="feed-title">${esc(title)}</div><div class="feed-sub">${esc(sub)}</div></div><div class="feed-time">#${e.seq}</div></li>`; }).join("");
  state.feed.forEach((e) => (e._new = false));
  const checks = state.feed.filter((e) => e.event_type === "policy_check").length;
  const blocks = state.feed.filter((e) => e.event_type === "policy_check" && e.data && e.data.verdict !== "ALLOW").length;
  el.innerHTML = `<div class="grid g4">
    <div class="card stat"><div class="stat-label">Run</div><div class="run-id">${esc(state.feedRun || "—")}</div></div>
    <div class="card stat"><div class="stat-label">Events</div><div class="stat-val">${state.feed.length}</div></div>
    <div class="card stat"><div class="stat-label">Policy checks · flagged</div><div class="stat-val">${checks}<span class="muted" style="font-size:16px"> · ${blocks}</span></div></div>
    <div class="card stat"><div class="stat-label">LLM tokens · cost</div><div class="stat-val">${o.llm_tokens || 0}<span class="muted" style="font-size:16px"> · $${Number(o.llm_cost_usd || 0).toFixed(4)}</span></div></div></div>
  <div class="card section-gap"><div class="card-h"><h2>Live feed</h2><span class="muted small">Streaming from the hash-chained trace · routine allow checks hidden</span></div>
  <ul class="feed">${items || `<li><div class="feed-text muted">Waiting for the agent…</div></li>`}</ul></div>`;
}
function startStream() {
  const es = new EventSource("/events");
  es.addEventListener("trace", (msg) => {
    let p; try { p = JSON.parse(msg.data); } catch { return; }
    const e = p.entry; if (!e) return;
    if (e.run_id !== state.feedRun) { state.feedRun = e.run_id; state.feed = []; }
    e._new = true; state.feed.push(e);
    if (state.feed.length > 400) state.feed.shift();
    if (["run_completed", "run_killed", "kill_switch_triggered", "recall_match", "browser_claim_submitted", "recalls_checked", "run_started", "items_extracted", "browser_page_inspected"].includes(e.event_type)) scheduleRefresh();
    if (state.view === "activity") renderActivity();
  });
}

/* ---------- audit ---------- */
async function renderAudit() {
  const el = $("#view-audit");
  if (!state.runs) { el.innerHTML = `<div class="empty">Loading…</div>`; return; }
  const runs = state.runs.runs || [];
  if (!runs.length) { el.innerHTML = `<div class="card empty"><h3>No runs yet</h3></div>`; return; }
  const sel = state.auditRun || runs[0].run_id;
  let det = state._auditCache && state._auditCache.run_id === sel ? state._auditCache : null;
  if (!det) { try { det = await api(`/api/runs/${encodeURIComponent(sel)}`); state._auditCache = det; } catch { det = null; } }
  const ch = det?.chain || {};
  const evs = det?.events || [];
  el.innerHTML = `<div class="banner ${ch.ok ? "ok" : "bad"}">${icon(ch.ok ? "shield" : "shieldx")}<div>${ch.ok ? `Chain verified ✓ ${ch.event_count} events` : "Chain verification FAILED"}<div class="small" style="font-weight:500;opacity:.8">final hash <span class="mono">${esc(String(ch.final_hash || "").slice(0, 24))}…</span> · every event commits to the one before it</div></div>
    <div style="margin-left:auto;display:flex;gap:8px;align-items:center"><select id="run-pick">${runs.map((r) => `<option value="${esc(r.run_id)}" ${r.run_id === sel ? "selected" : ""}>${esc(r.run_id)} · ${esc(r.status)}</option>`).join("")}</select>
    ${det?.trace_download_url ? `<a class="btn btn-sm" href="${esc(det.trace_download_url)}" download>${icon("download")}trace.jsonl</a>` : ""}</div></div>
  <div class="card"><table><thead><tr><th>#</th><th>Time</th><th>Step</th><th>Event</th><th>Details</th><th>Hash</th></tr></thead><tbody>
  ${evs.map((e) => `<tr><td>${e.seq}</td><td class="muted nowrap">${esc(clock(e.timestamp))}</td><td>${esc(e.step)}</td><td><b>${esc(e.event_type)}</b></td><td class="det">${esc(JSON.stringify(e.data))}</td><td class="mono muted">${esc(String(e.hash).slice(0, 10))}</td></tr>`).join("")}</tbody></table></div>`;
  $("#run-pick").onchange = (ev) => { state.auditRun = ev.target.value; renderAudit(); };
}

/* ---------- guardrails ---------- */
function renderGuardrails() {
  const el = $("#view-guardrails"); const g = state.guardrails;
  if (!g) { el.innerHTML = `<div class="empty">Loading…</div>`; return; }
  el.innerHTML = `<div class="grid g4">
    <div class="card stat"><div class="stat-label">Checks this run</div><div class="stat-val">${g.total_checks}</div></div>
    <div class="card stat"><div class="stat-label">Blocked</div><div class="stat-val ${g.total_blocks ? "danger" : ""}">${g.total_blocks}</div></div>
    <div class="card stat"><div class="stat-label">Sent for approval</div><div class="stat-val ${g.total_approvals ? "warn" : ""}">${g.total_approvals}</div></div>
    <div class="card stat"><div class="stat-label">Spend cap</div><div class="stat-val ok">$0</div></div></div>
  <div class="card section-gap"><div class="card-h"><h2>Enforced in code by PolicyGate</h2><span class="muted small">Every tool call passes through these rules · not prompts</span></div>
  ${(g.rules || []).map((r) => `<div class="rule"><div><div class="rule-name">${icon("lock")}${esc(r.name)} <span class="chip">${esc(r.category)}</span></div><div class="rule-sum">${esc(r.summary)}</div>
    ${(r.config_items || []).length ? `<div class="rule-items">${r.config_items.slice(0, 10).map((c) => `<code>${esc(c)}</code>`).join("")}</div>` : ""}</div>
    <div class="rule-counts"><span class="chip ok">${r.counts?.allow ?? 0} allowed</span>${r.counts?.block ? `<span class="chip danger">${r.counts.block} blocked</span>` : ""}${r.counts?.approval ? `<span class="chip warn">${r.counts.approval} approval</span>` : ""}</div></div>`).join("")}</div>`;
}

/* ---------- data loading ---------- */
async function loadOverview() { try { state.overview = await api("/api/overview"); } catch {} }
async function loadApprovals() { try { state.approvals = await api("/api/approvals"); } catch {} }
async function loadGuardrails() { try { state.guardrails = await api("/api/guardrails"); } catch {} }
async function loadRuns() { try { state.runs = await api("/api/runs"); state._auditCache = null; } catch {} }
let refreshT;
function scheduleRefresh() { clearTimeout(refreshT); refreshT = setTimeout(refreshAll, 350); }
async function refreshAll() {
  await Promise.all([loadOverview(), loadApprovals(), loadGuardrails(), loadRuns()]);
  render();
}
function render() {
  renderTop();
  ({ overview: renderOverview, recalls: renderRecalls, approvals: renderApprovals, activity: renderActivity, audit: renderAudit, guardrails: renderGuardrails })[state.view]();
}

document.addEventListener("click", (e) => {
  const go = e.target.closest("[data-go]"); if (go) { e.preventDefault(); closeDrawer(); show(go.dataset.go); return; }
  const rc = e.target.closest("[data-recall]"); if (rc) { openRecall(Number(rc.dataset.recall)); return; }
  const ap = e.target.closest("[data-approve]"); if (ap) { decide(ap.dataset.approve, "approve", ap.dataset.url); return; }
  const dm = e.target.closest("[data-dismiss]"); if (dm) { decide(dm.dataset.dismiss, "dismiss"); return; }
  const tg = e.target.closest("[data-toggle]"); if (tg) { const l = tg.parentElement.querySelector(".veh-list"); if (l) l.hidden = !l.hidden; }
});
document.addEventListener("keydown", (e) => { if (e.key === "Enter") { const rc = e.target.closest?.("[data-recall]"); if (rc) openRecall(Number(rc.dataset.recall)); } });

window.addEventListener("hashchange", () => { const v = location.hash.slice(1); if (TITLES[v] && v !== state.view) show(v); });
const initial = (location.hash || "").slice(1);
if (TITLES[initial]) state.view = initial;
refreshAll().then(() => show(state.view));
startStream();
setInterval(refreshAll, 5000);
