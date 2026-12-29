// Falak Studio. No framework, no inline script, no innerHTML: every value is put on the
// page with textContent or a form control's value, so a record cannot inject markup.
"use strict";

const main = document.getElementById("main");
const who = document.getElementById("who");
const logoutButton = document.getElementById("logout");
const brandName = document.getElementById("brand-name");
const brandLogo = document.getElementById("brand-logo");
const brandMark = document.getElementById("brand-mark");
const customNav = document.getElementById("custom-nav");

let csrf = "";
let liveTimer = null;
let branding = {
  app_name: "Falak",
  logo_url: null,
  enabled_modules: ["data", "approvals", "runs", "workflows", "models", "catalog", "connectors", "audit", "observatory"],
  custom_routes: [],
};
let state = { apps: [], app: null, schema: null, entity: null, flowTab: "approvals", runId: null };

function hasModule(m) {
  return !Array.isArray(branding.enabled_modules) || branding.enabled_modules.includes(m);
}

function stopLive() {
  if (liveTimer) { clearInterval(liveTimer); liveTimer = null; }
}

function el(tag, props, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (k === "class") e.className = v;
    else if (k === "on") for (const [ev, fn] of Object.entries(v)) e.addEventListener(ev, fn);
    else if (k in e) e[k] = v;
    else e.setAttribute(k, v);
  }
  for (const kid of kids) e.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  return e;
}

async function api(method, path, body) {
  const headers = {};
  if (body !== undefined) headers["content-type"] = "application/json";
  if (method !== "GET") headers["x-studio-csrf"] = csrf;
  const res = await fetch(path, {
    method,
    headers,
    credentials: "same-origin",
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  let data = null;
  try { data = await res.json(); } catch { /* an empty body */ }
  if (!res.ok) {
    const e = new Error((data && (data.detail || data.title)) || `Error ${res.status}`);
    e.status = res.status;
    throw e;
  }
  return data;
}

async function loadBranding() {
  try {
    const b = await api("GET", "/api/branding");
    if (b && b.app_name) {
      branding = b;
      brandName.textContent = b.app_name;
      document.title = `${b.app_name} Studio`;
      if (b.logo_url) {
        brandLogo.src = b.logo_url;
        brandLogo.hidden = false;
        brandMark.setAttribute("hidden", "");
      }
      if (Array.isArray(b.custom_routes)) {
        customNav.replaceChildren(...b.custom_routes.map((r) => el("a", { href: r.href }, r.label)));
      }
    }
  } catch { /* keep defaults */ }
}

function show(...nodes) { main.replaceChildren(...nodes); }
function errorLine(e) { return el("p", { class: "err", role: "alert" }, e.message || String(e)); }
function when(t) { return t ? new Date(t * 1000).toISOString().replace("T", " ").slice(0, 19) + "Z" : ""; }
function whenMs(ms) { return ms ? when(Math.floor(ms / 1000)) : ""; }
function prettyJson(v) {
  try { return typeof v === "string" ? JSON.stringify(JSON.parse(v), null, 2) : JSON.stringify(v, null, 2); }
  catch { return String(v ?? ""); }
}

function statusBadge(s) {
  const txt = String(s || "");
  const low = txt.toLowerCase();
  const cls = ["succeeded", "ok", "approved"].includes(low) ? "ok"
    : ["failed", "cancelled", "rejected", "error", "dead"].includes(low) ? "bad"
    : ["waiting", "needs_attention", "uncertain", "retry_at", "pending"].includes(low) ? "warn"
    : "";
  return el("span", { class: `status-badge ${cls}` }, txt);
}

function pill(s) {
  return el("span", { class: s === "ok" ? "pill" : "pill bad" }, s === "ok" ? "OK" : s === "page" ? "PAGE" : "TICKET");
}

function section(title, ...content) { return el("div", { class: "card" }, el("h2", {}, title), ...content); }

function simpleTable(head, rows) {
  return rows.length
    ? el("table", {}, el("thead", {}, el("tr", {}, ...head.map((h) => el("th", {}, h)))),
        el("tbody", {}, ...rows.map((r) => el("tr", {}, ...r.map((c) => el("td", {}, c instanceof Node ? c : String(c)))))))
    : el("div", { class: "empty" }, "Nothing yet.");
}

function loginView(message) {
  stopLive();
  const email = el("input", { type: "text", name: "email", autocomplete: "username" });
  const password = el("input", { type: "password", name: "password", autocomplete: "current-password" });
  const out = el("div");
  const form = el("form", {
    on: {
      submit: async (ev) => {
        ev.preventDefault();
        try {
          const me = await api("POST", "/api/login", { email: email.value, password: password.value });
          password.value = "";
          start(me);
        } catch (e) { out.replaceChildren(errorLine(e)); }
      },
    },
  },
    el("label", {}, "Email", email),
    el("label", {}, "Password", password),
    el("button", { type: "submit" }, "Sign in"),
    out);
  show(el("div", { class: "center" }, el("h1", {}, `Sign in to ${branding.app_name} Studio`), message ? el("p", { class: "note" }, message) : "", el("div", { class: "card" }, form)));
}

function start(me) {
  csrf = me.csrf;
  state.apps = me.apps;
  who.textContent = me.email;
  logoutButton.hidden = false;
  if (!state.apps.length) { observatoryView(); return; }
  openApp(state.apps[0]);
}

async function openApp(name) {
  stopLive();
  state.app = name; state.entity = null; state.runId = null;
  try {
    state.schema = await api("GET", `/api/apps/${encodeURIComponent(name)}/schema`);
  } catch (e) { state.schema = null; renderShell(errorLine(e)); return; }
  const first = state.schema.entities[0];
  if (hasModule("data") && first) openEntity(first.path);
  else if (anyFlowModule()) openFlows("approvals");
  else renderShell(el("p", {}, "You can manage nothing in this app."));
}

function anyFlowModule() {
  return ["approvals", "runs", "workflows", "models", "catalog", "connectors", "audit"].some(hasModule);
}

function renderShell(...content) {
  const apps = el("nav", {}, ...state.apps.map((a) =>
    el("button", { class: a === state.app ? "on" : "", on: { click: () => openApp(a) } }, a)),
    hasModule("observatory")
      ? el("button", { class: state.app === null ? "on" : "", on: { click: () => observatoryView() } }, "Observatory")
      : "");
  const ents = state.schema ? el("nav", {},
    ...(hasModule("data") ? state.schema.entities.map((e) =>
      el("button", { class: e.path === state.entity ? "on" : "", on: { click: () => { stopLive(); openEntity(e.path); } } },
        e.admin.label || e.name)) : []),
    anyFlowModule()
      ? el("button", { class: state.entity === "__flows" ? "on" : "", on: { click: () => openFlows(state.flowTab) } }, "Flows & Tasks")
      : "") : "";
  show(apps, ents, ...content);
}

// ---------------------------------------------------------------- Automation workspace

function flowBase() { return `/api/apps/${encodeURIComponent(state.app)}/flow`; }

function flowSubnav(active) {
  const tabs = [
    ["approvals", "Approvals"],
    ["runs", "Runs"],
    ["workflows", "Workflows"],
    ["models", "Models & Costs"],
    ["catalog", "Catalog"],
    ["connectors", "Connectors"],
    ["audit", "Audit"],
  ].filter(([k]) => hasModule(k));
  return el("div", { class: "subnav" }, ...tabs.map(([k, label]) =>
    el("button", { class: active === k ? "on" : "", on: { click: () => openFlows(k) } }, label)));
}

async function openFlows(tab) {
  stopLive();
  state.entity = "__flows";
  state.flowTab = tab || "approvals";
  if (state.flowTab !== "runs") state.runId = null;
  const header = el("h1", {}, "Flows & Tasks");
  const nav = flowSubnav(state.flowTab);
  renderShell(header, nav, el("p", { class: "note" }, "Loading..."));

  try {
    if (state.flowTab === "approvals") await renderApprovals(header, nav);
    else if (state.flowTab === "runs") {
      if (state.runId) await renderRunDetail(header, nav, state.runId);
      else await renderRuns(header, nav);
    }
    else if (state.flowTab === "workflows") await renderWorkflows(header, nav);
    else if (state.flowTab === "models") await renderModels(header, nav);
    else if (state.flowTab === "catalog") await renderCatalog(header, nav);
    else if (state.flowTab === "connectors") await renderConnectors(header, nav);
    else if (state.flowTab === "audit") await renderAudit(header, nav);
  } catch (e) {
    renderShell(header, nav, section("Automation unavailable", errorLine(e)));
  }
}

async function renderApprovals(header, nav) {
  const data = await api("GET", `${flowBase()}/tasks`);
  const tasks = data.tasks || [];
  const submit = async (t, decision) => {
    try {
      await api("POST", `${flowBase()}/tasks/${encodeURIComponent(t.wait_id)}/decisions`, {
        decision,
        expected_subject_digest: t.subject_digest,
        expected_revision: t.subject_revision,
        request_key: (globalThis.crypto && crypto.randomUUID) ? crypto.randomUUID() : `${Date.now()}`,
      });
      openFlows("approvals");
    } catch (e) { renderShell(header, nav, errorLine(e)); }
  };
  renderShell(header, nav, section("Pending approval tasks",
    simpleTable(["Flow", "Step", "Role", "Rev", "Deadline", "Actions"],
      tasks.map((t) => [
        t.flow_name,
        t.step_id,
        t.role,
        String(t.subject_revision),
        whenMs(t.deadline_ms),
        el("span", {},
          el("button", { class: "primary", on: { click: () => submit(t, "approve") } }, "Approve"),
          " ",
          el("button", { class: "danger", on: { click: () => submit(t, "reject") } }, "Reject")),
      ]))));
}

async function renderRuns(header, nav) {
  const [runsRes, metricsRes] = await Promise.allSettled([
    api("GET", `${flowBase()}/runs?limit=50`),
    api("GET", `${flowBase()}/metrics`),
  ]);
  const parts = [header, nav];
  if (metricsRes.status === "fulfilled") {
    const m = metricsRes.value;
    parts.push(el("div", { class: "kpis" },
      kpi("Running", m.runs_running || 0),
      kpi("Waiting", m.runs_waiting || 0),
      kpi("Needs Attention", m.runs_needs_attention || 0),
      kpi("Succeeded", m.runs_succeeded || 0)));
  }
  const bar = el("div", { class: "bar" },
    el("button", { on: { click: () => openFlows("runs") } }, "Refresh"),
    el("button", { on: { click: () => {
      if (liveTimer) { stopLive(); } else { liveTimer = setInterval(() => { if (state.entity === "__flows" && state.flowTab === "runs" && !state.runId) openFlows("runs"); }, 4000); }
    } } }, liveTimer ? "Stop live refresh" : "Live refresh (4s)"));
  parts.push(bar);
  if (runsRes.status === "fulfilled") {
    const runs = runsRes.value.runs || [];
    parts.push(section("Execution history",
      runs.length
        ? el("table", {},
            el("thead", {}, el("tr", {}, ...["Run", "Flow", "Rev", "Status", "Outcome", "Updated", ""].map((h) => el("th", {}, h)))),
            el("tbody", {}, ...runs.map((r) => el("tr", { class: "row", on: { click: () => { state.runId = r.run_id; openFlows("runs"); } } },
              el("td", {}, el("code", {}, r.run_id.slice(0, 8))),
              el("td", {}, r.flow_name),
              el("td", {}, String(r.flow_revision)),
              el("td", {}, statusBadge(r.status)),
              el("td", {}, r.outcome || ""),
              el("td", {}, whenMs(r.updated_at_ms)),
              el("td", {}, el("button", { on: { click: (ev) => { ev.stopPropagation(); state.runId = r.run_id; openFlows("runs"); } } }, "Inspect"))))))
        : el("div", { class: "empty" }, "No runs yet.")));
  } else {
    parts.push(errorLine(runsRes.reason));
  }
  renderShell(...parts);
}

function kpi(label, val) {
  return el("div", { class: "card kpi" }, el("div", { class: "label" }, label), el("div", { class: "value" }, el("b", {}, String(val))));
}

async function renderRunDetail(header, nav, runId) {
  const [detail, eventsRes] = await Promise.all([
    api("GET", `${flowBase()}/runs/${encodeURIComponent(runId)}`),
    api("GET", `${flowBase()}/runs/${encodeURIComponent(runId)}/events?after=0`),
  ]);
  const s = detail.summary;
  const out = el("div");
  const sigName = el("input", { type: "text", placeholder: "signal name" });
  const sigPayload = el("input", { type: "text", placeholder: '{"key":"value"}' });
  const controls = el("div", { class: "bar" },
    el("button", { on: { click: () => { state.runId = null; openFlows("runs"); } } }, "Back to runs"),
    el("button", { on: { click: () => openFlows("runs") } }, "Refresh"),
    ["queued", "running", "waiting", "needs_attention"].includes(s.status)
      ? el("button", { class: "danger", on: { click: async () => {
          try {
            await api("POST", `${flowBase()}/runs/${encodeURIComponent(runId)}/cancel`, { reason: "Cancelled in Studio" });
            openFlows("runs");
          } catch (e) { out.replaceChildren(errorLine(e)); }
        } } }, "Cancel run")
      : "");

  const stepsObj = (detail.state && detail.state.steps) || {};
  const stepCards = Object.values(stepsObj).map((st) => el("div", { class: "step-card" },
    el("div", { class: "step-head" },
      el("strong", {}, st.step_id || st.id || "step"),
      el("span", {}, statusBadge(st.status), ` attempt ${st.attempts || 0}`),
      ["failed", "uncertain", "needs_attention"].includes(String(st.status).toLowerCase())
        ? el("button", { on: { click: async () => {
            try {
              await api("POST", `${flowBase()}/runs/${encodeURIComponent(runId)}/retry`, { step_id: st.step_id || st.id });
              openFlows("runs");
            } catch (e) { out.replaceChildren(errorLine(e)); }
          } } }, "Retry step")
        : ""),
    st.last_error ? el("p", { class: "err" }, `Error [${st.last_error.code || st.last_error.class}]: ${st.last_error.message}`) : "",
    st.output !== null && st.output !== undefined ? el("pre", {}, prettyJson(st.output)) : ""));

  const signalBar = el("div", { class: "bar" },
    sigName, sigPayload,
    el("button", { on: { click: async () => {
      try {
        const parsed = sigPayload.value.trim() ? JSON.parse(sigPayload.value) : {};
        await api("POST", `${flowBase()}/runs/${encodeURIComponent(runId)}/signals`, { signal: sigName.value.trim(), payload: parsed });
        openFlows("runs");
      } catch (e) { out.replaceChildren(errorLine(e)); }
    } } }, "Send signal"));

  const events = (eventsRes && eventsRes.events) || [];
  renderShell(
    header, nav, controls, out,
    section(`Run ${s.run_id.slice(0, 8)} — ${s.flow_name} (rev ${s.flow_revision})`,
      el("p", {}, statusBadge(s.status), s.outcome ? ` outcome: ${s.outcome}` : "", ` · hash: ${detail.plan_hash.slice(0, 16)}`),
      el("div", { class: "inspector-grid" },
        el("div", {}, el("h2", {}, "Input (redacted)"), el("pre", {}, prettyJson(detail.state.input))),
        el("div", {}, el("h2", {}, "Effects"), simpleTable(["Target", "Status", "Key"],
          (detail.effects || []).map((ef) => [ef.target, statusBadge(ef.status), ef.logical_key.slice(0, 12)])))),
      signalBar),
    section("Step-by-step inspector", ...stepCards),
    section("Event log", simpleTable(["Seq", "When", "Kind", "Step", "Detail"],
      events.map((ev) => [String(ev.seq), whenMs(ev.at_ms), ev.kind, ev.step_id || "", ev.detail || ""]))));
}

async function renderWorkflows(header, nav) {
  const data = await api("GET", `${flowBase()}/plans`);
  const plans = data.plans || [];
  const cards = plans.map((p) => {
    const inputBox = el("textarea", { value: "{}" });
    const out = el("div");
    return section(`${p.flow_name} (rev ${p.revision})`,
      el("p", { class: "note" }, `Plan hash: ${p.plan_hash} · Deployed ${whenMs(p.created_at_ms)}`),
      el("h2", {}, "Workflow graph (Mermaid)"),
      el("pre", {}, p.mermaid || "(graph unavailable)"),
      el("h2", {}, "Start run"),
      inputBox,
      el("div", { class: "bar" }, el("button", { class: "primary", on: { click: async () => {
        try {
          const parsed = inputBox.value.trim() ? JSON.parse(inputBox.value) : {};
          const res = await api("POST", `${flowBase()}/plans/${encodeURIComponent(p.flow_name)}/runs`, { input: parsed, revision: 1 });
          state.runId = res.run_id;
          openFlows("runs");
        } catch (e) { out.replaceChildren(errorLine(e)); }
      } } }, "Start run")),
      out);
  });
  renderShell(header, nav, ...(cards.length ? cards : [el("div", { class: "empty" }, "No workflows deployed.")]));
}

async function renderModels(header, nav) {
  const u = await api("GET", `${flowBase()}/models/usage?limit=100`);
  const bindings = Object.entries(u.by_binding || {}).map(([name, s]) => [
    name, String(s.calls), String(s.input_tokens), String(s.output_tokens), String(s.cost_microcents),
  ]);
  const calls = (u.calls || []).map((c) => [
    whenMs(c.created_at_ms), c.binding, `${c.provider}/${c.model}`,
    `${c.input_tokens}/${c.output_tokens}`, String(c.cost_microcents), statusBadge(c.status),
  ]);
  renderShell(header, nav,
    el("div", { class: "kpis" },
      kpi("Total Calls", u.total_calls || 0),
      kpi("Input Tokens", u.total_input_tokens || 0),
      kpi("Output Tokens", u.total_output_tokens || 0),
      kpi("Cost (microcents)", u.total_cost_microcents || 0)),
    section("Usage by binding", simpleTable(["Binding", "Calls", "Input Tokens", "Output Tokens", "Cost (microcents)"], bindings)),
    section("Recent model calls (redacted)", simpleTable(["When", "Binding", "Provider / Model", "In / Out", "Cost", "Status"], calls)));
}

async function renderCatalog(header, nav) {
  const data = await api("GET", `${flowBase()}/catalog`);
  const ops = (data.operations || []).map((o) => [
    el("code", {}, `${o.name}@${o.version}`),
    o.effect_class || "",
    o.data_classification || "",
    o.idempotent ? "yes" : "no",
    o.description || "",
  ]);
  renderShell(header, nav, section("Registered operation catalog",
    simpleTable(["Operation", "Effect", "Classification", "Idempotent", "Description"], ops)));
}

async function renderConnectors(header, nav) {
  const data = await api("GET", `${flowBase()}/connectors`);
  const rows = (data.connectors || []).map((c) => [
    el("code", {}, c.name),
    c.kind,
    c.endpoint || "",
    (c.allow_hosts || []).join(", "),
    c.secret_env ? `${c.secret_env} (${c.secret_configured ? "set" : "missing"})` : "none",
    `${c.rate_limit_per_min}/min`,
  ]);
  renderShell(header, nav, section("Configured connectors (secrets redacted)",
    simpleTable(["Name", "Kind", "Endpoint", "Allowed Hosts", "Secret Env", "Rate Limit"], rows)));
}

async function renderAudit(header, nav) {
  const data = await api("GET", `${flowBase()}/audit?limit=100`);
  const rows = (data.events || []).map((ev) => [
    whenMs(ev.at_ms),
    `${ev.flow_name} r${ev.flow_revision}`,
    el("code", {}, String(ev.run_id || "").slice(0, 8)),
    ev.kind,
    ev.step_id || "",
    ev.detail || "",
  ]);
  renderShell(header, nav, section("Audit event trail",
    simpleTable(["When", "Workflow", "Run", "Event", "Step", "Detail"], rows)));
}

// ---------------------------------------------------------------- Observatory

async function observatoryView() {
  stopLive();
  state.app = null; state.schema = null; state.entity = null;
  renderShell(el("h1", {}, "Observatory"), el("p", { class: "note" }, "Loading..."));
  const get = (v) => api("GET", `/api/observatory/${v}`);
  const [slo, verify, audit, glass] = await Promise.allSettled([get("slo"), get("verify"), get("audit"), get("breakglass")]);
  const parts = [el("h1", {}, "Observatory")];
  if (slo.status === "rejected") { renderShell(...parts, errorLine(slo.reason)); return; }
  parts.push(section("Service-level objectives",
    simpleTable(["Objective", "Target", "State", "Now"],
      slo.value.data.map((s) => [s.name, s.objective, pill(s.state), s.detail]))));
  if (verify.status === "fulfilled") {
    const v = verify.value;
    parts.push(section("Audit chain",
      el("p", { class: v.ok === false ? "err" : "note" },
        v.ok === false
          ? `Does not verify: ${v.problems.join("; ")}`
          : `Intact: ${v.entries} entries, ${v.anchors_checked} outside anchor(s) checked.`),
      audit.status === "fulfilled"
        ? simpleTable(["#", "When", "Who", "What", "Detail"],
            audit.value.data.slice(0, 15).map((a) => [a.seq, when(a.at), a.actor, a.action, a.detail]))
        : errorLine(audit.reason)));
  }
  if (glass.status === "fulfilled") {
    parts.push(section("Break-glass requests",
      simpleTable(["App", "Tier", "State", "Requested by", "Approved by", "Minutes", "Reason"],
        glass.value.data.slice(0, 15).map((g) => [g.app, g.tier, g.status, g.requester, g.approver || "", g.minutes, g.reason]))));
  }
  renderShell(...parts);
}

// ---------------------------------------------------------------- Entities

function entityMeta() { return state.schema.entities.find((e) => e.path === state.entity); }

function columnsFor(meta) {
  const named = meta.admin.list_columns.filter((c) => meta.fields.some((f) => f.name === c));
  if (named.length) return named;
  return meta.fields.filter((f) => !f.builtin && !f.encrypted).slice(0, 4).map((f) => f.name);
}

async function openEntity(path, after, filter) {
  state.entity = path;
  const meta = entityMeta();
  const q = new URLSearchParams({ "page[size]": "25" });
  if (after) q.set("page[after]", after);
  if (filter && filter.field && filter.value) q.set(`filter[${filter.field}]`, filter.value);
  let page;
  try {
    page = await api("GET", `/api/apps/${encodeURIComponent(state.app)}/${encodeURIComponent(path)}?${q}`);
  } catch (e) { renderShell(errorLine(e)); return; }
  const cols = columnsFor(meta);
  const search = el("input", { type: "text", placeholder: "exact match", "aria-label": "search" });
  const searchField = meta.admin.search_fields[0];
  const bar = el("div", { class: "bar" },
    searchField ? el("span", {}, `Find by ${searchField}:`) : "",
    searchField ? search : "",
    searchField ? el("button", { on: { click: () => openEntity(path, null, { field: searchField, value: search.value }) } }, "Find") : "",
    meta.can.create ? el("button", { on: { click: () => editView(meta, null) } }, "New") : "");
  const table = el("table", {},
    el("thead", {}, el("tr", {}, ...cols.map((c) => el("th", {}, c)))),
    el("tbody", {}, ...page.data.map((row) =>
      el("tr", { class: "row", on: { click: () => editView(meta, row) } },
        ...cols.map((c) => cell(meta, row, c))))));
  const more = page.meta && page.meta.has_more
    ? el("button", { on: { click: () => openEntity(path, page.meta.next_cursor, filter) } }, "Next page") : "";
  renderShell(bar, page.data.length ? table : el("div", { class: "empty" }, "No rows."), more);
}

function cell(meta, row, name) {
  const f = meta.fields.find((x) => x.name === name);
  const v = row[name];
  const td = el("td", { class: f && (f.pii || f.encrypted) ? "masked" : "" });
  td.textContent = v === null || v === undefined ? "" : typeof v === "object" ? JSON.stringify(v) : String(v);
  return td;
}

function editable(f, meta) {
  return !f.builtin && !f.encrypted && f.name !== meta.owner && f.type !== "json" && f.type !== "bytes";
}

function editView(meta, row) {
  const creating = row === null;
  const inputs = new Map();
  const dirty = new Set();
  const out = el("div");
  const rows = [];
  for (const f of meta.fields.filter((x) => editable(x, meta))) {
    let input;
    if (f.type === "bool") {
      input = el("input", { type: "checkbox", checked: !!(row && row[f.name]) });
    } else if (f.type === "int64" || f.type === "decimal_minor") {
      input = el("input", { type: "number", value: row && row[f.name] !== null && row[f.name] !== undefined ? String(row[f.name]) : "" });
    } else {
      input = el("input", { type: "text", value: row && row[f.name] !== null && row[f.name] !== undefined ? String(row[f.name]) : "" });
    }
    input.addEventListener("input", () => dirty.add(f.name));
    input.addEventListener("change", () => dirty.add(f.name));
    inputs.set(f.name, { input, f });
    const extra = [];
    if (f.pii && !creating) {
      extra.push(el("button", {
        type: "button",
        on: {
          click: async () => {
            try {
              const r = await api("POST", `/api/apps/${encodeURIComponent(state.app)}/${encodeURIComponent(meta.path)}/${encodeURIComponent(row.id)}/reveal`, {});
              if (r.data && f.name in r.data) { input.value = r.data[f.name] === null ? "" : String(r.data[f.name]); }
              out.replaceChildren(el("p", { class: "note" }, "Shown once and recorded in the audit log."));
            } catch (e) { out.replaceChildren(errorLine(e)); }
          },
        },
      }, "Reveal"));
    }
    rows.push(el("label", {}, f.pii ? `${f.name} (personal data, masked)` : f.name, input, ...extra));
  }
  const body = () => {
    const values = {};
    for (const name of creating ? inputs.keys() : dirty) {
      const { input, f } = inputs.get(name);
      let v = input.type === "checkbox" ? input.checked : input.value;
      if (f.type === "int64" || f.type === "decimal_minor") v = v === "" ? null : Number(v);
      else if (v === "" && f.nullable) v = null;
      if (creating && v === "") continue;
      values[name] = v;
    }
    return values;
  };
  const buttons = [
    el("button", { type: "submit" }, creating ? "Create" : "Save"),
    el("button", { type: "button", on: { click: () => openEntity(meta.path) } }, "Back"),
  ];
  if (!creating && meta.can.delete) {
    buttons.push(el("button", {
      type: "button",
      on: {
        click: async () => {
          if (!confirm("Delete this record?")) return;
          try {
            await api("DELETE", `/api/apps/${encodeURIComponent(state.app)}/${encodeURIComponent(meta.path)}/${encodeURIComponent(row.id)}`);
            openEntity(meta.path);
          } catch (e) { out.replaceChildren(errorLine(e)); }
        },
      },
    }, "Delete"));
  }
  const form = el("form", {
    on: {
      submit: async (ev) => {
        ev.preventDefault();
        try {
          const base = `/api/apps/${encodeURIComponent(state.app)}/${encodeURIComponent(meta.path)}`;
          if (creating) await api("POST", base, { values: body() });
          else if (!meta.can.update) throw new Error("You may not change this record.");
          else await api("PATCH", `${base}/${encodeURIComponent(row.id)}`, { changes: body(), version: row.version });
          openEntity(meta.path);
        } catch (e) { out.replaceChildren(errorLine(e)); }
      },
    },
  }, ...rows, el("div", { class: "bar" }, ...buttons), out);
  renderShell(el("h1", {}, `${creating ? "New" : "Edit"} ${meta.admin.label || meta.name}`), el("div", { class: "card" }, form));
}

logoutButton.addEventListener("click", async () => {
  stopLive();
  try { await api("POST", "/api/logout", {}); } catch { /* already out */ }
  csrf = ""; who.textContent = ""; logoutButton.hidden = true;
  loginView("Signed out.");
});

(async () => {
  await loadBranding();
  try { start(await api("GET", "/api/me")); } catch { loginView(); }
})();
