"use strict";
// Umbra UI. All text goes in through textContent; no HTML from data is ever parsed.

const $ = (s) => document.querySelector(s);
const SEVS = ["critical", "high", "medium", "low"];
const RANK = { critical: 4, high: 3, medium: 2, low: 1 };
const PAGES = { overview: "Overview", issues: "Issues", zones: "Zones", compliance: "Compliance", signatures: "WAF signatures", exceptions: "Exceptions", dns: "DNS records", scans: "Scans", cleanup: "Scan cleanup", settings: "Settings" };
const S = { state: null, cat: null, details: {}, detailsFor: null, page: "overview", zone: "", sel: null, f: { q: "", sev: null, dom: null, status: "", fw: "" }, pf: {}, pollT: 0 };
// pf holds the extra filters of each page (pf[page][key]); they persist while moving between pages.
const pf = (k) => ((S.pf[S.page] || {})[k] ?? "");
const setPf = (k, v) => { (S.pf[S.page] ||= {})[k] = v; };

function el(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === "class") e.className = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (k === "dataset") Object.assign(e.dataset, v);
    else e.setAttribute(k, v === true ? "" : v);
  }
  for (const c of kids.flat()) {
    if (c == null || c === false) continue;
    e.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return e;
}
const clear = (e) => { e.replaceChildren(); return e; };
const fmtTime = (t) => { if (!t) return "-"; const d = new Date(t); return isNaN(d) ? String(t) : d.toLocaleString(); };
const sevEl = (s) => el("span", { class: "sev " + s }, s);
const stEl = (s) => el("span", { class: "st " + s, title: s, "aria-label": s });
const tag = (cls, txt) => el("span", { class: "tag " + cls }, txt);

async function api(path, body) {
  const opt = body === undefined ? {} : { method: "POST", headers: { "X-Umbra": "1", "Content-Type": "application/json" }, body: JSON.stringify(body) };
  const r = await fetch(path, opt);
  let j = null;
  try { j = await r.json(); } catch { /* not json */ }
  if (!r.ok) throw new Error((j && j.error) || r.status + " " + r.statusText);
  return j;
}
function toast(msg) {
  const t = $("#toast");
  t.textContent = msg; t.hidden = false;
  clearTimeout(toast.t); toast.t = setTimeout(() => (t.hidden = true), 3500);
}

// ---------- data ----------
const snap = () => S.state && S.state.snapshot;
const allZones = () => (snap() && snap().zones) || [];
// The zone switcher scopes every page: one zone, or all zones plus account-level controls.
const zones = () => allZones().filter((z) => !S.zone || z.name === S.zone);
const accounts = () => (S.zone ? [] : (snap() && snap().accounts) || []);
// History entries scoped to the selected zone (per-zone counts are recorded from this version on).
const scopedHistory = (es) => !S.zone ? es : es.filter((e) => e.zone_counts && e.zone_counts[S.zone]).map((e) => ({ ...e, fail: e.zone_counts[S.zone][0], partial: e.zone_counts[S.zone][1] }));
const scopeQS = () => (S.zone ? "?zone=" + encodeURIComponent(S.zone) : "");
function nav(page) { const h = "#" + page + scopeQS(); if (location.hash === h) route(); else location.hash = h; }
function parseHash() {
  const [p, qs] = location.hash.slice(1).split("?");
  return { page: PAGES[p] ? p : "overview", zone: new URLSearchParams(qs || "").get("zone") || "" };
}
const allResults = () => [...accounts().flatMap((a) => a.results || []), ...zones().flatMap((z) => z.results || [])];
const isOpen = (r) => r.status === "fail" || r.status === "partial";
const ctl = (id) => (S.cat && S.cat.controls.find((c) => c.id === id)) || { why: "", fix: "", severity: "low" };
const scopeName = (r) => r.zone || r.account || "account";
const issueTitle = (r) => r.issue || r.title;

// Change tracking: keys match the server's control|zone or control|@account.
const rkey = (r) => r.control + "|" + (r.zone || "@" + r.account);
const changes = () => (snap() && snap().changes) || null;
const hasPrev = () => !!(changes() && changes().since);
// A result of a control whose logic changed in Umbra is not "new": the configuration did not change.
const updated = (id) => hasPrev() && (changes().updated || []).includes(id);
const isNew = (r) => hasPrev() && !updated(r.control) && changes().new.includes(rkey(r));
const firstSeen = (r) => changes() && changes().first_seen[rkey(r)];
const inScope = (key) => { const sc = key.split("|")[1]; return !S.zone || sc === S.zone; };
const fmtDay = (t) => new Date(t).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
const daysSince = (t) => Math.max(0, Math.round((Date.parse(snap().finished) - Date.parse(t)) / 864e5));
function sinceEl(r) {
  if (isNew(r)) return tag("new", "New");
  const t = firstSeen(r);
  if (!t || !hasPrev()) return null;
  const d = daysSince(t);
  return el("span", { class: "since", title: "Open since " + fmtTime(t) }, d ? "open " + d + (d === 1 ? " day" : " days") : "open since " + fmtDay(t));
}

// Issues are controls that fail or partly fail, grouped across zones.
function issues() {
  const m = new Map();
  for (const r of allResults().filter(isOpen)) {
    if (!m.has(r.control)) m.set(r.control, { id: r.control, title: issueTitle(r), control: r.title, domain: r.domain, severity: r.severity, occ: [] });
    m.get(r.control).occ.push(r);
  }
  return [...m.values()].sort((a, b) => RANK[b.severity] - RANK[a.severity] || b.occ.length - a.occ.length || a.id.localeCompare(b.id));
}

// Zone details (deployments, DNS, settings) are fetched once per scan, only when a page needs them.
async function loadDetails() {
  const sn = snap();
  if (!sn || S.detailsFor === sn.finished) return;
  const out = {};
  await Promise.all(zones().map(async (z) => { try { out[z.id] = await api("api/zone?id=" + encodeURIComponent(z.id)); } catch { /* skip */ } }));
  S.details = out; S.detailsFor = sn.finished;
}
const details = () => Object.values(S.details).filter((z) => !S.zone || z.name === S.zone);

function signatures() {
  const out = [];
  for (const z of details()) for (const d of z.deployments || []) {
    for (const [k, list] of [["off", d.off_override], ["log", d.log_only], ["def", d.off_default]])
      for (const s of list || []) out.push({ ...s, k, zone: z.name, ruleset: d.name, scope: d.scope });
  }
  return out;
}
function exceptions() {
  const out = [];
  for (const z of zones()) {
    for (const s of z.skips || []) out.push({ kind: "Skip rule", zone: z.name, desc: s.description, match: s.expression, bypass: (s.skips || []).join(", "), broad: s.broad, scope: s.scope });
    for (const a of z.allow || []) out.push({ kind: "IP Access allow", zone: z.name, desc: a.notes, match: a.configuration.target + " = " + a.configuration.value, bypass: "WAF, rate limiting, custom rules", broad: a.configuration.target !== "ip", scope: a.scope.type });
  }
  return out;
}

// ---------- state & polling ----------
async function poll() {
  clearTimeout(S.pollT);
  try {
    const st = await api("api/state");
    const prev = snap() && snap().finished;
    S.state = st;
    renderStatus();
    if ((snap() && snap().finished) !== prev) { S.sel = null; await render(); }
  } catch (e) {
    $("#scanStatus").textContent = "Umbra is not reachable: " + e.message;
  }
  S.pollT = setTimeout(poll, S.state && S.state.scanning ? 1500 : 15000);
}

function renderStatus() {
  const st = S.state, sn = snap();
  $("#demoTag").hidden = !st.demo;
  $("#btnScan").disabled = st.scanning;
  $("#scanStatus").textContent = st.scanning ? "Scanning… " + (st.progress || "") : sn ? "" : "No scan yet";
  const tk = sn && sn.token;
  const errs = [...((sn && sn.errors) || []), ...(tk && tk.write ? tk.warnings.filter((w) => w.includes("edit")) : [])];
  $("#errBanner").hidden = !errs.length;
  $("#errBanner").textContent = errs.join("\n");
  renderScope();
  $("#foot").textContent = sn ? "Last scan " + fmtTime(sn.finished) : "";
  $("#nIssues").textContent = issues().length || "";
  $("#nZones").textContent = zones().length || "";
  $("#nExc").textContent = exceptions().length || "";
}

function renderScope() {
  const all = allZones(), sel = $("#zoneSel"), acc = ((snap() && snap().accounts) || []).map((a) => a.name).join(", ");
  $("#acctName").textContent = acc || "No scan yet";
  $("#body").classList.toggle("scoped", !!S.zone);
  const opts = ["", ...all.map((z) => z.name).sort()];
  if (sel.options.length !== opts.length || [...sel.options].some((o, i) => o.value !== opts[i])) {
    sel.replaceChildren(...opts.map((v) => el("option", { value: v }, v || "All zones (" + all.length + ")")));
  }
  if (S.zone && !all.some((z) => z.name === S.zone)) S.zone = "";
  sel.value = S.zone;
  document.querySelectorAll(".side a[data-page]").forEach((a) => a.setAttribute("href", "#" + a.dataset.page + scopeQS()));
  $("#btnReport").setAttribute("href", "report.html" + scopeQS());
  $("#btnCSV").setAttribute("href", "api/results.csv" + (S.zone ? "?zone=" + encodeURIComponent(S.zone) : ""));
  $("#scope").textContent = S.zone ? S.zone : "";
  $("#scope").hidden = !S.zone;
}

// ---------- routing ----------
function setTitle() { $("#title").textContent = PAGES[S.page]; document.title = PAGES[S.page] + " - Umbra"; }
async function route() {
  const h = parseHash();
  if (h.page !== S.page) $("#list").scrollTop = 0;
  S.page = h.page;
  if (h.zone !== S.zone) { S.zone = h.zone; S.f.q = ""; }
  S.sel = null;
  if (S.state) renderStatus();
  document.querySelectorAll(".side a").forEach((a) => a.classList.toggle("on", a.dataset.page === S.page));
  setTitle();
  await render();
}

async function render() {
  await loadDetails();
  $("#nSigs").textContent = signatures().filter((s) => s.k !== "def").length || "";
  renderTools();
  renderList();
  renderDetail();
}

// ---------- toolbar ----------
function renderTools() {
  const t = clear($("#tools")), f = S.f;
  if (["overview", "cleanup", "settings"].includes(S.page)) return;
  if (S.page === "scans") {
    chipRow(t, "days", [["30", "Last 30 days"], ["90", "Last 90 days"], ["365", "Last year"]]);
    return;
  }
  if (S.page === "compliance") {
    const fws = (S.cat && S.cat.frameworks) || [];
    if (!f.fw) f.fw = fws[0];
    for (const fw of fws) t.append(el("button", { type: "button", class: "chip" + (f.fw === fw ? " on" : ""), "aria-pressed": String(f.fw === fw), onclick: () => { f.fw = fw; render(); } }, fw));
    const q0 = el("input", { type: "search", placeholder: "Filter requirements…", "aria-label": "Search", value: f.q });
    q0.addEventListener("input", () => { f.q = q0.value.toLowerCase(); renderList(); });
    t.append(el("span", { class: "gap" }), q0, el("span", { class: "gap" }),
      selectF("state", "State", [["", "Any state"], ["open", "Failing or partial"], ["fail", "Failing"], ["partial", "Partial"], ["met", "Met"], ["unknown", "Not measured"], ["na", "Not applicable"]]));
    return;
  }
  const q = el("input", { type: "search", placeholder: S.page === "issues" ? "Search issues, zones, hosts, rule IDs…" : "Filter…", "aria-label": "Search", value: f.q });
  q.addEventListener("input", () => { f.q = q.value.toLowerCase(); renderList(); });
  t.append(q);
  pageFilters(t);
  if (S.page !== "issues") return;
  const is = issues();
  for (const s of SEVS) t.append(el("button", { type: "button", class: "chip fig " + s + (f.sev === s ? " on" : ""), "aria-pressed": String(f.sev === s), onclick: () => { f.sev = f.sev === s ? null : s; render(); } }, el("span", {}, s), el("i", {}, " · "), el("b", {}, is.filter((i) => i.severity === s).length)));
  t.append(el("span", { class: "gap" }));
  for (const d of ((S.cat && S.cat.domains) || []).filter((d) => !(S.zone && acctDomain(S.cat, d)))) t.append(el("button", { type: "button", class: "chip" + (f.dom === d ? " on" : ""), "aria-pressed": String(f.dom === d), onclick: () => { f.dom = f.dom === d ? null : d; render(); } }, d));
  const ss = el("select", { "aria-label": "Status" }, el("option", { value: "" }, "Failing and partial"), el("option", { value: "fail" }, "Failing only"), el("option", { value: "partial" }, "Partial only"), hasPrev() ? el("option", { value: "new" }, "New since last scan") : null);
  ss.value = f.status; ss.addEventListener("change", () => { f.status = ss.value; renderList(); });
  t.append(el("span", { class: "gap" }), ss);
}

// chipRow adds single-choice toggle chips for a page filter; opts are [value, label, count?].
function chipRow(t, key, opts) {
  t.append(el("span", { class: "gap" }));
  for (const [v, label, n] of opts) {
    const on = pf(key) === v;
    t.append(el("button", { type: "button", class: "chip" + (on ? " on" : ""), "aria-pressed": String(on), onclick: () => { setPf(key, on ? "" : v); render(); } }, label + (n != null ? " · " + n : "")));
  }
}
// selectF is a dropdown page filter; the first option ("") means no filter.
function selectF(key, label, opts) {
  const sel = el("select", { "aria-label": label }, opts.map(([v, txt]) => el("option", { value: v }, txt)));
  sel.value = opts.some(([v]) => v === pf(key)) ? pf(key) : "";
  sel.addEventListener("change", () => { setPf(key, sel.value); renderList(); });
  return sel;
}
const uniq = (xs) => [...new Set(xs.filter(Boolean))].sort();
const zoneSevs = (z) => new Set((z.results || []).filter(isOpen).map((r) => r.severity || ctl(r.control).severity));
const originState = (z) => { const o4 = resOf(z, "ORG-04"), o3 = resOf(z, "ORG-03"); return o4 && o4.status === "fail" ? "direct" : o3 && o3.status === "pass" ? "auth" : "unauth"; };
const wafState = (z) => {
  const d = S.details[z.id];
  if (d && (d.deployments || []).length) return d.deployments.some((x) => x.ruleset_off || x.ruleset_log || x.bypassed) ? "weak" : d.deployments.some((x) => x.active < x.total) ? "partial" : "full";
  return (resOf(z, "WAF-01") || {}).status === "fail" ? "none" : "";
};

// pageFilters adds the filters that fit the current page, next to the search box.
function pageFilters(t) {
  const gap = () => el("span", { class: "gap" });
  if (S.page === "zones") {
    const zs = zones();
    chipRow(t, "sev", SEVS.map((s) => [s, "has " + s, zs.filter((z) => zoneSevs(z).has(s)).length]));
    t.append(gap(), selectF("origin", "Origin", [["", "Any origin"], ["direct", "Answers directly"], ["unauth", "Not authenticated"], ["auth", "Authenticated"]]),
      selectF("waf", "Managed WAF", [["", "Any WAF state"], ["none", "Not deployed"], ["weak", "Off or log only"], ["partial", "Some signatures not blocking"], ["full", "All blocking"]]),
      selectF("plan", "Plan", [["", "Any plan"], ...uniq(zs.map((z) => z.plan)).map((p) => [p, p])]));
  } else if (S.page === "signatures") {
    const sg = signatures();
    chipRow(t, "k", [["off", "Disabled", sg.filter((x) => x.k === "off").length], ["log", "Log only", sg.filter((x) => x.k === "log").length], ["def", "Off by default", sg.filter((x) => x.k === "def").length]]);
    t.append(gap(), selectF("ruleset", "Ruleset", [["", "Any ruleset"], ...uniq(sg.map((x) => x.ruleset)).map((r) => [r, r])]),
      selectF("why", "Decided by", [["", "Any reason"], ...uniq(sg.map((x) => x.why)).map((r) => [r, r])]));
  } else if (S.page === "exceptions") {
    const ex = exceptions();
    chipRow(t, "kind", uniq(ex.map((e) => e.kind)).map((k) => [k, k, ex.filter((e) => e.kind === k).length]));
    t.append(gap(), selectF("broad", "Breadth", [["", "Broad and narrow"], ["broad", "Broad only"], ["narrow", "Narrow only"]]));
  } else if (S.page === "dns") {
    const rs = details().flatMap((z) => z.dns || []);
    t.append(gap(), selectF("type", "Record type", [["", "All types"], ...uniq(rs.map((r) => r.type)).map((v) => [v, v + " · " + rs.filter((r) => r.type === v).length])]),
      selectF("proxy", "Proxy", [["", "Proxied and DNS only"], ["on", "Proxied"], ["off", "DNS only"]]));
  }
}

const match = (q, ...parts) => !q || parts.join(" ").toLowerCase().includes(q);
// table aligns a header right when the first row's cell in that column is numeric.
const table = (heads, tb) => {
  const ths = heads.map((h) => el("th", {}, h)), first = tb && tb.querySelector && tb.querySelector("tr");
  if (first) [...first.children].forEach((td, i) => { if (ths[i] && td.classList.contains("num")) ths[i].classList.add("num"); });
  return el("table", { class: "tbl" }, el("thead", {}, el("tr", {}, ths)), tb);
};

// ---------- pages ----------
function renderList() {
  const L = clear($("#list")), q = S.f.q;
  if (!snap() && S.page !== "settings" && S.page !== "cleanup") {
    L.append(el("div", { class: "empty" }, S.state && S.state.scanning ? "First scan in progress…" : "No scan yet. Press Scan now."));
    return;
  }
  ({ overview: pageOverview, issues: pageIssues, zones: pageZones, compliance: pageCompliance, signatures: pageSigs, exceptions: pageExc, dns: pageDNS, scans: pageScans, cleanup: pageCleanup, settings: pageSettings })[S.page](L, q);
}

function pageIssues(L, q) {
  const f = S.f;
  const list = issues().map((i) => ({ ...i, occ: i.occ.filter((o) => !f.status || (f.status === "new" ? isNew(o) : o.status === f.status)) }))
    .filter((i) => i.occ.length && (!f.sev || i.severity === f.sev) && (!f.dom || i.domain === f.dom) &&
      match(q, i.id, i.title, i.control, ...i.occ.map((o) => scopeName(o) + " " + o.evidence + " " + (o.items || []).join(" "))));
  if (!list.length) { L.append(el("div", { class: "empty" }, issues().length ? "No issues match these filters." : "No open issues.")); return; }
  for (const d of S.cat.domains) {
    const g = list.filter((i) => i.domain === d);
    if (!g.length) continue;
    L.append(el("div", { class: "grp" }, d, el("span", { class: "pill" }, g.length)));
    for (const i of g) {
      const names = i.occ.map(scopeName);
      const st = i.occ.some((o) => o.status === "fail") ? "fail" : "partial";
      L.append(el("button", { type: "button", class: "row" + (S.sel && S.sel.issue === i.id ? " sel" : ""), onclick: () => select({ issue: i.id }) },
        stEl(st), el("span", { class: "id" }, i.id),
        el("span", {}, el("div", { class: "tt" }, i.title, i.occ.some(isNew) ? tag("new", "New") : null), el("div", { class: "sub" }, i.occ[0].evidence)),
        el("span", { class: "zs" }, names.slice(0, 3).map((n) => el("span", { class: "z" }, n)), names.length > 3 ? el("span", { class: "z" }, "+" + (names.length - 3)) : null),
        sevEl(i.severity)));
    }
  }
}

function sevCounts(rs) {
  const box = el("span", { class: "sevs" });
  for (const s of SEVS) { const n = rs.filter((r) => r.severity === s).length; if (n) box.append(el("span", { class: "sev " + s }, n)); }
  if (!box.childNodes.length) box.append(el("span", { class: "muted" }, "none"));
  return box;
}
const resOf = (z, id) => (z.results || []).find((r) => r.control === id);

function pageZones(L, q) {
  const tb = el("tbody");
  const nOpen = (z) => (z.results || []).filter(isOpen).length;
  const sev = pf("sev"), og = pf("origin"), wf = pf("waf"), pl = pf("plan");
  const zl = zones().filter((z) => match(q, z.name, z.plan) && (!sev || zoneSevs(z).has(sev)) && (!og || originState(z) === og) && (!wf || wafState(z) === wf) && (!pl || z.plan === pl));
  if (!zl.length) { L.append(el("div", { class: "empty" }, "No zones match these filters.")); return; }
  for (const z of zl.sort((a, b) => nOpen(b) - nOpen(a))) {
    const d = S.details[z.id];
    const waf = d && (d.deployments || []).length
      ? d.deployments.map((x) => x.ruleset_off ? "off" : x.bypassed ? "skipped" : x.ruleset_log ? "log only" : x.active + "/" + x.total).join(" · ")
      : (resOf(z, "WAF-01") || {}).status === "fail" ? "not deployed" : "-";
    const o4 = resOf(z, "ORG-04"), o3 = resOf(z, "ORG-03");
    const origin = o4 && o4.status === "fail" ? tag("bad", "Answers directly") : o3 && o3.status === "pass" ? tag("ok", "Authenticated") : tag("warn", "Not authenticated");
    tb.append(el("tr", { class: "click", onclick: () => select({ zone: z.id }) },
      el("td", {}, el("button", { type: "button", class: "linkbtn", onclick: (e) => { e.stopPropagation(); select({ zone: z.id }); } }, z.name), el("div", { class: "sub" }, z.plan + (z.paused ? " · paused" : ""))),
      el("td", {}, sevCounts((z.results || []).filter(isOpen))), el("td", {}, waf), el("td", {}, origin),
      el("td", { class: "num" }, z.records + " / " + z.proxied)));
  }
  L.append(table(["Zone", "Open issues", "Managed WAF (blocking/total)", "Origin", "Records / proxied"], tb));
}

// longTable renders rows in numbered pages of 100 with a count line, so accounts with
// thousands of records stay responsive.
function longTable(L, headers, rows, rowEl, noun) {
  const PAGE = 100, pages = Math.max(1, Math.ceil(rows.length / PAGE));
  const info = el("div", { class: "tcount muted small" }), tb = el("tbody"), pager = el("nav", { class: "pager", "aria-label": "Pages" });
  const t = table(headers, tb);
  const show = (n, scroll) => {
    tb.replaceChildren(...rows.slice((n - 1) * PAGE, n * PAGE).map(rowEl));
    info.textContent = rows.length + " " + noun + (pages > 1 ? " · " + ((n - 1) * PAGE + 1) + "–" + Math.min(n * PAGE, rows.length) : "");
    pager.replaceChildren();
    if (pages > 1) {
      const btn = (label, to, extra = {}) => el("button", { type: "button", class: "pg" + (to === n && typeof label === "number" ? " on" : ""), disabled: to < 1 || to > pages || (to === n && typeof label === "number"), onclick: () => show(to, true), ...extra }, String(label));
      pager.append(btn("‹", n - 1, { "aria-label": "Previous page" }));
      // first, last, and two pages around the current one; gaps become "…"
      let last = 0;
      for (let k = 1; k <= pages; k++) {
        if (k !== 1 && k !== pages && Math.abs(k - n) > 2) continue;
        if (k - last > 1) pager.append(el("span", { class: "gap" }, "…"));
        pager.append(btn(k, k, k === n ? { "aria-current": "page" } : {}));
        last = k;
      }
      pager.append(btn("›", n + 1, { "aria-label": "Next page" }));
    }
    if (scroll) info.scrollIntoView({ block: "start" });
  };
  show(1, false);
  L.append(info, t, pager);
}

function pageSigs(L, q) {
  const label = { off: ["bad", "Disabled"], log: ["warn", "Log only"], def: ["mute", "Off by default"] };
  const all = signatures(), k = pf("k"), rsf = pf("ruleset"), why = pf("why");
  const list = all.filter((s) => match(q, s.description, s.id, s.zone, s.ruleset, (s.tags || []).join(" "), s.why) && (!k || s.k === k) && (!rsf || s.ruleset === rsf) && (!why || s.why === why));
  if (!list.length) { L.append(el("div", { class: "empty" }, all.length ? "No signatures match these filters." : "Every deployed managed signature is enabled and blocking.")); return; }
  longTable(L, ["State", "Signature", "Ruleset", "Zone", "Decided by"], list, (s) => el("tr", {},
    el("td", {}, tag(...label[s.k])),
    el("td", {}, el("b", {}, s.description), el("div", { class: "sub mono" }, s.id), (s.tags || []).length ? el("div", { class: "sub" }, s.tags.join(", ")) : null),
    el("td", {}, s.ruleset, el("div", { class: "sub" }, s.scope)), el("td", {}, s.zone), el("td", {}, s.why)),
    "signatures (" + ["off", "log", "def"].map((k) => list.filter((x) => x.k === k).length + " " + label[k][1].toLowerCase()).join(" · ") + ")");
}

function pageExc(L, q) {
  const all = exceptions(), kind = pf("kind"), br = pf("broad");
  const list = all.filter((e) => match(q, e.kind, e.zone, e.desc, e.match, e.bypass) && (!kind || e.kind === kind) && (!br || (br === "broad") === !!e.broad));
  if (!list.length) { L.append(el("div", { class: "empty" }, all.length ? "No exceptions match these filters." : "No skip rules or IP Access allow rules that bypass security.")); return; }
  longTable(L, ["Type", "Zone", "Description", "Matches", "Bypasses", "Scope"], list, (e) => el("tr", {}, el("td", {}, e.kind), el("td", {}, e.zone, el("div", { class: "sub" }, e.scope)), el("td", {}, e.desc || "-"),
    el("td", {}, el("code", {}, e.match)), el("td", {}, e.bypass), el("td", {}, e.broad ? tag("bad", "Broad") : tag("mute", "Narrow"))), "exceptions");
}

function pageDNS(L, q) {
  const rows = details().flatMap((z) => (z.dns || []).map((r) => ({ ...r, zone: z.name }))).filter((r) => match(q, r.zone, r.type, r.name, r.content) && (!pf("type") || r.type === pf("type")) && (!pf("proxy") || (pf("proxy") === "on") === !!r.proxied));
  longTable(L, ["Zone", "Type", "Name", "Content", "Proxy"], rows, (r) => el("tr", {}, el("td", {}, r.zone), el("td", {}, r.type), el("td", {}, r.name),
    el("td", { class: "dnsc" }, el("code", { title: r.content }, r.content.length > 64 ? r.content.slice(0, 64) + "…" : r.content)),
    el("td", {}, r.proxied ? tag("ok", "Proxied") : tag("mute", "DNS only"))), "records");
}

async function pageScans(L) {
  const box = el("div", { class: "empty" }, "Loading…");
  L.append(box);
  let es = [];
  try { es = scopedHistory((await api("api/history")).entries || []); } catch (e) { box.textContent = e.message; return; }
  if (!es.length) { box.textContent = "No scans recorded yet."; return; }
  if (pf("days")) { const cut = Date.now() - Number(pf("days")) * 864e5; es = es.filter((e) => new Date(e.time).getTime() >= cut); }
  if (!es.length) { box.textContent = "No scans in this period."; return; }
  const max = Math.max(1, ...es.map((e) => (e.fail || 0) + (e.partial || 0)));
  const tb = el("tbody");
  for (const e of es.slice().reverse()) {
    const bf = el("span", { class: "bar-mini" }), bp = el("span", { class: "bar-mini partial" });
    bf.style.width = ((e.fail || 0) / max) * 160 + "px";
    bp.style.width = ((e.partial || 0) / max) * 160 + "px";
    tb.append(el("tr", {}, el("td", {}, fmtTime(e.time)), el("td", {}, bf, bp), el("td", { class: "num" }, e.fail ?? "-"), el("td", { class: "num" }, e.partial ?? "-"),
      el("td", { class: "num" }, e.coverage != null ? e.coverage + "%" : "-")));
  }
  box.replaceWith(table(["Scan", "Open results", "Failing", "Partial", "Coverage"], tb));
}

// confirmBtn asks for a second click before running act; the first click arms it for 5 seconds.
function confirmBtn(label, confirmLabel, act) {
  const b = el("button", { type: "button", class: "btn danger" }, label);
  let armed = 0;
  b.addEventListener("click", async () => {
    const lbl = typeof label === "function" ? label() : label;
    if (!armed) {
      armed = setTimeout(() => { armed = 0; b.textContent = typeof label === "function" ? label() : label; b.classList.remove("armed"); }, 5000);
      b.textContent = typeof confirmLabel === "function" ? confirmLabel() : confirmLabel; b.classList.add("armed");
      return;
    }
    clearTimeout(armed); armed = 0; b.classList.remove("armed"); b.disabled = true;
    try { await act(); } finally { b.disabled = false; b.textContent = lbl; }
  });
  if (typeof label === "function") b.textContent = label();
  return b;
}

// Scan cleanup removes entries from the local scan history file (never anything in Cloudflare).
async function pageCleanup(L) {
  const box = el("div", { class: "empty" }, "Loading…");
  L.append(box);
  let es = [];
  try { es = (await api("api/history")).entries || []; } catch (e) { box.textContent = e.message; return; }
  const demo = S.state && S.state.demo;
  const del = async (body) => {
    try {
      const r = await api("api/history/delete", body);
      toast(r.deleted ? r.deleted + (r.deleted === 1 ? " scan deleted" : " scans deleted") : "No scans matched");
    } catch (e) { toast(e.message); }
    renderList();
  };
  const note = el("p", { class: "muted" }, "Deletes entries from the local scan history file only (counts and open-result IDs used for the trend, “new since last scan” and “open since”). Nothing in Cloudflare is changed. Results of the scan shown now stay in memory until the next scan.",
    S.zone ? " This page lists the scans of all zones; the zone filter does not apply." : null);
  if (demo) note.append(" Demo data has no history file, so nothing can be deleted.");

  // Older than N days
  const age = el("select", { "aria-label": "Age" }, ...[30, 90, 180, 365].map((d) => el("option", { value: String(d) }, "Older than " + d + " days")));
  age.value = "90";
  const olderCount = () => { const cut = Date.now() - Number(age.value) * 864e5; return es.filter((e) => new Date(e.time).getTime() < cut).length; };
  const ageInfo = el("span", { class: "muted" });
  const ageBtn = confirmBtn(() => "Delete " + olderCount() + " scans", () => "Click again to delete " + olderCount() + " scans", () => del({ older_than_days: Number(age.value) }));
  const ageSync = () => { const n = olderCount(); ageInfo.textContent = n + " of " + es.length + " scans match"; ageBtn.textContent = "Delete " + n + " scans"; ageBtn.disabled = demo || !n; };
  age.addEventListener("change", ageSync);
  ageSync();

  const head = el("div", { class: "set" }, el("div", { class: "card" }, el("h2", {}, "Delete old scans"),
    el("div", { class: "cleanup-row" }, age, ageBtn, ageInfo), note));
  if (!es.length) { box.replaceWith(head, el("div", { class: "empty" }, "No scans recorded yet.")); return; }

  // Pick individual scans
  const picked = new Set();
  const selBtn = confirmBtn(() => "Delete " + picked.size + " selected", () => "Click again to delete " + picked.size + " selected", () => del({ times: [...picked] }));
  const all = el("input", { type: "checkbox", "aria-label": "Select all scans" });
  const boxes = [];
  const sync = () => { selBtn.textContent = "Delete " + picked.size + " selected"; selBtn.disabled = demo || !picked.size; all.checked = picked.size === es.length; all.indeterminate = picked.size > 0 && picked.size < es.length; };
  all.addEventListener("change", () => { for (const [cb, t] of boxes) { cb.checked = all.checked; if (all.checked) picked.add(t); else picked.delete(t); } sync(); });
  const latest = es[es.length - 1].time;
  const tb = el("tbody");
  for (const e of es.slice().reverse()) {
    const cb = el("input", { type: "checkbox", "aria-label": "Select scan " + fmtTime(e.time) });
    cb.addEventListener("change", () => { if (cb.checked) picked.add(e.time); else picked.delete(e.time); sync(); });
    boxes.push([cb, e.time]);
    const days = Math.floor((Date.now() - new Date(e.time).getTime()) / 864e5);
    tb.append(el("tr", {}, el("td", {}, cb), el("td", {}, fmtTime(e.time), e.time === latest ? el("span", { class: "muted" }, " · latest") : null),
      el("td", { class: "num" }, days < 1 ? "today" : days + " d"), el("td", { class: "num" }, e.fail ?? "-"), el("td", { class: "num" }, e.partial ?? "-"),
      el("td", { class: "num" }, e.coverage != null ? e.coverage + "%" : "-")));
  }
  sync();
  const t = table([all, "Scan", "Age", "Failing", "Partial", "Coverage"], tb);
  t.classList.add("cleanup-tbl");
  head.append(el("div", { class: "card flush" }, el("h2", {}, "Pick scans"),
    el("div", { class: "cleanup-bar" }, selBtn, el("span", { class: "muted" }, es.length + " scans in history" + (es.length >= 200 ? " (newest 200 shown; use “Older than” for the rest)" : ""))), t));
  box.replaceWith(head);
}

// acctDomain reports whether every control of an area is account-level (hidden in a zone view).
function acctDomain(cat, d) { const cs = cat.controls.filter((c) => c.domain === d); return cs.length > 0 && cs.every((c) => c.account); }

async function pageSettings(L) {
  const root = document.documentElement;
  const th = el("select", { "aria-label": "Mode" }, el("option", { value: "" }, "Follow the system"), el("option", { value: "light" }, "Day"), el("option", { value: "dark" }, "Night"));
  th.value = Mode.saved();
  th.addEventListener("change", () => Mode.set(th.value));
  const dn = el("select", { "aria-label": "Density" }, el("option", { value: "normal" }, "Normal"), el("option", { value: "compact" }, "Compact"));
  dn.value = root.dataset.density;
  dn.addEventListener("change", () => { root.dataset.density = dn.value; localStorage.setItem("umbra-density", dn.value); });
  const kv = el("div", { class: "kv" });
  try {
    const info = await api("api/info"), onoff = (v) => (v ? "on" : "off");
    const rows = [["Version", info.version], ["Cloudflare API host", info.api_host], ["Config file", info.config],
      ["History file", info.history_log || "not written (demo)"], ["Activity log", info.activity_log || "not written (demo)"],
      ["Scheduled scans", info.scan_interval > 0 ? "every " + info.scan_interval + " min" : "off (start-up and on demand)"],
      ["DNS resolution checks", onoff(info.resolve_dns)], ["Origin probe", onoff(info.origin_probe)], ["Demo data", info.demo ? "yes" : "no"], ["OS", info.os]];
    for (const [k, v] of rows) kv.append(el("span", { class: "k" }, k), el("span", {}, String(v ?? "-")));
  } catch { /* ignore */ }
  L.append(el("div", { class: "set" },
    el("div", { class: "card" }, el("h2", {}, "Appearance"), el("label", {}, "Mode", th), el("label", {}, "Density", dn)),
    el("div", { class: "card" }, el("h2", {}, "Data handling"), kv,
      el("p", { class: "muted" }, "Umbra sends only GET requests and read-only GraphQL queries to the Cloudflare API; anything else is refused before it leaves this machine. Scan results stay on this machine."))));
}


// ---------- compliance ----------
function reqSort(a, b) {
  const pa = a.replace(/^A\./, "").split(".").map(Number), pb = b.replace(/^A\./, "").split(".").map(Number);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) if ((pa[i] || 0) !== (pb[i] || 0)) return (pa[i] || 0) - (pb[i] || 0);
  return 0;
}
function pageCompliance(L, q) {
  const fw = S.f.fw || ((S.cat && S.cat.frameworks) || [])[0];
  const names = (S.cat.requirements || {})[fw] || {};
  const res = allResults();
  const byReq = new Map();
  for (const c of S.cat.controls) for (const id of (c.refs || {})[fw] || []) {
    if (!byReq.has(id)) byReq.set(id, []);
    byReq.get(id).push(c);
  }
  const tb = el("tbody");
  let shown = 0;
  for (const id of [...byReq.keys()].sort(reqSort)) {
    const cs = byReq.get(id);
    if (!match(q, id, names[id], ...cs.map((c) => c.id + " " + c.title))) continue;
    const rs = res.filter((r) => cs.some((c) => c.id === r.control));
    const n = (st) => rs.filter((r) => r.status === st).length;
    const fail = n("fail"), part = n("partial"), pass = n("pass"), unk = n("unknown");
    const sk = fail ? "fail" : part ? "partial" : unk ? "unknown" : pass ? "met" : "na", sf = pf("state");
    if (sf && (sf === "open" ? !(fail || part) : sk !== sf)) continue;
    const state = fail ? tag("bad", "Failing") : part ? tag("warn", "Partial") : unk ? tag("mute", "Not measured") : pass ? tag("ok", "Met") : tag("mute", "Not applicable");
    const chips = el("div", { class: "ctls" }, cs.map((c) => {
      const cr = rs.filter((r) => r.control === c.id), open = cr.filter(isOpen);
      const st = cr.some((r) => r.status === "fail") ? "fail" : open.length ? "partial" : cr.some((r) => r.status === "pass") ? "pass" : "unknown";
      return el(open.length ? "button" : "span", { type: open.length ? "button" : null, class: "ctl-chip " + st, title: c.title, onclick: open.length ? () => openIssue(c.id) : null }, stEl(st), c.id);
    }));
    tb.append(el("tr", {}, el("td", { class: "mono nowrap" }, id), el("td", {}, names[id] || ""), el("td", {}, chips), el("td", {}, state),
      el("td", { class: "num" }, fail || "–"), el("td", { class: "num" }, part || "–"), el("td", { class: "num" }, pass || "–")));
    shown++;
  }
  if (!shown) { L.append(el("div", { class: "empty" }, "No requirements match.")); return; }
  L.append(table(["Requirement", "", "Controls", "State", "Failing", "Partial", "Pass"], tb),
    el("p", { class: "muted small pad" }, "Indicative mapping of Umbra controls to " + fw + " requirements. It shows where a Cloudflare setting supports a requirement; it is not a statement of compliance."));
}

// ---------- overview ----------
const SVG = "http://www.w3.org/2000/svg";
const svg = (tag, attrs) => { const e = document.createElementNS(SVG, tag); for (const [k, v] of Object.entries(attrs || {})) e.setAttribute(k, v); return e; };
function openIssue(id) { S.sel = { issue: id }; nav("issues"); }
function openZone(id) { S.sel = { zone: id }; if (S.page === "zones") { renderList(); renderDetail(); } else { nav("zones"); } }

// shortList shows one or two names, then "+N".
const shortList = (xs) => (xs.length > 2 ? xs[0] + " +" + (xs.length - 1) : xs.join(", "));
function tile(label, value, sub, onclick, tone) {
  return el(onclick ? "button" : "div", { type: onclick ? "button" : null, class: "tile" + (tone ? " " + tone : ""), onclick },
    el("span", { class: "tl", title: label }, label), el("b", {}, value), el("span", { class: "ts", title: sub }, sub));
}
function stackBar(parts, max) {
  const track = el("div", { class: "stack" });
  for (const [cls, n, title] of parts) if (n) { const seg = el("span", { class: "seg " + cls, title: title + ": " + n }); seg.style.width = (n / max) * 100 + "%"; track.append(seg); }
  return track;
}
function legend(items) { return el("div", { class: "legend" }, items.map(([cls, t]) => el("span", {}, el("i", { class: "seg " + cls }), t))); }

async function pageOverview(L) {
  const is = issues(), res = allResults(), open = res.filter(isOpen);
  const zs = zones(), sigs = signatures(), exc = exceptions();
  const zonesHit = new Set(open.filter((r) => r.zone && RANK[r.severity] >= 3).map((r) => r.zone)).size;
  const notBlocking = sigs.filter((s) => s.k !== "def");
  const exposed = res.filter((r) => (r.control === "ORG-02" || r.control === "ORG-04") && r.status === "fail");
  const unknown = res.filter((r) => r.status === "unknown").length;

  const g = el("div", { class: "dash" });
  g.append(el("div", { class: "tiles" },
    tile("High-risk zones", zonesHit + " / " + zs.length, "critical or high", () => nav("zones")),
    tile("Weak signatures", notBlocking.length, notBlocking.filter((s) => s.k === "off").length + " disabled · " + notBlocking.filter((s) => s.k === "log").length + " log only", () => nav("signatures")),
    tile("Security bypasses", exc.length, exc.filter((e) => e.broad).length + " broad", () => nav("exceptions")),
    tile("Exposed origins", exposed.length, exposed.length ? shortList([...new Set(exposed.map((r) => r.zone))]) : "none found", null, exposed.length ? "crit" : null),
    tile("Not readable", unknown, unknown ? "controls marked unknown" : "full coverage")));

  // Fix first
  const top = is.filter((i) => RANK[i.severity] >= 3).slice(0, 8);
  const fix = el("div", { class: "card" }, el("h2", {}, "Fix first"));
  if (!top.length) fix.append(el("div", { class: "muted" }, "No critical or high issues."));
  for (const i of top) fix.append(el("button", { type: "button", class: "frow", onclick: () => openIssue(i.id) },
    sevEl(i.severity), el("span", { class: "tt" }, i.title), el("span", { class: "muted", title: i.occ.map(scopeName).join(", ") }, i.occ.length > 2 ? scopeName(i.occ[0]) + " +" + (i.occ.length - 1) : i.occ.map(scopeName).join(", "))));

  // Changes since the previous scan
  const chg = el("div", { class: "card" });
  const ch = changes();
  if (!hasPrev()) {
    chg.append(el("h2", {}, "Since last scan"), el("div", { class: "muted" }, "New and resolved issues appear after the second scan."));
  } else {
    const nw = allResults().filter(isOpen).filter(isNew).sort((a, b) => RANK[b.severity] - RANK[a.severity]);
    const rsAll = ch.resolved.filter((x) => inScope(x.key) && (!S.zone || x.zone)).sort((a, b) => RANK[b.severity] - RANK[a.severity]);
    const rs = rsAll.filter((x) => !updated(x.control));
    const uIds = [...allResults().filter(isOpen).filter((r) => updated(r.control) && ch.new.includes(rkey(r))), ...rsAll.filter((x) => updated(x.control))].map((x) => x.control);
    const nU = uIds.length;
    chg.append(el("h2", {}, "Since last scan ", el("span", { class: "muted" }, "· " + fmtDay(ch.since))));
    const col = (title, n, cls) => el("div", { class: "chg-h" }, el("span", { class: "tag " + cls }, title), el("b", {}, n));
    const lst = el("div", { class: "chg" });
    const a = el("div", {}, col("New", nw.length, "new"));
    for (const r of nw.slice(0, 6)) a.append(el("button", { type: "button", class: "frow", onclick: () => openIssue(r.control) }, sevEl(r.severity), el("span", { class: "tt" }, issueTitle(r)), el("span", { class: "muted", title: scopeName(r) }, scopeName(r))));
    if (nw.length > 6) a.append(el("button", { type: "button", class: "linkbtn more", onclick: () => { S.f.status = "new"; nav("issues"); } }, "All " + nw.length + " new"));
    if (!nw.length) a.append(el("div", { class: "muted" }, "Nothing new."));
    const b = el("div", {}, col("Resolved", rs.length, "ok"));
    for (const x of rs.slice(0, 6)) b.append(el("div", { class: "frow static" }, sevEl(x.severity), el("span", { class: "tt done" }, x.issue), el("span", { class: "muted", title: x.zone || x.account }, x.zone || x.account)));
    if (rs.length > 6) b.append(el("div", { class: "muted" }, "+" + (rs.length - 6) + " more"));
    if (!rs.length) b.append(el("div", { class: "muted" }, "Nothing resolved."));
    lst.append(a, b);
    chg.append(lst);
    if (nU) chg.append(el("div", { class: "muted small" }, nU + " result" + (nU === 1 ? "" : "s") + " changed only because Umbra's checks were updated (" + [...new Set(uIds)].join(", ") + "); not counted above."));
  }

  // WAF coverage per zone
  // With many zones, show the weakest first and link to the full list.
  const WAF_MAX = 8;
  const cov = zs.map((z) => {
    const d = S.details[z.id], deps = (d && d.deployments) || [];
    const tot = deps.reduce((a, x) => a + x.total, 0), act = deps.reduce((a, x) => a + x.active, 0);
    return { z, deps, tot, act, ratio: deps.length ? act / Math.max(1, tot) - (deps.some((x) => !x.all_traffic) ? 1 : 0) : -2 };
  });
  // Zones with a managed ruleset first, weakest first; zones without one go last.
  cov.sort((a, b) => (a.deps.length ? 0 : 1) - (b.deps.length ? 0 : 1) || a.ratio - b.ratio);
  const waf = el("div", { class: "card" }, el("h2", {}, "Managed WAF coverage", zs.length > WAF_MAX ? el("span", { class: "muted" }, " · weakest first") : null));
  for (const { z, deps, tot, act } of cov.slice(0, WAF_MAX)) {
    const row = el("button", { type: "button", class: "hbar", onclick: () => openZone(z.id) }, el("span", { title: z.name }, z.name));
    if (!deps.length) { row.append(el("span", { class: "muted" }, "no managed ruleset"), el("span")); waf.append(row); continue; }
    const off = deps.reduce((a, x) => a + (x.off_override || []).length, 0), log = deps.reduce((a, x) => a + (x.log_only || []).length, 0);
    const narrow = deps.some((x) => !x.all_traffic);
    row.append(stackBar([["ok", act, "Blocking"], ["medium", log, "Log only"], ["critical", off, "Disabled"], ["low", tot - act - log - off, "Off by default"]], tot),
      el("span", { class: "num" }, act + "/" + tot + (narrow ? " · partial scope" : "")));
    waf.append(row);
  }
  waf.append(legend([["ok", "Blocking"], ["medium", "Log only"], ["critical", "Disabled"], ["low", "Off by default"]]));
  if (zs.length > WAF_MAX) waf.append(el("button", { type: "button", class: "linkbtn more", onclick: () => nav("zones") }, "All " + zs.length + " zones"));

  // Zones at risk
  const zt = el("tbody");
  const nOpen = (z) => (z.results || []).filter(isOpen);
  const ZONES_MAX = 10;
  for (const z of zs.slice().sort((a, b) => nOpen(b).reduce((x, r) => x + 10 ** RANK[r.severity], 0) - nOpen(a).reduce((x, r) => x + 10 ** RANK[r.severity], 0)).slice(0, ZONES_MAX)) {
    const o = nOpen(z).sort((a, b) => RANK[b.severity] - RANK[a.severity]);
    zt.append(el("tr", { class: "click", onclick: () => openZone(z.id) }, el("td", {}, el("b", {}, z.name)), el("td", {}, sevCounts(o)), el("td", { class: "sub" }, o[0] ? issueTitle(o[0]) : "-")));
  }
  const zcard = el("div", { class: "card flush" }, el("h2", {}, "Zones", zs.length > ZONES_MAX ? el("span", { class: "muted" }, " · most exposed " + ZONES_MAX + " of " + zs.length) : null),
    table(["Zone", "Open issues", "Most severe"], zt), zs.length > ZONES_MAX ? el("button", { type: "button", class: "linkbtn more pad", onclick: () => nav("zones") }, "All " + zs.length + " zones") : null);

  // Trend
  const trend = el("div", { class: "card" }, el("h2", {}, "Open results over time"));
  // The scene shows the open issues by area and severity.
  L.append(gnomonScene(is, S.cat.domains.filter((d) => !(S.zone && acctDomain(S.cat, d)))));
  g.append(el("div", { class: "grid2" }, fix, chg), el("div", { class: "grid2" }, waf, trend), zcard);
  L.append(g);
  let es = [];
  try { es = (await api("api/history")).entries || []; } catch { /* ignore */ }
  drawTrend(trend, scopedHistory(es).slice(-20));
}

// Monotone cubic path (no overshoot) through the points.
function smoothPath(pts) {
  if (pts.length < 3) return "M" + pts.map((p) => p.join(",")).join("L");
  const n = pts.length, dx = [], m = [], t = [];
  for (let i = 0; i < n - 1; i++) { dx[i] = pts[i + 1][0] - pts[i][0]; m[i] = (pts[i + 1][1] - pts[i][1]) / dx[i]; }
  t[0] = m[0]; t[n - 1] = m[n - 2];
  for (let i = 1; i < n - 1; i++) t[i] = m[i - 1] * m[i] <= 0 ? 0 : (3 * (dx[i - 1] + dx[i])) / ((2 * dx[i] + dx[i - 1]) / m[i - 1] + (dx[i] + 2 * dx[i - 1]) / m[i]);
  let d = "M" + pts[0].join(",");
  for (let i = 0; i < n - 1; i++) {
    const h = dx[i] / 3;
    d += "C" + (pts[i][0] + h) + "," + (pts[i][1] + h * t[i]) + " " + (pts[i + 1][0] - h) + "," + (pts[i + 1][1] - h * t[i + 1]) + " " + pts[i + 1].join(",");
  }
  return d;
}

function drawTrend(box, es) {
  if (es.length < 2) { box.append(el("div", { class: "muted" }, "The trend appears after two scans.")); return; }
  const cur = es[es.length - 1], prev = es[es.length - 2];
  const open = (e) => (e.fail || 0) + (e.partial || 0), delta = open(cur) - open(prev);
  const fmtD = (d) => d.toLocaleDateString(undefined, { month: "short", day: "numeric" });
  const head = el("div", { class: "trend-head" },
    el("div", {}, el("b", {}, open(cur)), el("span", { class: "muted" }, " open results now")),
    el("span", { class: "delta " + (delta < 0 ? "down" : delta > 0 ? "up" : "flat") }, (delta < 0 ? "▼ " : delta > 0 ? "▲ " : "") + (delta === 0 ? "no change" : Math.abs(delta) + (delta < 0 ? " fewer" : " more")) + " since " + fmtD(new Date(prev.time))),
    el("span", { class: "grow" }),
    legend([["fail", "Failing"], ["partial", "Partial"]]));
  const wrap = el("div", { class: "trend-wrap" }), tip = el("div", { class: "trend-tip", hidden: true });
  wrap.append(tip);
  box.append(head, wrap);

  const draw = () => {
    for (const n of [...wrap.childNodes]) if (n !== tip) n.remove();
    const W = Math.max(320, wrap.clientWidth), H = 220, p = { l: 36, r: 16, t: 14, b: 28 };
    const raw = Math.max(1, ...es.map(open)) * 1.1, mag = 10 ** Math.floor(Math.log10(raw / 4));
    const stepT = [1, 1.2, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10].map((k) => k * mag).find((v) => Number.isInteger(v) && v * 4 >= raw / 1.0001) || 10 * mag;
    const step = Math.max(1, stepT), max = step * 4;
    const x = (i) => p.l + (i * (W - p.l - p.r)) / (es.length - 1), y = (v) => p.t + (1 - v / max) * (H - p.t - p.b);
    const s = svg("svg", { width: "100%", height: H, viewBox: `0 0 ${W} ${H}`, class: "trend", role: "img", "aria-label": "Failing and partial results per scan" });
    const defs = svg("defs");
    for (const id of ["fail", "partial"]) {
      const g = svg("linearGradient", { id: "g-" + id, x1: 0, y1: 0, x2: 0, y2: 1 });
      g.append(svg("stop", { offset: "0%", class: "gs-" + id + " top" }), svg("stop", { offset: "100%", class: "gs-" + id + " bot" }));
      defs.append(g);
    }
    s.append(defs);
    for (let k = 0; k <= 4; k++) {
      const v = step * k;
      s.append(svg("line", { x1: p.l, x2: W - p.r, y1: y(v), y2: y(v), class: k ? "grid" : "axis" }));
      const t = svg("text", { x: p.l - 8, y: y(v) + 4, "text-anchor": "end" }); t.textContent = Math.round(v); s.append(t);
    }
    const failPts = es.map((e, i) => [x(i), y(e.fail || 0)]), openPts = es.map((e, i) => [x(i), y(open(e))]);
    const base = `L${x(es.length - 1)},${y(0)}L${x(0)},${y(0)}Z`;
    // partial band = area between failing and open
    const back = [...failPts].reverse();
    const bandPath = smoothPath(openPts) + "L" + back[0].join(",") + smoothPath(back).replace(/^M[^CL]*/, "") + "Z";
    s.append(svg("path", { d: bandPath, class: "area partial" }));
    s.append(svg("path", { d: smoothPath(failPts) + base, class: "area fail" }));
    s.append(svg("path", { d: smoothPath(openPts), class: "ln partial" }));
    s.append(svg("path", { d: smoothPath(failPts), class: "ln fail" }));
    const lstep = Math.ceil(es.length / Math.max(2, Math.floor((W - p.l - p.r) / 90)));
    es.forEach((e, i) => {
      if (i % lstep && i !== es.length - 1) return;
      const t = svg("text", { x: x(i), y: H - 8, "text-anchor": i === es.length - 1 ? "end" : i === 0 ? "start" : "middle" }); t.textContent = fmtD(new Date(e.time)); s.append(t);
    });
    const last = es.length - 1;
    s.append(svg("circle", { cx: x(last), cy: y(open(cur)), r: 4, class: "pt partial" }), svg("circle", { cx: x(last), cy: y(cur.fail || 0), r: 4, class: "pt fail" }));
    const cross = svg("line", { y1: p.t, y2: H - p.b, class: "cross", visibility: "hidden" });
    const hp = svg("circle", { r: 4, class: "pt partial", visibility: "hidden" }), hf = svg("circle", { r: 4, class: "pt fail", visibility: "hidden" });
    const hit = svg("rect", { x: p.l, y: 0, width: W - p.l - p.r, height: H, class: "hit" });
    s.append(cross, hp, hf, hit);
    hit.addEventListener("mousemove", (ev) => {
      const r = s.getBoundingClientRect(), i = Math.max(0, Math.min(last, Math.round(((ev.clientX - r.left - p.l) / (W - p.l - p.r)) * last))), e = es[i];
      for (const n of [cross]) { n.setAttribute("x1", x(i)); n.setAttribute("x2", x(i)); n.setAttribute("visibility", "visible"); }
      hp.setAttribute("cx", x(i)); hp.setAttribute("cy", y(open(e))); hp.setAttribute("visibility", "visible");
      hf.setAttribute("cx", x(i)); hf.setAttribute("cy", y(e.fail || 0)); hf.setAttribute("visibility", "visible");
      clear(tip).append(el("div", { class: "tt-d" }, new Date(e.time).toLocaleString()),
        el("div", {}, el("i", { class: "seg fail" }), "Failing ", el("b", {}, e.fail || 0)),
        el("div", {}, el("i", { class: "seg partial" }), "Partial ", el("b", {}, e.partial || 0)),
        el("div", { class: "tt-t" }, "Open ", el("b", {}, open(e))));
      tip.hidden = false;
      const left = x(i) + 14 + 170 > W ? x(i) - 14 - 170 : x(i) + 14;
      tip.style.left = left + "px"; tip.style.top = p.t + "px";
    });
    hit.addEventListener("mouseleave", () => { tip.hidden = true; for (const n of [cross, hp, hf]) n.setAttribute("visibility", "hidden"); });
    wrap.prepend(s);
  };
  requestAnimationFrame(draw);
  let rt = 0;
  const ro = new ResizeObserver(() => { clearTimeout(rt); rt = setTimeout(() => { if (wrap.isConnected) draw(); else ro.disconnect(); }, 80); });
  ro.observe(wrap);
}

// ---------- detail panel ----------
function select(sel) { S.sel = sel; renderList(); renderDetail(); }
function closeDetail() { S.sel = null; renderList(); renderDetail(); }
const kvRows = (pairs) => el("div", { class: "kv" }, pairs.flatMap(([k, v]) => [el("span", { class: "k" }, k), el("span", {}, v ?? "-")]));

function renderDetail() {
  const D = $("#det");
  const open = !!S.sel && ["issues", "zones"].includes(S.page);
  D.hidden = !open; $("#body").classList.toggle("open", open);
  if (!open) return;
  clear(D);
  const close = el("button", { type: "button", class: "btn", onclick: closeDetail, "aria-label": "Close details" }, "Close");
  if (S.sel.issue) {
    const i = issues().find((x) => x.id === S.sel.issue);
    if (!i) { closeDetail(); return; }
    const c = ctl(i.id);
    D.append(el("div", { class: "hd" }, el("div", { class: "top" }, i.id + " · " + i.domain, el("span", { class: "grow" }), close), el("h2", {}, i.title),
      el("div", { class: "meta" }, sevEl(i.severity), el("span", {}, i.occ.length + (i.occ.length === 1 ? " affected scope" : " affected scopes")))));
    D.append(el("section", {}, el("h3", {}, "Why it matters"), c.why, el("div", { class: "ctl" }, "Control: " + i.control)));
    const aff = el("section", {}, el("h3", {}, "Affected"));
    // Occurrences with the same status and evidence are shown once, with the list of zones,
    // so an issue on 20+ zones does not repeat the same text 20 times.
    const groups = new Map();
    for (const o of i.occ) {
      const k = o.status + "\u0000" + o.evidence + "\u0000" + (o.items || []).join("\u0001");
      if (!groups.has(k)) groups.set(k, []);
      groups.get(k).push(o);
    }
    const auditEl = (list) => list.length ? el("div", { class: "audit" }, el("div", { class: "al" }, "Related changes in the audit log"),
      list.map(([o, c]) => el("div", { class: "ae" }, el("span", { class: "muted" }, fmtDay(c.when)), el("b", {}, c.actor), el("span", {}, c.action + " " + c.target + (c.count > 1 ? " ×" + c.count : "")),
        o ? el("span", { class: "muted" }, "· " + scopeName(o)) : null))) : null;
    for (const g of groups.values()) {
      const o = g[0], body = [o.evidence, (o.items || []).length ? el("ul", {}, o.items.map((x) => el("li", {}, x))) : null];
      if (g.length < 3) {
        for (const x of g) aff.append(el("div", { class: "occ" },
          el("div", { class: "oh" }, stEl(x.status), scopeName(x), el("span", { class: "pill" }, x.status), el("span", { class: "grow" }), sinceEl(x)),
          el("div", { class: "ob" }, ...body, auditEl((x.changes || []).map((c) => [null, c])))));
        continue;
      }
      aff.append(el("div", { class: "occ" },
        el("div", { class: "oh" }, stEl(o.status), g.length + " zones", el("span", { class: "pill" }, o.status)),
        el("div", { class: "ob" }, ...body,
          el("div", { class: "zlist" }, g.map((x) => el("span", { class: "zchip" + (isNew(x) ? " new" : ""), title: firstSeen(x) ? "open since " + fmtDay(firstSeen(x)) : "" }, scopeName(x)))),
          auditEl(g.flatMap((x) => (x.changes || []).map((c) => [x, c]))))));
    }
    D.append(aff, el("section", {}, el("h3", {}, "Remediation"), el("div", { class: "fix" }, c.fix)));
    const refs = c.refs || {};
    if (Object.keys(refs).length) D.append(el("section", {}, el("h3", {}, "Frameworks"), el("div", { class: "refs" },
      ((S.cat && S.cat.frameworks) || []).filter((fw) => refs[fw]).map((fw) => el("div", { class: "ref" }, el("span", { class: "k" }, fw),
        el("span", {}, refs[fw].map((id) => el("span", { class: "req", title: (S.cat.requirements[fw] || {})[id] || "" }, id + " " + ((S.cat.requirements[fw] || {})[id] || ""))))))),
      el("p", { class: "muted small" }, "Indicative mapping, not a compliance statement.")));
    close.focus();
    return;
  }
  const z = zones().find((x) => x.id === S.sel.zone), d = S.details[S.sel.zone];
  if (!z) { closeDetail(); return; }
  const open2 = (z.results || []).filter(isOpen).sort((a, b) => RANK[b.severity] - RANK[a.severity]);
  D.append(el("div", { class: "hd" }, el("div", { class: "top" }, z.plan, el("span", { class: "grow" }), close), el("h2", {}, z.name),
    el("div", { class: "meta" }, el("span", {}, open2.length + " open issues"), el("span", {}, z.records + " records, " + z.proxied + " proxied"))));
  const sec = el("section", {}, el("h3", {}, "Open issues"));
  if (!open2.length) sec.append(el("div", { class: "muted" }, "None."));
  for (const r of open2) sec.append(el("button", { type: "button", class: "row mini", onclick: () => { S.sel = { issue: r.control }; nav("issues"); } },
    stEl(r.status), el("span", { class: "id" }, r.control), el("span", { class: "minw" }, el("div", { class: "tt" }, issueTitle(r), isNew(r) ? tag("new", "New") : null), el("div", { class: "sub", title: r.evidence }, r.evidence)), sevEl(r.severity)));
  D.append(sec);
  if (d) {
    for (const dep of d.deployments || []) {
      const st = dep.ruleset_off ? tag("bad", "Disabled") : dep.bypassed ? tag("bad", "Skipped by exception") : dep.ruleset_log ? tag("warn", "Log only") : tag("ok", "Blocking");
      const pairs = [["Scope", dep.scope], ["Applies to", dep.all_traffic ? "All traffic" : el("code", {}, dep.expression)],
        ["Blocking", dep.active + " of " + dep.total + " signatures"], ["Disabled / log only", (dep.off_override || []).length + " / " + (dep.log_only || []).length]];
      if (dep.owasp) pairs.push(["OWASP", "paranoia " + dep.owasp.paranoia + ", threshold " + dep.owasp.threshold + ", action " + dep.owasp.action]);
      D.append(el("section", {}, el("h3", {}, dep.name + " ", st), kvRows(pairs)));
    }
    if ((d.workers || []).length) D.append(el("section", {}, el("h3", {}, "Workers routes"),
      el("p", { class: "muted small" }, "Worker code runs on these paths and can change requests and responses."),
      kvRows(d.workers.map((w) => [el("code", {}, w.pattern), w.script || "(Workers disabled on this path)"]))));
    const s = d.settings || {}, hsts = ((s.security_header || {}).strict_transport_security) || {};
    D.append(el("section", {}, el("h3", {}, "Edge settings"), kvRows([["SSL mode", s.ssl], ["Minimum TLS", s.min_tls_version], ["Always Use HTTPS", s.always_use_https],
      ["HSTS", hsts.enabled ? "max-age " + hsts.max_age : "off"], ["Security level", s.security_level], ["Browser Integrity Check", s.browser_check]])));
  }
  close.focus();
}

// ---------- actions ----------
$("#zoneSel").addEventListener("change", (e) => { S.zone = e.target.value; nav(S.page); });
const modeLabel = () => { const t = document.documentElement.dataset.theme === "dark" ? "Switch to day" : "Switch to night"; $("#btnMode").title = t; $("#btnMode").setAttribute("aria-label", t); };
$("#btnMode").addEventListener("click", () => { Mode.set(document.documentElement.dataset.theme === "dark" ? "light" : "dark"); if (S.page === "settings") renderList(); });
new MutationObserver(modeLabel).observe(document.documentElement, { attributeFilter: ["data-theme"] });
modeLabel();
$("#btnScan").addEventListener("click", async () => {
  try { await api("api/scan", {}); toast("Scan started"); poll(); } catch (e) { toast(e.message); }
});
document.addEventListener("keydown", (e) => { if (e.key === "Escape" && S.sel) closeDetail(); });
window.addEventListener("hashchange", () => {
  const pg = parseHash().page;
  const keep = S.sel && ((S.sel.issue && pg === "issues") || (S.sel.zone && pg === "zones")) ? S.sel : null;
  route().then(() => { if (keep) select(keep); });
});

(async function init() {
  try { S.cat = await api("api/catalogue"); } catch (e) { toast(e.message); }
  const h0 = parseHash();
  S.page = h0.page; S.zone = h0.zone;
  document.querySelectorAll(".side a").forEach((a) => a.classList.toggle("on", a.dataset.page === S.page));
  setTitle();
  await poll();
  if (!snap()) await render();
})();
