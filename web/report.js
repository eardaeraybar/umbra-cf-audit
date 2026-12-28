"use strict";
// Umbra printable report. All text goes in through textContent; no HTML from data is ever parsed.

const $ = (s) => document.querySelector(s);
const SEVS = ["critical", "high", "medium", "low"];
const RANK = { critical: 4, high: 3, medium: 2, low: 1 };
const MAX_ITEMS = 40;
const MAX_ITEM_CHARS = 500;

function el(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === "class") e.className = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else e.setAttribute(k, v === true ? "" : v);
  }
  for (const c of kids.flat()) {
    if (c == null || c === false) continue;
    e.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return e;
}
async function api(path) {
  const r = await fetch(path);
  const j = await r.json().catch(() => null);
  if (!r.ok) throw new Error((j && j.error) || r.status + " " + r.statusText);
  return j;
}
const fmtTime = (t) => { const d = new Date(t); return isNaN(d) ? String(t) : d.toLocaleString(); };
const fmtDate = (t) => { const d = new Date(t); return isNaN(d) ? String(t) : d.toLocaleDateString(undefined, { year: "numeric", month: "long", day: "numeric" }); };
const sevEl = (s) => el("span", { class: "sev " + s }, s);
const tag = (c, t) => el("span", { class: "tag " + c }, t);
// fixedCols gives a table fixed column widths (percent), so long values wrap inside the page.
const fixedCols = (t, pct) => {
  t.classList.add("fixed");
  t.prepend(el("colgroup", {}, pct.map((w) => { const c = el("col"); c.style.width = w + "%"; return c; })));
  return t;
};
const table = (heads, rows, numCols = []) => el("table", {},
  el("thead", {}, el("tr", {}, heads.map((h, i) => el("th", { class: numCols.includes(i) ? "num" : null }, h)))),
  el("tbody", {}, rows));
const isOpen = (r) => r.status === "fail" || r.status === "partial";
const scopeName = (r) => r.zone || r.account || "account";
const plural = (n, one, many) => n + " " + (n === 1 ? one : many || one + "s");

function sevCounts(rs) {
  const box = el("span", { class: "sevs" });
  for (const s of SEVS) { const n = rs.filter((r) => r.severity === s).length; if (n) box.append(el("span", { class: "sev " + s }, n)); }
  if (!box.childNodes.length) box.append(el("span", { class: "muted" }, "none"));
  return box;
}

async function build() {
  const [st, cat] = await Promise.all([api("api/state"), api("api/catalogue")]);
  const sn = st.snapshot;
  if (!sn) throw new Error("No scan yet. Run a scan in Umbra first.");
  const only = new URLSearchParams(location.search).get("zone") || "";
  const zones = (sn.zones || []).filter((z) => !only || z.name === only);
  if (only && !zones.length) throw new Error("Zone " + only + " is not in the last scan.");
  const accounts = only ? [] : sn.accounts || [];
  const accAll = (sn.accounts || []).map((a) => a.name).join(", ") || "Cloudflare account";
  const details = {};
  await Promise.all(zones.map(async (z) => { try { details[z.id] = await api("api/zone?id=" + encodeURIComponent(z.id)); } catch { /* skip */ } }));
  const ctl = Object.fromEntries(cat.controls.map((c) => [c.id, c]));
  const results = [...accounts.flatMap((a) => a.results || []), ...zones.flatMap((z) => z.results || [])];
  const open = results.filter(isOpen);

  const byCtl = new Map();
  for (const r of open) {
    if (!byCtl.has(r.control)) byCtl.set(r.control, { id: r.control, title: r.issue || r.title, control: r.title, domain: r.domain, severity: r.severity, occ: [] });
    byCtl.get(r.control).occ.push(r);
  }
  const issues = [...byCtl.values()].sort((a, b) => RANK[b.severity] - RANK[a.severity] || b.occ.length - a.occ.length || a.id.localeCompare(b.id));
  const sigs = [];
  for (const z of Object.values(details)) for (const d of z.deployments || [])
    for (const [k, list] of [["off", d.off_override], ["log", d.log_only], ["def", d.off_default]])
      for (const s of list || []) sigs.push({ ...s, k, zone: z.name, ruleset: d.name, scope: d.scope });
  const exc = [];
  for (const z of zones) {
    for (const s of z.skips || []) exc.push({ kind: "Skip rule", zone: z.name, desc: s.description, match: s.expression, bypass: (s.skips || []).join(", "), broad: s.broad });
    for (const a of z.allow || []) exc.push({ kind: "IP Access allow", zone: z.name, desc: a.notes, match: a.configuration.target + " = " + a.configuration.value, bypass: "WAF, rate limiting, custom rules", broad: a.configuration.target !== "ip" });
  }
  const unknown = results.filter((r) => r.status === "unknown");
  const exposed = results.filter((r) => (r.control === "ORG-02" || r.control === "ORG-04") && r.status === "fail");
  const nCrit = issues.filter((i) => i.severity === "critical").length, nHigh = issues.filter((i) => i.severity === "high").length;
  const zonesHit = [...new Set(open.filter((r) => r.zone && RANK[r.severity] >= 3).map((r) => r.zone))];
  const accName = only || accAll;
  // Change tracking against the previous recorded scan.
  const ch = sn.changes && sn.changes.since ? sn.changes : null;
  const rkey = (r) => r.control + "|" + (r.zone || "@" + r.account);
  const inScope = (k) => !only || k.split("|")[1] === only;
  const isNew = (r) => !!ch && !(ch.updated || []).includes(r.control) && ch.new.includes(rkey(r));
  const since = (r) => {
    if (!ch) return null;
    if (isNew(r)) return tag("new", "new in this scan");
    const t = sn.changes.first_seen[rkey(r)];
    return t ? el("span", { class: "since" }, "open since " + fmtDate(t)) : null;
  };
  const fwShort = { "ISO 27001:2022": "ISO 27001", "PCI DSS 4.0": "PCI DSS", "CIS Controls v8": "CIS" };

  const acctOnly = (d) => cat.controls.filter((c) => c.domain === d).every((c) => c.account); // not part of a zone report

  const doc = $("#doc");
  doc.replaceChildren();
  document.title = "Umbra report — " + accName + " — " + new Date(sn.finished).toISOString().slice(0, 10);

  // ---- cover
  doc.append(el("section", { class: "cover" },
    el("div", { class: "brand" }, "Umbra"),
    el("div", { class: "kicker" }, "Cloudflare security posture assessment"),
    el("h1", {}, accName),
    el("div", { class: "sub" }, (only ? accAll + " · " : "") + fmtDate(sn.finished)),
    el("div", { class: "count" }, el("b", {}, issues.length), issues.length === 1 ? "open issue" : "open issues"),
    el("div", { class: "bysev" }, SEVS.map((v) => el("div", { class: v }, el("b", {}, issues.filter((i) => i.severity === v).length), v))),
    el("div", { class: "byarea" }, cat.domains.filter((d) => !(only && acctOnly(d))).map((d) => { const n = issues.filter((i) => i.domain === d).length; return el("div", { class: n ? null : "zero" }, el("span", {}, d), el("b", {}, n)); })),
    el("div", { class: "meta" },
      el("span", { class: "k" }, "Scan completed"), el("span", {}, fmtTime(sn.finished)),
      el("span", { class: "k" }, "Scope"), el("span", {}, only ? "Zone " + only + " (account-level controls are not included)" : plural(accounts.length, "account") + ", " + plural(zones.length, "zone")),
      el("span", { class: "k" }, "Controls"), el("span", {}, cat.controls.length + " controls in " + cat.domains.length + " areas, " + results.length + " results"),
      el("span", { class: "k" }, "Not measured"), el("span", {}, unknown.length ? plural(unknown.length, "result") + " could not be read" : "none"),
      el("span", { class: "k" }, "Method"), el("span", {}, "Read-only Cloudflare API; no changes were made")),
    el("div", { class: "note" }, "Confidential. This report describes security weaknesses in the configuration of the " + (only ? "zone" : "account") + " above. Share it only with people who need it."),
    st.demo ? el("div", { class: "note" }, "DEMO DATA — synthetic example domains, not a real account.") : null));

  // ---- 1. summary
  const s1 = el("section", { class: "chapter" }, el("h2", {}, "1. Executive summary"));
  const worstZone = zones.slice().sort((a, b) => (b.results || []).filter(isOpen).length - (a.results || []).filter(isOpen).length)[0];
  s1.append(el("p", {}, "Umbra evaluated " + plural(zones.length, "zone") + " against " + cat.controls.length + " configuration controls. ",
    el("b", {}, issues.length + " controls are failing or partly failing"), ", " + nCrit + " of them critical and " + nHigh + " high. ",
    only ? (zonesHit.length ? "" : "The zone has no critical or high issues.")
      : zonesHit.length ? (zonesHit.length === 1 ? "1 zone has" : zonesHit.length + " zones have") + " critical or high issues" + (worstZone ? "; " + worstZone.name + " has the most open issues." : ".") : "No zone has critical or high issues."));
  const nOff = sigs.filter((s) => s.k === "off").length, nLog = sigs.filter((s) => s.k === "log").length;
  s1.append(el("div", { class: "kpis" },
    kpi("Open issues", issues.length, nCrit + " critical · " + nHigh + " high", nCrit > 0),
    kpi("Zones with high-risk issues", zonesHit.length + " / " + zones.length, "critical or high"),
    kpi("Managed signatures not blocking", nOff + nLog, nOff + " disabled · " + nLog + " log only", nOff + nLog > 0),
    kpi("Security bypasses", exc.length, exc.filter((e) => e.broad).length + " broad"),
    kpi("Exposed origins", exposed.length, exposed.length ? listShort([...new Set(exposed.map(scopeName))], 3) : "none found", exposed.length > 0),
    kpi("Not measured", unknown.length, unknown.length ? "the token could not read them" : "full coverage")));
  // An area whose results could not be read shows "not measured", not a clean zero.
  s1.append(el("div", { class: "keep" }, el("h3", {}, "Open results by area"), table(["Area", "Critical", "High", "Medium", "Low", "Total", "Not measured"], cat.domains.filter((d) => !(only && acctOnly(d))).map((d) => {
    const c = SEVS.map((s) => open.filter((r) => r.domain === d && r.severity === s).length);
    const inD = results.filter((r) => r.domain === d), unk = inD.filter((r) => r.status === "unknown").length;
    const measured = inD.some((r) => r.status !== "unknown");
    const total = c.reduce((a, b) => a + b, 0);
    return el("tr", {}, el("td", {}, d), ...c.map((n) => el("td", { class: "num" }, n || "–")),
      el("td", { class: "num" }, measured ? el("b", {}, total) : el("span", { class: "muted" }, "not measured")),
      el("td", { class: "num" }, unk ? el("span", { class: "muted" }, unk) : "–"));
  }), [1, 2, 3, 4, 5, 6])));
  const top = issues.filter((i) => RANK[i.severity] >= 3);
  s1.append(el("h3", {}, "Fix first"));
  s1.append(top.length ? table(["Severity", "ID", "Issue", "Affected"], top.map((i) => el("tr", {},
    el("td", {}, sevEl(i.severity)), el("td", { class: "mono nowrap" }, i.id), el("td", {}, i.title), el("td", {}, i.occ.length > 3 ? scopeName(i.occ[0]) + " and " + (i.occ.length - 1) + " more" : i.occ.map(scopeName).join(", ")))))
    : el("p", { class: "muted" }, "No critical or high issues."));
  if (ch) {
    // Results of controls whose logic changed in Umbra are listed apart: they are not changes in Cloudflare.
    const upd = new Set(ch.updated || []);
    const bySev = (a, b) => RANK[b.severity] - RANK[a.severity];
    const nwAll = open.filter((r) => ch.new.includes(rkey(r))).sort(bySev), rsAll = ch.resolved.filter((x) => inScope(x.key) && (!only || x.zone)).sort(bySev);
    const nw = nwAll.filter((r) => !upd.has(r.control)), rs = rsAll.filter((x) => !upd.has(x.control));
    const nwU = nwAll.filter((r) => upd.has(r.control)), rsU = rsAll.filter((x) => upd.has(x.control));
    const box = el("div", { class: "keep" }, el("h3", {}, "Since the previous scan (" + fmtDate(ch.since) + ")"),
      el("p", {}, el("b", {}, plural(nw.length, "new result")), " opened and ", el("b", {}, plural(rs.length, "result")), " resolved."));
    if (nwU.length + rsU.length) box.append(el("p", { class: "muted" }, plural(nwU.length + rsU.length, "result") + " changed only because Umbra's checks were updated (" +
      [...new Set([...nwU, ...rsU].map((x) => x.control))].join(", ") + "). They are not configuration changes in Cloudflare."));
    const row = (t, sev, id, issue, scope) => el("tr", {}, el("td", {}, t), el("td", {}, sevEl(sev)), el("td", { class: "mono nowrap" }, id), el("td", {}, issue), el("td", {}, scope));
    const rows = [...nw.map((r) => row(tag("new", "New"), r.severity, r.control, r.issue || r.title, scopeName(r))),
      ...rs.map((x) => row(tag("ok", "Resolved"), x.severity, x.control, x.issue, x.zone || x.account)),
      ...nwU.map((r) => row(tag("mute", "Check updated: now open"), r.severity, r.control, r.issue || r.title, scopeName(r))),
      ...rsU.map((x) => row(tag("mute", "Check updated: now passes"), x.severity, x.control, x.issue, x.zone || x.account))];
    if (rows.length) box.append(table(["Change", "Severity", "ID", "Issue", "Scope"], rows));
    s1.append(box);
  }
  doc.append(s1);

  // ---- 2. zones
  const s2 = el("section", { class: "flow" }, el("h2", {}, "2. Zones"));
  const resOf = (z, id) => (z.results || []).find((r) => r.control === id);
  s2.append(fixedCols(table(["Zone", "Open issues", "Managed WAF", "Origin", "TLS mode"], zones.slice().sort((a, b) => (b.results || []).filter(isOpen).length - (a.results || []).filter(isOpen).length).map((z) => {
    const d = details[z.id] || {}, deps = d.deployments || [];
    const free = /^free/i.test(z.plan || "");
    const waf = deps.length ? deps.map((x) => el("div", {}, x.name.replace(/^Cloudflare /, "").replace(/ Ruleset$/, "") + ": " + (x.ruleset_off ? "off" : x.bypassed ? "skipped by exception" : x.ruleset_log ? "log only" : x.active + "/" + x.total + " blocking") + (x.all_traffic ? "" : " (partial scope)")))
      : free ? "Free plan: Managed Ruleset needs Pro" : "not deployed";
    const o4 = resOf(z, "ORG-04"), o3 = resOf(z, "ORG-03");
    const origin = o4 && o4.status === "fail" ? tag("bad", "Answers directly") : o3 && o3.status === "pass" ? tag("ok", "Authenticated") : tag("warn", "Not authenticated");
    return el("tr", {}, el("td", {}, el("b", {}, z.name), el("div", { class: "sub" }, z.plan + " · " + z.records + " records, " + z.proxied + " proxied")),
      el("td", {}, sevCounts((z.results || []).filter(isOpen))), el("td", {}, waf), el("td", {}, origin), el("td", {}, (d.settings || {}).ssl || "-"));
  })), [32, 19, 22, 17, 10]));
  doc.append(s2);

  // ---- 3. findings
  const s3 = el("section", { class: "flow" }, el("h2", {}, "3. Findings"),
    el("p", { class: "muted" }, "Every failing or partly failing control, most severe first. Evidence is what the Cloudflare API returned for each affected zone or account."));
  for (const sev of SEVS) {
    const g = issues.filter((i) => i.severity === sev);
    if (!g.length) continue;
    s3.append(el("div", { class: "sevhead" }, sevEl(sev), el("span", { class: "muted" }, "· " + plural(g.length, "issue"))));
    for (const i of g) {
      const c = ctl[i.id] || {};
      const f = el("div", { class: "finding " + sev },
        el("div", { class: "hd" }, el("span", { class: "id" }, i.id), el("span", { class: "tt" }, i.title)),
        el("div", { class: "meta" }, sevEl(sev), el("span", {}, i.domain), el("span", {}, plural(i.occ.length, "affected scope"))),
        el("div", { class: "ctlline" }, "Control: " + i.control + (c.refs ? " · " + cat.frameworks.filter((fw) => c.refs[fw]).map((fw) => fwShort[fw] + " " + c.refs[fw].join(", ")).join(" · ") : "")),
        c.why ? el("div", {}, el("div", { class: "lbl" }, "Why it matters"), c.why) : null,
        el("div", { class: "lbl" }, "Evidence"));
      // Identical evidence on several zones is printed once with the zone list.
      const groups = new Map();
      for (const o of i.occ) {
        const k = o.status + "\u0000" + o.evidence + "\u0000" + (o.items || []).join("\u0001");
        if (!groups.has(k)) groups.set(k, []);
        groups.get(k).push(o);
      }
      if (groups.size > 3) f.classList.add("long");
      for (const g of groups.values()) {
        const o = g[0], items = o.items || [];
        const many = g.length >= 3, sc = many ? null : since(o);
        const chg = countDup(g.flatMap((x) => (x.changes || []).flatMap((c) => Array(c.count || 1).fill(fmtDate(c.when) + " " + c.actor + " (" + c.action + " " + c.target + (many ? ", " + scopeName(x) : "") + ")"))));
        const who = el("span", { class: "on" }, many ? g.length + " zones" : g.map(scopeName).join(", "));
        f.append(el("div", { class: "occ" }, who, " ", tag(o.status === "fail" ? "bad" : "warn", o.status), sc ? " " : null, sc, " — ", o.evidence,
          many ? el("div", { class: "zl" }, g.map(scopeName).join(", ")) : null,
          items.length ? el("ul", {}, items.slice(0, MAX_ITEMS).map((x) => el("li", {}, clipText(x, MAX_ITEM_CHARS))), items.length > MAX_ITEMS ? el("li", {}, "… " + (items.length - MAX_ITEMS) + " more (see CSV export)") : null) : null,
          chg.length ? el("div", { class: "audit" }, "Audit log (likely related): " + chg.join("; ")) : null));
      }
      f.append(el("div", { class: "lbl" }, "Remediation"), el("div", { class: "fix" }, c.fix || "-"));
      s3.append(f);
    }
  }
  if (!issues.length) s3.append(el("p", {}, "No failing controls."));
  doc.append(s3);

  // ---- appendices
  const label = { off: ["bad", "Disabled"], log: ["warn", "Log only"], def: ["mute", "Off by default"] };
  const a = el("section", { class: "chapter" }, el("h2", {}, "Appendix A. Managed WAF signatures not blocking"),
    el("p", { class: "muted" }, "Effective state after Cloudflare's precedence: rule override, then the last matching tag override, then the ruleset override, then the signature default. Disabling OWASP paranoia levels is not listed."));
  // The same signature in the same state for the same reason is one row, with its zones listed.
  const sg = new Map();
  for (const x of sigs) {
    const k = [x.k, x.id, x.ruleset, x.scope, x.why].join("\u0000");
    if (!sg.has(k)) sg.set(k, { ...x, zones: [] });
    sg.get(k).zones.push(x.zone);
  }
  a.append(sigs.length ? table(["State", "Signature", "Zones", "Decided by"], [...sg.values()].map((s) => el("tr", {},
    el("td", {}, tag(...label[s.k])), el("td", {}, s.description, el("div", { class: "sub mono" }, s.id + (s.tags && s.tags.length ? " · " + s.tags.join(", ") : ""))),
    el("td", {}, s.zones.join(", "), el("div", { class: "sub" }, s.ruleset + " · " + s.scope)), el("td", {}, s.why)))) : el("p", {}, "All deployed managed signatures are enabled and blocking."));
  doc.append(a);

  const b = el("section", { class: "chapter" }, el("h2", {}, "Appendix B. Security exceptions"),
    el("p", { class: "muted" }, "Skip rules and IP Access allow rules that let matching traffic bypass protection."));
  b.append(exc.length ? fixedCols(table(["Type", "Zone", "Description", "Matches", "Bypasses", "Scope"], exc.map((e) => el("tr", {},
    el("td", {}, e.kind), el("td", {}, e.zone), el("td", {}, e.desc || "-"),
    el("td", {}, el("code", {}, e.match.length > 300 ? e.match.slice(0, 300) + "… (full expression in the CSV export)" : e.match)), el("td", {}, e.bypass), el("td", {}, e.broad ? tag("bad", "Broad") : tag("mute", "Narrow"))))), [10, 16, 15, 31, 18, 10]) : el("p", {}, "None."));
  doc.append(b);

  const c = el("section", { class: "chapter" }, el("h2", {}, "Appendix C. Controls"),
    el("p", { class: "muted" }, "Results per control across all scopes."));
  c.append(table(["ID", "Control", "Severity", "Pass", "Partial", "Fail", "Unknown"], cat.controls.map((k) => {
    const rs = results.filter((r) => r.control === k.id), n = (s) => rs.filter((r) => r.status === s).length || "–";
    return el("tr", {}, el("td", { class: "mono nowrap" }, k.id), el("td", {}, k.title, el("div", { class: "sub" }, k.domain)), el("td", {}, sevEl(k.severity)),
      el("td", { class: "num" }, n("pass")), el("td", { class: "num" }, n("partial")), el("td", { class: "num" }, n("fail")), el("td", { class: "num" }, n("unknown")));
  }), [3, 4, 5, 6]));
  doc.append(c);

  const e = el("section", { class: "chapter" }, el("h2", {}, "Appendix D. Compliance mapping"),
    el("p", { class: "muted" }, "Indicative mapping of the controls to framework requirements, with the result in this assessment. A requirement shows as failing when any mapped control fails for any scope. It shows where Cloudflare configuration supports a requirement; it is not a statement of compliance."));
  const reqSort = (x, y) => {
    const pa = x.replace(/^A\./, "").split(".").map(Number), pb = y.replace(/^A\./, "").split(".").map(Number);
    for (let i = 0; i < Math.max(pa.length, pb.length); i++) if ((pa[i] || 0) !== (pb[i] || 0)) return (pa[i] || 0) - (pb[i] || 0);
    return 0;
  };
  for (const fw of cat.frameworks) {
    const by = new Map();
    for (const k of cat.controls) for (const id of (k.refs || {})[fw] || []) { if (!by.has(id)) by.set(id, []); by.get(id).push(k.id); }
    const rows = [...by.keys()].sort(reqSort).map((id) => {
      const ids = by.get(id), rs = results.filter((r) => ids.includes(r.control));
      const has = (st) => rs.some((r) => r.status === st);
      const state = has("fail") ? tag("bad", "Failing") : has("partial") ? tag("warn", "Partial") : has("unknown") ? tag("mute", "Not measured") : has("pass") ? tag("ok", "Met") : tag("mute", "N/A");
      const failing = ids.filter((x) => rs.some((r) => r.control === x && isOpen(r)));
      return el("tr", {}, el("td", { class: "mono nowrap" }, id), el("td", {}, cat.requirements[fw][id] || ""), el("td", { class: "mono" }, ids.join(", ")),
        el("td", {}, state), el("td", { class: "mono" }, failing.join(", ") || "–"));
    });
    e.append(el("h3", {}, fw), table(["Requirement", "", "Controls", "State", "Open"], rows));
  }
  doc.append(e);

}

// listShort names the first n entries and counts the rest.
function listShort(xs, n) { return xs.length > n ? xs.slice(0, n).join(", ") + " and " + (xs.length - n) + " more" : xs.join(", "); }
// countDup merges identical lines into one with "×N".
function countDup(xs) { const m = new Map(); for (const x of xs) m.set(x, (m.get(x) || 0) + 1); return [...m].map(([x, n]) => n > 1 ? x + " ×" + n : x); }
function clipText(s, n) { s = String(s); return s.length > n ? s.slice(0, n) + "… (" + (s.length - n) + " more characters; full text in the CSV export)" : s; }

function kpi(l, v, s, crit) { return el("div", { class: "kpi" + (crit ? " crit" : "") }, el("span", { class: "l" }, l), el("b", {}, v), el("span", { class: "s" }, s)); }

$("#btnPDF").disabled = true;
$("#btnPDF").addEventListener("click", () => window.print());
build().then(() => document.fonts.ready).then(() => { $("#status").textContent = "Ready. Choose “Save as PDF” as the destination."; $("#btnPDF").disabled = false; document.body.dataset.ready = "1"; })
  .catch((e) => { $("#status").textContent = e.message; });
