"use strict";
// Gnomon: a model of the account. Every column is one open issue, standing on the plot of its area; a
// taller column affects more zones and casts a longer shadow. Plan-oblique drawing: ground depth runs
// up and to the right, height runs straight up. Uses el, svg, SEVS and RANK from app.js.

// gnomonModel draws the model. on.issue(i), on.domain(d) and on.hover(i or null) are called
// for what the pointer or keyboard does.
function gnomonModel(list, domains, on) {
  const W = 1360, B = 25, PX = 37, PY = 50, SKEW = .34, DEPTH = .5, PER = 3; // column size, spacing, projection, columns per row
  const SUN = [.98, -.42]; // where shadows fall on the ground, per unit of height
  const byDom = domains.map((d) => [d, list.filter((i) => i.domain === d).sort((a, b) => b.occ.length - a.occ.length || RANK[b.severity] - RANK[a.severity])]);
  const rows = Math.max(2, ...byDom.map(([, g]) => Math.ceil(g.length / PER))), depth = rows * PY + 14, maxOcc = Math.max(3, ...list.map((i) => i.occ.length));
  const pitch = (W - depth * SKEW) / Math.max(1, domains.length), plot = Math.min(pitch - 14, PER * PX + 22);
  const tall = 150, foot = 58, H = Math.round(depth * DEPTH + tall + 16 + foot), front = H - foot;
  const at = (x, y, z = 0) => [x + y * SKEW, front - y * DEPTH - z];
  const poly = (cls, pts) => svg("polygon", { class: cls, points: pts.map((p) => p.map((v) => v.toFixed(1)).join(",")).join(" ") });
  const text = (x, y, cls, s) => { const t = svg("text", { x, y, class: cls }); t.textContent = s; return t; };
  const hull = (pts) => {
    pts.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
    const half = (ps) => { const h = []; for (const p of ps) { while (h.length > 1 && (h.at(-1)[0] - h.at(-2)[0]) * (p[1] - h.at(-2)[1]) - (h.at(-1)[1] - h.at(-2)[1]) * (p[0] - h.at(-2)[0]) <= 0) h.pop(); h.push(p); } return h.slice(0, -1); };
    return [...half(pts), ...half(pts.slice().reverse())];
  };
  const button = (e, label, go) => {
    for (const [a, v] of [["tabindex", 0], ["role", "button"], ["aria-label", label]]) e.setAttribute(a, v);
    e.addEventListener("click", go);
    e.addEventListener("keydown", (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); go(); } });
  };

  const s = svg("svg", { viewBox: `0 0 ${W} ${H}`, class: "gn-model", role: "group", "aria-label": "Open issues by area" });
  const plots = svg("g"), labels = svg("g"), shade = svg("g", { class: "gn-shade" }), columns = [];
  byDom.forEach(([d, g], k) => {
    const x0 = k * pitch;
    plots.append(poly("gn-plot", [at(x0, 0), at(x0 + plot, 0), at(x0 + plot, depth), at(x0, depth)]));
    const label = svg("g", { class: "gn-label" + (g.length ? "" : " zero") });
    label.append(text(x0, front + 29, "n", g.length), text(x0, front + 48, "", d));
    if (g.length) button(label, d + ": " + g.length + " open issues", () => on.domain(d));
    labels.append(label);
    g.forEach((i, j) => {
      // The tallest stand at the back, so no column hides another one's top
      const x = x0 + 12 + (j % PER) * Math.min(PX, (plot - 20) / PER), y = depth - (Math.floor(j / PER) + 1) * PY + 12, h = 16 + (tall - 26) * Math.sqrt(i.occ.length / maxOcc);
      const base = [[x, y], [x + B, y], [x + B, y + B], [x, y + B]];
      shade.append(poly("", hull([...base, ...base.map(([a, b]) => [a + SUN[0] * h, b + SUN[1] * h])].map(([a, b]) => at(a, b)))));
      const m = svg("g", { class: "gn-col " + i.severity });
      m.append(poly("front", [at(x, y), at(x + B, y), at(x + B, y, h), at(x, y, h)]), poly("flank", [at(x + B, y), at(x + B, y + B), at(x + B, y + B, h), at(x + B, y, h)]),
        poly("top", [at(x, y, h), at(x + B, y, h), at(x + B, y + B, h), at(x, y + B, h)]));
      button(m, i.severity + ": " + i.title + ", " + i.occ.length + " affected", () => on.issue(i));
      for (const ev of ["mouseenter", "focus"]) m.addEventListener(ev, () => on.hover(i));
      for (const ev of ["mouseleave", "blur"]) m.addEventListener(ev, () => on.hover(null));
      columns.push([y, m]);
    });
  });
  s.append(plots, shade, labels, ...columns.sort((a, b) => b[0] - a[0]).map(([, m]) => m)); // back to front
  return s;
}

// gnomonScene is the head of the Overview: the count, the severities and the model. Also uses S, nav,
// openIssue and scopeName from app.js.
function gnomonScene(list, domains) {
  const cap = (s) => s[0].toUpperCase() + s.slice(1), note = el("p", { class: "gn-note", "aria-hidden": "true" });
  const filter = (f) => { S.f = { ...S.f, q: "", status: "", sev: null, dom: null, ...f }; nav("issues"); };
  const hover = (i) => {
    if (!i) { note.replaceChildren("Each column is one open issue." + (S.zone ? "" : " The taller it is, the more zones it affects.")); return; }
    const names = i.occ.map(scopeName);
    note.replaceChildren(el("b", {}, i.title), i.id + ", " + i.severity + ", " + (names.length > 2 ? names[0] + " and " + (names.length - 1) + " more" : names.join(", ")));
  };
  hover(null);
  return el("section", { class: "scene", "aria-label": "Open issues by area and severity" },
    el("div", { class: "gn-head" }, el("p", { class: "gn-total" }, el("b", {}, list.length), el("span", {}, list.length === 1 ? "open issue" : "open issues")), note,
      el("div", { class: "gn-sevs" }, SEVS.map((v) => el("button", { type: "button", class: "gn-sev " + v, onclick: () => filter({ sev: v }) }, el("b", {}, list.filter((i) => i.severity === v).length), el("span", {}, cap(v)))))),
    gnomonModel(list, domains, { issue: (i) => openIssue(i.id), domain: (d) => filter({ dom: d }), hover }));
}
