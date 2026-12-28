// Day or night, applied before first paint. The saved mode is "light", "dark" or nothing (follow the
// system). ?theme=light|dark in the URL overrides and is saved.
var Mode = (function () {
  var root = document.documentElement, ls = localStorage, sys = matchMedia("(prefers-color-scheme: dark)"), known = /^(light|dark)$/;
  ["theme", "density"].forEach(function (k) { // preferences saved under the product's old name
    var v = ls.getItem("inspect-" + k);
    if (v && !ls.getItem("umbra-" + k)) ls.setItem("umbra-" + k, v);
    ls.removeItem("inspect-" + k);
  });
  if (ls.getItem("umbra-theme") === "gnomon") ls.setItem("umbra-theme", "light"); // Gnomon was day only at first
  var q = new URLSearchParams(location.search).get("theme") || "";
  if (known.test(q)) ls.setItem("umbra-theme", q);
  if (!known.test(ls.getItem("umbra-theme") || "")) ls.removeItem("umbra-theme"); // a theme that no longer exists
  function saved() { return ls.getItem("umbra-theme") || ""; }
  function apply() { root.dataset.theme = saved() || (sys.matches ? "dark" : "light"); }
  sys.addEventListener("change", apply);
  window.addEventListener("storage", apply); // changed in another tab
  root.dataset.density = ls.getItem("umbra-density") || "normal";
  apply();
  return { saved: saved, set: function (v) { if (v) ls.setItem("umbra-theme", v); else ls.removeItem("umbra-theme"); apply(); } };
})();
