// Confere a interface sem abrir janela (node app/check-ui.js):
//  1. todo texto tem tradução, com os mesmos marcadores;
//  2. cada botão ligado em app.js roda sem erro de programação (TypeError/ReferenceError).
"use strict";
const fs = require("fs"), vm = require("vm"), path = require("path");
const ui = path.join(__dirname, "ui");
const read = (f) => fs.readFileSync(path.join(ui, f), "utf8");
const [html, i18n, js] = ["index.html", "i18n.js", "app.js"].map(read);
const problems = [];

// ---- 1. traduções
const ctx = { navigator: { language: "pt-BR" }, localStorage: { getItem: () => null, setItem() {} }, document: {} };
vm.createContext(ctx);
vm.runInContext(i18n + "\nthis.DICT = DICT;", ctx);
const keys = new Set();
for (const m of html.matchAll(/<(\w+)[^>]*\sdata-i18n(?:\s|>)[^>]*>([^<]*)<\/\1>/g)) keys.add(m[2].trim().replace(/\s+/g, " "));
for (const m of html.matchAll(/<[^>]*data-i18n-attr="([^"]*)"[^>]*>/g)) {
  for (const a of m[1].split(",")) { const v = m[0].match(new RegExp(`\\s${a}="([^"]*)"`)); if (v) keys.add(v[1].replace(/&quot;/g, '"')); }
}
for (const m of js.matchAll(/\bt\("((?:[^"\\]|\\.)*)"/g)) keys.add(JSON.parse('"' + m[1] + '"'));
for (const m of js.matchAll(/\bt\((?:[^()"]*\?\s*)"((?:[^"\\]|\\.)*)"\s*:\s*"((?:[^"\\]|\\.)*)"/g)) { keys.add(m[1]); keys.add(m[2]); }
for (const o of ["CATS", "ORIGIN", "CONF"]) for (const v of js.match(new RegExp(o + " = \\{([^}]*)\\}"))[1].matchAll(/:\s*"([^"]*)"/g)) keys.add(v[1]);
for (const k of keys) if (k && !ctx.DICT[k]) problems.push(`sem tradução: ${JSON.stringify(k)}`);
const marks = (s) => (s.match(/\{\w*\}/g) || []).map((x) => (x === "{}" ? "{0}" : x)).sort().join();
for (const [k, v] of Object.entries(ctx.DICT)) for (const tr of v) if (marks(k) !== marks(tr)) problems.push(`marcadores diferentes: ${k} → ${tr}`);

// ---- 2. botões, com uma página e um helper de mentira
const ids = [...html.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1]);
const node = () => {
  const o = { dataset: {}, style: {}, classList: { add() {}, remove() {}, toggle() {} }, value: "", textContent: "", hidden: false, checked: false, children: [], clientWidth: 800, clientHeight: 600, scrollTop: 0 };
  return new Proxy(o, { get: (x, k) => (k in x ? x[k] : k === Symbol.toPrimitive ? () => "" : k === "getContext" ? () => node() : () => node()) });
};
const els = new Map(ids.map((i) => [i, node()]));
const document = { documentElement: node(), getElementById: (i) => els.get(i) || null, createElement: node, createDocumentFragment: node, createTextNode: node, querySelector: node, querySelectorAll: () => [] };
const reply = { ok: true, disks: [], items: [], volumes: [], warnings: [], categories: {}, owner: [], content: [], marks: [], members: [], data: "", class: "", offset: 0, sector: 512, total: 0, size: 0, source: { path: "x", size: 1 } };
const win = {
  document, navigator: { language: "pt-BR" }, localStorage: ctx.localStorage, console, Promise, setInterval: () => 0, clearInterval() {}, clearTimeout() {},
  setTimeout: () => 0, requestAnimationFrame: () => 0, location: { reload() {} }, atob: () => "", URL: { createObjectURL: () => "", revokeObjectURL() {} }, devicePixelRatio: 1,
  getComputedStyle: node, Option: function () { return node(); },
};
win.window = win;
win.__TAURI__ = {
  core: { invoke: async (c) => (c === "pick_file" ? "/x/a.img" : c.startsWith("helper") ? reply : "/x") },
  event: { listen: async () => () => {} }, app: { getVersion: async () => "0" },
};
const bug = (where) => (e) => { if (e && /TypeError|ReferenceError/.test(e.name)) problems.push(`${where}: ${e.message}`); };
process.on("unhandledRejection", bug("app.js"));
vm.createContext(win);
vm.runInContext(i18n + "\n" + js, win);
(async () => {
  let clicks = 0;
  for (const [id, e] of els) {
    const f = Object.getOwnPropertyDescriptor(e, "onclick");
    if (!f || typeof f.value !== "function") continue;
    clicks++;
    // Diálogos ficam esperando resposta: basta a parte até o primeiro deles.
    try { await Promise.race([f.value({ target: node(), clientX: 0, stopPropagation() {} }), new Promise((r) => setTimeout(r, 30))]); } catch (x) { bug(`clique em #${id}`)(x); }
  }
  for (const p of problems) console.log("PROBLEMA:", p);
  console.log(`textos: ${keys.size}; botões: ${clicks}; problemas: ${problems.length}`);
  process.exit(problems.length ? 1 : 0);
})();
