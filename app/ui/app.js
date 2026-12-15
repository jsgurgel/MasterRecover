// MasterRecover — interface. Todo texto vindo do disco é tratado como dado:
// só usamos textContent / atributos seguros, nunca innerHTML com conteúdo externo.
"use strict";

const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;

const $ = (id) => document.getElementById(id);
const el = (tag, cls, text) => {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined && text !== null) e.textContent = String(text);
  return e;
};

const CATS = {
  fotos: "Fotos", documentos: "Documentos", videos: "Vídeos", audio: "Áudio",
  compactados: "Compactados", emails: "E-mails", outros: "Outros",
};
const ORIGIN = { live: "Existente", deleted: "Excluído", orphan: "Excluído (pasta perdida)", carved: "Achado pelo conteúdo" };
const CONF = { high: "Ótima chance", medium: "Pode estar danificado", low: "Provavelmente sobrescrito" };
const ROW_H = 32;
const PAGE = 500;

const S = {
  elevated: false, helper: false, deep: true, scanning: false, quickDone: false,
  view: "type", category: "", treeNode: null,
  rows: [], total: 0, loading: new Set(), current: null,
  selected: new Map(), // id -> size
  statusTimer: null, previewUrl: null,
};

function human(n) {
  if (n === null || n === undefined) return "";
  const u = ["B", "KB", "MB", "GB", "TB"];
  let v = Number(n), i = 0;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return (i === 0 ? v : v.toFixed(1)).toString().replace(".", ",") + " " + u[i];
}
function date(ts) {
  if (!ts) return "";
  try { return new Date(ts * 1000).toLocaleString("pt-BR", { dateStyle: "short", timeStyle: "short" }); } catch { return ""; }
}

function modal(title, body) {
  $("modal-title").textContent = title;
  const b = $("modal-body");
  b.replaceChildren();
  if (typeof body === "string") b.append(el("p", null, body)); else b.append(body);
  $("modal").hidden = false;
  $("modal-ok").focus();
  return new Promise((res) => { $("modal-ok").onclick = () => { $("modal").hidden = true; res(); }; });
}

async function call(req) {
  const r = await invoke("helper_call", { req });
  if (!r || r.ok === false) throw new Error((r && r.error) || "erro desconhecido");
  return r;
}

async function ensureHelper(elevated) {
  // Imagens: sempre sem elevação. Discos: elevado. O backend reinicia o helper se mudar.
  if (S.helper && S.elevated === elevated) return;
  const r = await invoke("helper_start", { elevated });
  S.helper = true;
  S.elevated = !!r.elevated || elevated;
}

function goStep(n) {
  for (const i of [1, 2, 3]) {
    $("step" + i).hidden = i !== n;
    const li = document.querySelector(`.steps li[data-step="${i}"]`);
    li.classList.toggle("active", i === n);
    li.classList.toggle("done", i < n);
  }
  $("btn-restart").hidden = n === 1;
  $("btn-save-session").hidden = n === 1;
}

// ------------------------------------------------------------------ passo 1

async function loadDisks() {
  const list = $("disk-list");
  try {
    await ensureHelper(false);
    const r = await call({ cmd: "list_disks" });
    list.replaceChildren();
    if (!r.disks.length) list.append(el("p", "muted", "Nenhum disco encontrado."));
    for (const d of r.disks) {
      const c = el("div", "card action");
      c.tabIndex = 0; c.setAttribute("role", "button");
      c.append(el("div", "card-title", d.model || d.path));
      c.append(el("div", "muted", `${d.path} · ${human(d.size)}`));
      const tags = el("div");
      if (d.removable) tags.append(el("span", "tag", "Removível"));
      if (d.rotational === false) tags.append(el("span", "tag warn", "SSD/flash"));
      if (d.rotational === true) tags.append(el("span", "tag", "HDD"));
      if (!d.readable) tags.append(el("span", "tag", "Pedirá permissão de administrador"));
      c.append(tags);
      const img = el("button", "ghost small", "Copiar para imagem…");
      img.title = "Para discos com defeito: copia tudo para um arquivo, pulando setores ruins, e recupera da cópia";
      img.onclick = (e) => { e.stopPropagation(); imageDisk(d, !d.readable); };
      img.onkeydown = (e) => e.stopPropagation();
      c.append(img);
      const go = () => openSource(d.path, !d.readable);
      c.onclick = go;
      c.onkeydown = (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); go(); } };
      list.append(c);
    }
  } catch (e) {
    list.replaceChildren(el("p", "error", "Não foi possível listar os discos: " + e.message));
  }
}

function step1Error(msg) {
  const p = $("step1-error");
  p.textContent = msg; p.hidden = !msg;
}

async function openSource(path, needElevation) {
  step1Error("");
  try {
    await ensureHelper(needElevation);
    let r;
    try {
      r = await call({ cmd: "open", path });
    } catch (e) {
      if (!S.elevated && /permiss|denied|negad/i.test(e.message)) {
        await ensureHelper(true);
        r = await call({ cmd: "open", path });
      } else throw e;
    }
    S.deep = $("opt-deep").checked;
    showScanScreen(r);
    await call({ cmd: "scan", deep: S.deep });
  } catch (e) {
    step1Error(e.message);
  }
}

/** Copia o disco para um .img (tolerante a setores ruins) e depois oferece abrir a cópia. */
async function imageDisk(d, needElevation) {
  step1Error("");
  try {
    await ensureHelper(needElevation);
    let r;
    try {
      r = await call({ cmd: "open", path: d.path });
    } catch (e) {
      if (!S.elevated && /permiss|denied|negad/i.test(e.message)) {
        await ensureHelper(true);
        r = await call({ cmd: "open", path: d.path });
      } else throw e;
    }
    const ok = await confirmBox("Escolha uma pasta em OUTRO disco, com pelo menos " + human(d.size) +
      " livres. Se a cópia for interrompida, escolha a mesma pasta depois para continuar de onde parou.");
    if (!ok) return;
    const dest = await invoke("pick_folder");
    if (!dest) return;
    const name = (d.model || "disco").replace(/[^\p{L}\p{N}_-]+/gu, "_").slice(0, 60) || "disco";
    showScanScreen(r);
    S.imaging = true;
    $("scan-title").textContent = "Copiando o disco para uma imagem…";
    $("btn-results").hidden = true;
    clearInterval(S.statusTimer);
    $("live-counts").replaceChildren();
    await call({ cmd: "image", dest, name });
  } catch (e) {
    S.imaging = false;
    step1Error(e.message);
  }
}

// ------------------------------------------------------------------ passo 2

function showScanScreen(r) {
  goStep(2);
  S.scanning = true; S.quickDone = false;
  $("scan-title").textContent = "Procurando arquivos…";
  $("scan-source").textContent = `${r.source.model || r.source.path} · ${human(r.source.size)} · ${r.volumes.length} volume(s)`;
  const w = $("source-warnings");
  w.replaceChildren();
  if (r.source.rotational === false) {
    w.append(el("div", "warn-box",
      "Este é um SSD ou memória flash. Se o TRIM estiver ativo, o próprio disco pode ter apagado o conteúdo dos arquivos excluídos. Os nomes podem aparecer, mas o conteúdo pode vir zerado."));
  }
  for (const msg of r.warnings || []) w.append(el("div", "warn-box", msg));
  const h = r.health;
  if (h) {
    for (const msg of h.warnings || []) w.append(el("div", "warn-box danger", msg));
    const parts = [];
    if (h.power_on_hours != null) parts.push(`${h.power_on_hours.toLocaleString("pt-BR")} h ligado`);
    if (h.temperature_c != null) parts.push(`${h.temperature_c} °C`);
    if (h.percent_used != null) parts.push(`${h.percent_used}% da vida útil usada`);
    if (!(h.warnings || []).length) parts.unshift("Saúde do disco (SMART): sem problemas aparentes");
    if (parts.length) w.append(el("p", "muted", parts.join(" · ")));
  }
  $("bar").style.width = "0%";
  $("btn-results").disabled = true;
  $("btn-pause").disabled = false; $("btn-pause").textContent = "Pausar";
  $("btn-stop").disabled = false;
  clearInterval(S.statusTimer);
  S.statusTimer = setInterval(refreshCounts, 1500);
}

async function refreshCounts() {
  try {
    const st = await call({ cmd: "status" });
    const box = $("live-counts");
    box.replaceChildren();
    for (const [k, label] of Object.entries(CATS)) {
      const n = (st.categories || {})[k] || 0;
      if (!n) continue;
      const c = el("div", "card");
      c.append(el("div", "n", n.toLocaleString("pt-BR")), el("div", "muted", label));
      box.append(c);
    }
    return st;
  } catch { return null; }
}

function onEvent(ev) {
  const p = ev.payload || {};
  switch (p.event) {
    case "progress":
      if (p.phase === "quick") {
        $("scan-phase").textContent = `Varredura rápida: volume ${p.volume + 1} de ${p.of}`;
        $("bar").style.width = Math.round(((p.volume + 1) / p.of) * (S.deep ? 15 : 100)) + "%";
      } else if (p.phase === "rebuild") {
        $("bar").style.width = "100%";
        $("scan-phase").textContent = "Remontando pastas de volumes formatados…";
      } else {
        const pct = p.total ? (p.done / p.total) * 100 : 0;
        $("bar").style.width = (15 + pct * 0.85).toFixed(1) + "%";
        $("scan-phase").textContent = `Varredura profunda: ${pct.toFixed(1).replace(".", ",")}% (${human(p.done)} de ${human(p.total)})`;
      }
      break;
    case "image_progress": {
      const pct = p.total ? (p.pos / p.total) * 100 : 0;
      $("bar").style.width = pct.toFixed(1) + "%";
      const pass = ["", "leitura rápida", "áreas puladas", "setor a setor"][p.pass] || "";
      $("scan-phase").textContent = `Passada ${p.pass} (${pass}): copiados ${human(p.finished)} de ${human(p.total)}` +
        (p.bad ? ` · ilegíveis ${human(p.bad)}` : "");
      break;
    }
    case "image_done": {
      S.imaging = false;
      $("btn-pause").disabled = true; $("btn-stop").disabled = true;
      $("btn-results").hidden = false;
      $("scan-title").textContent = p.stopped ? "Cópia interrompida" : "Cópia concluída";
      const box = el("div");
      box.append(el("p", null, `Copiados ${human(p.finished)} de ${human(p.total)}.` + (p.bad ? ` ${human(p.bad)} ilegíveis (ficaram zerados na imagem).` : "")));
      box.append(el("p", null, "Imagem: " + p.image));
      box.append(el("p", "muted", "Mapa: " + p.map + (p.stopped ? " — escolha a mesma pasta para continuar a cópia." : "")));
      if (!p.stopped) box.append(el("p", null, "Agora a recuperação será feita a partir da imagem, sem mexer mais no disco."));
      modal(p.stopped ? "Cópia interrompida" : "Cópia concluída", box).then(() => {
        if (!p.stopped) openSource(p.image, false);
        else goStep(1);
      });
      break;
    }
    case "image_error":
      S.imaging = false;
      $("btn-results").hidden = false;
      modal("Não foi possível copiar o disco", p.error || "erro desconhecido").then(() => goStep(1));
      break;
    case "paused":
      $("scan-phase").textContent = "Pausado. Você pode salvar a sessão e continuar depois.";
      break;
    case "quick_done":
      S.quickDone = true;
      $("btn-results").disabled = false;
      if (!S.deep) $("bar").style.width = "100%";
      break;
    case "scan_done":
      S.scanning = false;
      $("bar").style.width = p.stopped ? $("bar").style.width : "100%";
      $("scan-title").textContent = p.stopped ? "Varredura interrompida" : "Varredura concluída";
      $("scan-phase").textContent = p.stopped ? "Os resultados até aqui estão disponíveis. Salve a sessão para continuar depois." : "";
      $("btn-pause").disabled = true; $("btn-stop").disabled = true;
      $("btn-results").disabled = false;
      refreshCounts();
      if (!$("step3").hidden) refreshResults();
      break;
    case "scan_error":
      S.scanning = false;
      modal("Erro na varredura", p.error || "erro desconhecido");
      break;
    case "helper_exit":
      S.helper = false; S.elevated = false;
      if (S.scanning || S.imaging) modal("O processo de leitura foi encerrado", "Abra o disco novamente. Se salvou a sessão, você pode continuar dela.");
      S.scanning = false; S.imaging = false;
      break;
  }
}

// ------------------------------------------------------------------ passo 3

async function showResults() {
  goStep(3);
  clearInterval(S.statusTimer);
  await refreshResults();
}

async function refreshResults() {
  const st = await refreshCounts();
  renderTypeList(st);
  if (S.view === "tree") await renderTreeRoots();
  await reloadList();
}

function renderTypeList(st) {
  const nav = $("type-list");
  nav.replaceChildren();
  const cats = (st && st.categories) || {};
  const total = Object.values(cats).reduce((a, b) => a + b, 0);
  const add = (key, label, n) => {
    const b = el("button");
    b.append(el("span", null, label), el("span", "muted", (n || 0).toLocaleString("pt-BR")));
    b.classList.toggle("active", S.category === key);
    b.onclick = () => { S.category = key; renderTypeList(st); reloadList(); };
    nav.append(b);
  };
  add("", "Todos", total);
  for (const [k, label] of Object.entries(CATS)) if (cats[k]) add(k, label, cats[k]);
}

async function renderTreeRoots() {
  const nav = $("tree");
  nav.replaceChildren();
  const r = await call({ cmd: "children" });
  for (const it of r.items) nav.append(treeNode(it, 0));
}

function treeNode(it, depth) {
  const wrap = el("div");
  const b = el("button", "tree-node");
  b.style.setProperty("--depth", depth);
  const label = el("span", null, "▸ " + it.name);
  b.append(label);
  const kids = el("div");
  let open = false;
  b.onclick = async () => {
    for (const x of document.querySelectorAll("#tree button.active")) x.classList.remove("active");
    b.classList.add("active");
    S.treeNode = it.id;
    await reloadList();
    open = !open;
    label.textContent = (open ? "▾ " : "▸ ") + it.name;
    kids.replaceChildren();
    if (open) {
      const r = await call({ cmd: "children", node: it.id });
      for (const c of r.items.filter((x) => x.dir)) kids.append(treeNode(c, depth + 1));
    }
  };
  wrap.append(b, kids);
  return wrap;
}

function filters() {
  return {
    text: $("search").value.trim(),
    deleted: $("f-deleted").checked,
    min_confidence: $("f-conf").value,
  };
}

async function reloadList() {
  S.rows = []; S.total = 0; S.loading.clear();
  $("list").scrollTop = 0;
  if (S.view === "tree") {
    if (!S.treeNode) { renderList(); return; }
    const r = await call({ cmd: "children", node: S.treeNode });
    const f = filters();
    const t = f.text.toLowerCase();
    S.rows = r.items.filter((x) => !x.dir
      && (!f.deleted || x.origin !== "live")
      && (!t || x.name.toLowerCase().includes(t))
      && (f.min_confidence !== "high" || x.confidence === "high")
      && (f.min_confidence !== "medium" || x.confidence !== "low"));
    S.total = S.rows.length;
    renderList();
  } else {
    await loadPage(0);
  }
}

async function loadPage(offset) {
  const key = Math.floor(offset / PAGE) * PAGE;
  if (S.loading.has(key)) return;
  S.loading.add(key);
  try {
    const r = await call({ cmd: "query", category: S.category, offset: key, limit: PAGE, ...filters() });
    S.total = r.total;
    r.items.forEach((it, i) => { S.rows[key + i] = it; });
  } catch (e) {
    $("list-count").textContent = "Erro: " + e.message;
  }
  renderList();
}

function renderList() {
  const list = $("list"), inner = $("list-inner");
  inner.style.height = S.total * ROW_H + "px";
  const first = Math.max(0, Math.floor(list.scrollTop / ROW_H) - 10);
  const last = Math.min(S.total, first + Math.ceil(list.clientHeight / ROW_H) + 20);
  inner.replaceChildren();
  for (let i = first; i < last; i++) {
    const it = S.rows[i];
    if (!it) { if (S.view === "type") loadPage(i); continue; }
    const r = el("div", "r");
    r.style.top = i * ROW_H + "px";
    if (S.current === it.id) r.classList.add("current");
    const cb = el("input");
    cb.type = "checkbox";
    cb.checked = S.selected.has(it.id);
    cb.setAttribute("aria-label", "Selecionar " + it.name);
    cb.onclick = (e) => { e.stopPropagation(); toggle(it, cb.checked); };
    const name = el("span", "name", it.name);
    if (it.path && S.view === "type") name.append(el("span", "path", it.path));
    name.title = it.path || it.name;
    r.append(el("span").appendChild(cb).parentNode, name, el("span", null, human(it.size)), el("span", null, date(it.mtime)),
      el("span", "st-" + it.confidence, CONF[it.confidence] || ""));
    r.onclick = () => { S.current = it.id; renderList(); preview(it); };
    inner.append(r);
  }
  $("list-count").textContent = S.total.toLocaleString("pt-BR") + " arquivo(s)";
}

function toggle(it, on) {
  if (on) S.selected.set(it.id, it.size || 0); else S.selected.delete(it.id);
  updateSelection();
}

function updateSelection() {
  let bytes = 0;
  for (const v of S.selected.values()) bytes += v;
  $("sel-summary").textContent = S.selected.size
    ? `${S.selected.size.toLocaleString("pt-BR")} arquivo(s) selecionado(s) · ${human(bytes)}`
    : "Nenhum arquivo selecionado";
  $("btn-recover").disabled = S.selected.size === 0;
}

async function selectAll(on) {
  if (!on) { S.selected.clear(); updateSelection(); renderList(); return; }
  if (S.view === "tree") {
    for (const it of S.rows) S.selected.set(it.id, it.size || 0);
  } else {
    for (let off = 0; off < S.total && off < 1_000_000; off += 2000) {
      const r = await call({ cmd: "query", category: S.category, offset: off, limit: 2000, ...filters() });
      for (const it of r.items) S.selected.set(it.id, it.size || 0);
      if (!r.items.length) break;
    }
  }
  updateSelection(); renderList();
}

function b64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function hexdump(bytes, max) {
  const lines = [];
  for (let i = 0; i < Math.min(bytes.length, max); i += 16) {
    const row = bytes.slice(i, i + 16);
    const hex = Array.from(row, (b) => b.toString(16).padStart(2, "0")).join(" ");
    const asc = Array.from(row, (b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : ".")).join("");
    lines.push(i.toString(16).padStart(8, "0") + "  " + hex.padEnd(48) + " " + asc);
  }
  return lines.join("\n");
}

async function preview(it) {
  const body = $("preview-body"), meta = $("preview-meta");
  if (S.previewUrl) { URL.revokeObjectURL(S.previewUrl); S.previewUrl = null; }
  body.replaceChildren(el("p", "muted", "Carregando…"));
  body.style.flexDirection = "";
  meta.replaceChildren();
  const addMeta = (k, v) => { if (v) meta.append(el("dt", null, k), el("dd", null, v)); };
  addMeta("Nome", it.name);
  addMeta("Caminho", it.path);
  addMeta("Tamanho", human(it.size));
  addMeta("Data", date(it.mtime));
  addMeta("Origem", ORIGIN[it.origin]);
  addMeta("Estado", CONF[it.confidence]);
  try {
    const media = /\.(mp3|wav|ogg|oga|opus|flac|m4a|aac|mp4|m4v|mov|webm|mkv|ogv)$/i.test(it.name);
    const r = await call({ cmd: "preview", entry: it.id, max: (media ? 16 : 8) * 1024 * 1024 });
    if (S.current !== it.id) return;
    const bytes = b64ToBytes(r.data);
    body.replaceChildren();
    if (/^(image|audio|video)\//.test(r.mime) && (!r.truncated || !r.mime.startsWith("image/"))) {
      S.previewUrl = URL.createObjectURL(new Blob([bytes], { type: r.mime }));
      let m;
      if (r.mime.startsWith("image/")) {
        m = el("img"); m.alt = "Pré-visualização de " + it.name;
        m.onerror = () => body.replaceChildren(el("p", "muted", "A imagem não pôde ser exibida: o conteúdo pode estar danificado."));
      } else {
        m = el(r.mime.startsWith("audio/") ? "audio" : "video"); m.controls = true;
        m.onerror = () => body.replaceChildren(el("p", "muted", "Este conteúdo não pôde ser reproduzido: formato sem suporte no visualizador ou arquivo danificado."));
        if (r.truncated) body.append(el("p", "muted", "Arquivo grande: só o início (16 MiB) é reproduzido na pré-visualização."));
      }
      m.src = S.previewUrl;
      body.append(m);
    } else if (r.kind === "office") {
      const txt = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
      body.append(el("p", "muted", "Texto extraído do documento (sem formatação)" + (r.truncated ? ", parcial." : ".")));
      body.append(el("pre", null, txt.trim() ? txt : "(o documento não tem texto legível)"));
      body.style.flexDirection = "column";
    } else if (r.mime === "text/plain") {
      const txt = new TextDecoder("utf-8", { fatal: false }).decode(bytes.slice(0, 64 * 1024));
      body.append(el("pre", null, txt));
    } else {
      const note = el("p", "muted", "Sem pré-visualização para este tipo. Primeiros bytes:");
      body.append(note, el("pre", null, hexdump(bytes, 1024)));
      body.style.flexDirection = "column";
    }
    if (bytes.length && bytes.every((b) => b === 0)) {
      body.prepend(el("p", "error", "O conteúdo está todo zerado (comum em SSD com TRIM)."));
    }
  } catch (e) {
    body.replaceChildren(el("p", "error", "Não foi possível ler: " + e.message));
  }
}

async function recover() {
  const dest = await invoke("pick_folder");
  if (!dest) return;
  $("btn-recover").disabled = true;
  $("sel-summary").textContent = "Recuperando… não desligue o computador.";
  try {
    const r = await call({ cmd: "export", ids: [...S.selected.keys()], dest });
    const box = el("div");
    box.append(el("p", null, `${r.exported.toLocaleString("pt-BR")} arquivo(s) recuperado(s) (${human(r.bytes)}) em:`));
    box.append(el("p", null, r.dest));
    if (r.failed.length) {
      box.append(el("p", "error", `${r.failed.length} arquivo(s) não puderam ser recuperados:`));
      const ul = el("ul");
      for (const f of r.failed.slice(0, 50)) ul.append(el("li", null, `${f.path}: ${f.error}`));
      box.append(ul);
    }
    await modal("Recuperação concluída", box);
  } catch (e) {
    await modal("Não foi possível recuperar", e.message);
  }
  updateSelection();
}

/** Relatório HTML (para ler/imprimir) ou CSV (planilha) com os filtros atuais. */
async function report() {
  const format = await new Promise((res) => {
    const box = el("div");
    box.append(el("p", null, "Gera a lista dos arquivos encontrados, com os filtros atuais, numa pasta à sua escolha."));
    const row = el("div", "row gap");
    const b1 = el("button", "primary", "HTML (para ler ou imprimir)");
    const b2 = el("button", null, "CSV (para planilha)");
    b1.onclick = () => { $("modal").hidden = true; res("html"); };
    b2.onclick = () => { $("modal").hidden = true; res("csv"); };
    row.append(b1, b2);
    box.append(row);
    modal("Relatório", box).then(() => res(null));
    $("modal-ok").textContent = "Cancelar";
  }).finally(() => { $("modal-ok").textContent = "OK"; });
  if (!format) return;
  const dest = await invoke("pick_folder");
  if (!dest) return;
  try {
    const r = await call({ cmd: "report", dest, format, category: S.category, ...filters() });
    await modal("Relatório criado", `${r.rows.toLocaleString("pt-BR")} arquivo(s) listado(s) em ${r.path}`);
  } catch (e) {
    await modal("Não foi possível criar o relatório", e.message);
  }
}

async function saveSession() {
  const path = await invoke("save_file");
  if (!path) return;
  try {
    await call({ cmd: "save_session", path });
    await modal("Sessão salva", "Você pode fechar o programa e continuar depois pelo passo 1, em “Continuar uma recuperação salva”.");
  } catch (e) {
    await modal("Não foi possível salvar a sessão", e.message);
  }
}

async function loadSession() {
  step1Error("");
  const path = await invoke("pick_file", { kind: "session" });
  if (!path) return;
  try {
    await ensureHelper(false);
    let st;
    try {
      st = await call({ cmd: "load_session", path });
    } catch (e) {
      if (!S.elevated && /permiss|denied|negad/i.test(e.message)) {
        await ensureHelper(true);
        st = await call({ cmd: "load_session", path });
      } else throw e;
    }
    S.deep = !!st.carve;
    await showResults();
    if (st.carve && !st.carve.done) {
      const go = await confirmBox("A varredura profunda desta sessão não terminou. Continuar de onde parou?");
      if (go) {
        showScanScreen({ source: { path: "", size: st.carve.len }, volumes: st.volumes, warnings: [] });
        $("btn-results").disabled = false;
        await call({ cmd: "scan", deep: true });
      }
    }
  } catch (e) {
    goStep(1);
    step1Error(e.message);
  }
}

function confirmBox(text) {
  return new Promise((res) => {
    const box = el("div");
    box.append(el("p", null, text));
    const no = el("button", "ghost", "Agora não");
    const row = el("div", "row gap");
    row.append(no);
    box.append(row);
    no.onclick = () => { $("modal").hidden = true; res(false); };
    modal("Continuar?", box).then(() => res(true));
    $("modal-ok").textContent = "Continuar";
  }).finally(() => { $("modal-ok").textContent = "OK"; });
}

// ------------------------------------------------------------------ sobre

async function showAbout() {
  try {
    $("about-version").textContent = await window.__TAURI__.app.getVersion();
  } catch {
    $("about-version").textContent = "";
  }
  $("about").hidden = false;
  $("about-ok").focus();
}

// ------------------------------------------------------------------ ligações

function bind() {
  $("card-image").onclick = async () => {
    const p = await invoke("pick_file", { kind: "image" });
    if (p) openSource(p, false);
  };
  $("card-session").onclick = loadSession;
  for (const id of ["card-image", "card-session"]) {
    $(id).onkeydown = (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); $(id).click(); } };
  }
  $("btn-pause").onclick = async () => {
    const paused = $("btn-pause").textContent === "Continuar";
    await call({ cmd: paused ? "resume" : "pause" });
    $("btn-pause").textContent = paused ? "Pausar" : "Continuar";
  };
  $("btn-stop").onclick = () => call({ cmd: "stop" });
  $("btn-results").onclick = showResults;
  $("btn-restart").onclick = () => location.reload();
  $("btn-about").onclick = showAbout;
  $("about-ok").onclick = () => { $("about").hidden = true; $("btn-about").focus(); };
  $("about").onkeydown = (e) => { if (e.key === "Escape") $("about-ok").click(); };
  $("btn-save-session").onclick = saveSession;
  $("btn-recover").onclick = recover;
  $("btn-report").onclick = report;
  $("tab-type").onclick = () => { S.view = "type"; $("tab-type").classList.add("active"); $("tab-tree").classList.remove("active"); $("type-list").hidden = false; $("tree").hidden = true; reloadList(); };
  $("tab-tree").onclick = async () => { S.view = "tree"; $("tab-tree").classList.add("active"); $("tab-type").classList.remove("active"); $("type-list").hidden = true; $("tree").hidden = false; S.treeNode = null; await renderTreeRoots(); reloadList(); };
  let t;
  $("search").oninput = () => { clearTimeout(t); t = setTimeout(reloadList, 250); };
  $("f-deleted").onchange = reloadList;
  $("f-conf").onchange = reloadList;
  $("sel-all").onchange = (e) => selectAll(e.target.checked);
  $("list").onscroll = () => requestAnimationFrame(renderList);
  window.onresize = () => renderList();
  document.onkeydown = (e) => { if (e.key === "Escape" && !$("modal").hidden) $("modal-ok").click(); };
}

listen("helper-event", onEvent);
bind();
loadDisks();
