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

// Rótulos traduzidos na hora de mostrar (o idioma pode mudar com o programa aberto).
const CATS = {
  fotos: "Fotos", documentos: "Documentos", videos: "Vídeos", audio: "Áudio",
  compactados: "Compactados", emails: "E-mails", outros: "Outros",
};
const ORIGIN = { live: "Existente", deleted: "Excluído", orphan: "Excluído (pasta perdida)", carved: "Achado pelo conteúdo" };
const CONF = { high: "Ótima chance", medium: "Pode estar danificado", low: "Provavelmente sobrescrito" };
const num = (n) => Number(n || 0).toLocaleString(locale());
const ROW_H = 32;
const PAGE = 500;

const S = {
  elevated: false, helper: false, deep: true, scanning: false, quickDone: false,
  view: "type", category: "", treeNode: null,
  rows: [], total: 0, loading: new Set(), current: null,
  selected: new Map(), // id -> size
  statusTimer: null, previewUrl: null, paused: false,
};

function human(n) {
  if (n === null || n === undefined) return "";
  const u = ["B", "KB", "MB", "GB", "TB"];
  let v = Number(n), i = 0;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return (i === 0 ? v : v.toFixed(1)).toString().replace(".", LANG === "en" ? "." : ",") + " " + u[i];
}
function date(ts) {
  if (!ts) return "";
  try { return new Date(ts * 1000).toLocaleString(locale(), { dateStyle: "short", timeStyle: "short" }); } catch { return ""; }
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
  let r;
  try { r = await invoke("helper_call", { req }); } catch (e) { throw new Error(tm(e && e.message ? e.message : e)); }
  if (!r || r.ok === false) {
    const e = new Error((r && r.error) || t("erro desconhecido"));
    e.code = (r && r.code) || "";
    e.lvs = (r && r.lvs) || [];
    throw e;
  }
  return r;
}

async function ensureHelper(elevated) {
  // Imagens: sempre sem elevação. Discos: elevado. O backend reinicia o helper se mudar.
  if (S.helper && S.elevated === elevated) return;
  let r;
  try { r = await invoke("helper_start", { elevated }); } catch (e) { throw new Error(tm(e && e.message ? e.message : e)); }
  S.helper = true;
  S.elevated = !!r.elevated || elevated;
  try { await call({ cmd: "set_lang", lang: LANG }); } catch { /* sem tradução das mensagens */ }
}

function goStep(n) {
  $("adv").hidden = true;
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
    S.disks = r.disks;
    list.replaceChildren();
    if (!r.disks.length) list.append(el("p", "muted", t("Nenhum disco encontrado.")));
    for (const d of r.disks) {
      const c = el("div", "card action");
      c.tabIndex = 0; c.setAttribute("role", "button");
      c.append(el("div", "card-title", d.model || d.path));
      c.append(el("div", "muted", `${d.path} · ${human(d.size)}`));
      const tags = el("div");
      if (d.removable) tags.append(el("span", "tag", t("Removível")));
      if (d.rotational === false) tags.append(el("span", "tag warn", "SSD/flash"));
      if (d.rotational === true) tags.append(el("span", "tag", "HDD"));
      if (!d.readable) tags.append(el("span", "tag", t("Pedirá permissão de administrador")));
      c.append(tags);
      const img = el("button", "ghost small", t("Copiar para imagem…"));
      img.title = t("Para discos com defeito: copia tudo para um arquivo, pulando setores ruins, e recupera da cópia");
      img.onclick = (e) => { e.stopPropagation(); imageDisk(d, !d.readable); };
      img.onkeydown = (e) => e.stopPropagation();
      c.append(img);
      const go = () => openSource(d.path, !d.readable);
      c.onclick = go;
      c.onkeydown = (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); go(); } };
      list.append(c);
    }
  } catch (e) {
    list.replaceChildren(el("p", "error", t("Não foi possível listar os discos: {e}", { e: e.message })));
  }
}

function step1Error(msg) {
  const p = $("step1-error");
  p.textContent = msg; p.hidden = !msg;
}

async function openSource(path, needElevation) {
  return openReq({ path }, needElevation);
}

/** Abre a fonte descrita em `base` ({path} ou {paths, raid}) e começa a varredura. */
async function openReq(base, needElevation) {
  step1Error("");
  try {
    await ensureHelper(needElevation);
    let r;
    try {
      r = await openWithLv(base);
    } catch (e) {
      if (!S.elevated && /permiss|denied|negad/i.test(e.message)) {
        await ensureHelper(true);
        r = await openWithLv(base);
      } else throw e;
    }
    r = await unlockIfEncrypted(r, S.openBase);
    S.deep = $("opt-deep").checked;
    const hash = await openCase();
    showScanScreen(r);
    if (hash) await hashSource();
    await call({ cmd: "scan", deep: S.deep });
  } catch (e) {
    goStep(1);
    step1Error(e.message);
  }
}

// ------------------------------------------------------------------ modo pericial

/** Com o modo pericial marcado, abre o caso para a fonte aberta. Devolve se é para calcular
 *  o hash da fonte. Um caso já informado continua (ex.: disco copiado e depois a imagem). */
async function openCase() {
  showCase(null);
  if (!$("opt-case").checked) return false;
  let error = "";
  for (;;) {
    const again = S.caseReq;
    const req = again || await caseBox(error);
    if (!req) throw new Error(t("Abertura cancelada."));
    try {
      const r = await call({ cmd: "case_open", ...req });
      S.caseReq = req;
      showCase(r.id);
      return !again && req.hash;
    } catch (e) {
      S.caseReq = null;
      error = e.message;
    }
  }
}

function showCase(id) {
  $("case-tag").hidden = $("btn-case").hidden = !id;
  if (id) $("case-tag").textContent = t("Caso {id}", { id });
}

/** Pede os dados do caso e a pasta; devolve o pedido ou null. */
async function caseBox(error) {
  const box = el("div");
  box.append(el("p", null, t("Cada ação fica num registro em que uma linha confirma a anterior por hash. Escolha uma pasta em OUTRO disco; usar a mesma pasta continua o caso.")));
  const last = S.caseLast || {};
  const field = (label, key, tag) => {
    const l = el("label", "field", t(label));
    const i = el(tag || "input", "password");
    i.value = last[key] || ""; i.spellcheck = false;
    l.append(i); box.append(l);
    return i;
  };
  const f = {
    case_id: field("Número do caso", "case_id"), examiner: field("Responsável", "examiner"),
    evidence: field("Descrição da evidência", "evidence"), notes: field("Observações", "notes", "textarea"),
  };
  const h = el("label", "check"), hash = el("input");
  hash.type = "checkbox"; hash.checked = last.hash !== false;
  h.append(hash, el("span", null, t("Calcular o SHA-256 da fonte inteira antes (lê o disco todo; em disco com defeito, prefira copiar para imagem)")));
  const dirRow = el("div", "row gap wrap"), pick = el("button", "ghost", t("Pasta do caso…")), dirText = el("span", "muted", last.dest || t("nenhuma pasta escolhida"));
  let dest = last.dest || "";
  pick.onclick = async () => { const p = await invoke("pick_folder"); if (p) { dest = p; dirText.textContent = p; } };
  dirRow.append(pick, dirText);
  const err = el("p", "error", error); err.setAttribute("role", "alert"); err.hidden = !error;
  const cancel = el("button", "ghost", t("Cancelar")), row = el("div", "row gap");
  row.append(cancel);
  box.append(h, dirRow, el("p", "muted", t("Isto documenta o uso do programa; não substitui um bloqueador de escrita nem os procedimentos periciais exigidos pela lei.")), err, row);
  return new Promise((res) => {
    cancel.onclick = () => { $("modal").hidden = true; res(null); };
    modal(t("Modo pericial"), box);
    $("modal-ok").textContent = t("Abrir caso");
    $("modal-ok").onclick = () => {
      const req = { dest, hash: hash.checked };
      for (const k in f) req[k] = f[k].value.trim();
      S.caseLast = req;
      if (!req.case_id || !req.examiner || !dest) {
        err.textContent = t("Informe o número do caso, o responsável e a pasta."); err.hidden = false;
        return;
      }
      $("modal").hidden = true;
      res(req);
    };
    f.case_id.focus();
  }).finally(() => { $("modal-ok").textContent = t("OK"); });
}

/** SHA-256 da fonte inteira; "Parar" pula esta etapa. */
async function hashSource() {
  $("scan-title").textContent = t("Calculando o SHA-256 da fonte…");
  $("scan-phase").textContent = t("“Parar” pula esta etapa e segue para a varredura.");
  const end = new Promise((res) => { S.hashWait = res; });
  await call({ cmd: "hash" });
  const r = await end;
  if (r.event !== "hash_done") throw new Error(r.error || t("erro desconhecido"));
  const w = $("source-warnings");
  if (r.sha256) w.append(el("p", "muted hash", t("SHA-256 da fonte: {h}", { h: r.sha256 })));
  else w.append(el("div", "warn-box", t("O hash da fonte não foi calculado até o fim.")));
  if (r.unreadable) w.append(el("div", "warn-box", t("{n} ilegíveis, contados como zeros no hash.", { n: human(r.unreadable) })));
  $("scan-title").textContent = t("Procurando arquivos…");
  $("scan-phase").textContent = "";
  $("bar").style.width = "0%";
}

async function custodyReport() {
  try {
    const r = await call({ cmd: "case_report" });
    const box = el("div");
    box.append(el("p", null, t("Salvo em: {p}", { p: r.path })));
    box.append(el("p", null, t("Anote o último hash do registro fora do computador; com ele, qualquer mudança posterior é percebida:")), el("p", "hash", r.last_hash));
    await modal(t("Relatório de custódia criado"), box);
  } catch (e) {
    await modal(t("Não foi possível criar o relatório"), e.message);
  }
}

/** Aviso de que uma ação terminou, mas não foi registrada. */
function caseError(msg) {
  if (msg) modal(t("Registro pericial"), msg);
}

/** Abre; com LVM de vários volumes lógicos, pergunta qual. Guarda o pedido em S.openBase. */
async function openWithLv(base) {
  try {
    const r = await call({ cmd: "open", ...base });
    S.openBase = base;
    return r;
  } catch (e) {
    if (e.code !== "needs_lv") throw e;
    const lv = await lvBox(e.lvs);
    if (lv === null) throw new Error(t("Abertura cancelada."));
    const b2 = { ...base, lv };
    const r = await call({ cmd: "open", ...b2 });
    S.openBase = b2;
    return r;
  }
}

/** Volume criptografado (LUKS/BitLocker): pede a senha e reabre já decifrado. Sem senha,
 *  segue com os dados cifrados (só o carving roda, e quase nada aparece). */
async function unlockIfEncrypted(r, base) {
  const enc = (r.encrypted || [])[0];
  if (!enc) return r;
  let error = "";
  for (;;) {
    const key = await passwordBox(t("Volume criptografado"),
      t("{label} está criptografado ({kind}). Digite a senha (no BitLocker também serve a chave de recuperação de 48 dígitos) para analisar o conteúdo. Ela não é gravada em lugar nenhum.", { label: enc.label, kind: enc.kind }), error);
    if (key === null) {
      r.warnings = [...(r.warnings || []), t("Sem a senha, os dados do volume criptografado continuam cifrados: quase nada será encontrado.")];
      return r;
    }
    try {
      return await call({ cmd: "open", ...base, key, unlock_at: enc.start });
    } catch (e) {
      error = e.message;
    }
  }
}

/** Escolha do volume lógico do LVM; devolve "vg/lv", "" (sem LVM) ou null (cancelado). */
function lvBox(lvs) {
  return new Promise((res) => {
    const box = el("div");
    box.append(el("p", null, t("Este disco tem volumes lógicos do LVM. Escolha qual analisar.")));
    const opts = [...lvs.map((l) => ({ id: l.id, text: `${l.id} · ${human(l.size)} · ${l.kind}` })),
      { id: "", text: t("O disco em si, sem o LVM") }];
    opts.forEach((o, i) => {
      const lab = el("label", "check");
      const r = el("input");
      r.type = "radio"; r.name = "lv"; r.value = o.id; r.checked = i === 0;
      lab.append(r, " ", o.text);
      box.append(lab);
    });
    const cancel = el("button", "ghost", t("Cancelar"));
    const row = el("div", "row gap");
    row.append(cancel);
    box.append(row);
    let done = false;
    const finish = (v) => { if (done) return; done = true; $("modal").hidden = true; res(v); };
    cancel.onclick = () => finish(null);
    modal(t("Volume lógico (LVM)"), box).then(() => finish(box.querySelector("input[name=lv]:checked").value));
    $("modal-ok").textContent = t("Abrir");
  }).finally(() => { $("modal-ok").textContent = t("OK"); });
}

/** Vários discos: membros do RAID/LVM e, opcionalmente, os parâmetros do RAID. */
async function raidOpen() {
  step1Error("");
  if (!S.disks) {
    try { await ensureHelper(false); S.disks = (await call({ cmd: "list_disks" })).disks; } catch { S.disks = []; }
  }
  const members = []; // { path, label, disk } ou null (ausente)
  const box = el("div");
  box.append(el("p", null, t("Adicione os discos ou imagens do RAID ou do grupo LVM. Com superblocos do md (RAID do Linux) ou LVM, a ordem não importa; nos demais, use a ordem dos discos na controladora, ou deixe o MasterRecover deduzir.")));
  const list = el("ol", "members");
  const draw = () => {
    list.replaceChildren();
    if (!members.length) list.append(el("li", "muted", t("Nenhum membro ainda.")));
    members.forEach((m, i) => {
      const li = el("li");
      li.append(m ? m.label : t("— membro ausente —"));
      if (i > 0) {
        const up = el("button", "ghost small", "↑");
        up.title = t("Subir");
        up.onclick = () => { [members[i - 1], members[i]] = [members[i], members[i - 1]]; draw(); };
        li.append(" ", up);
      }
      const rm = el("button", "ghost small", "✕");
      rm.title = t("Remover");
      rm.onclick = () => { members.splice(i, 1); draw(); };
      li.append(" ", rm);
      list.append(li);
    });
  };
  draw();
  box.append(list);
  const add = el("div", "row gap wrap");
  const pick = el("select");
  pick.setAttribute("aria-label", t("Disco"));
  pick.append(new Option(t("Adicionar disco…"), ""));
  for (const d of S.disks || []) pick.append(new Option(`${d.model || d.path} · ${d.path} · ${human(d.size)}`, d.path));
  pick.onchange = () => {
    const d = (S.disks || []).find((x) => x.path === pick.value);
    if (d && !members.some((m) => m && m.path === d.path)) members.push({ path: d.path, label: `${d.model || d.path} (${d.path})`, disk: d });
    pick.value = ""; draw();
  };
  const img = el("button", "ghost", t("Adicionar imagem…"));
  img.onclick = async () => {
    const p = await invoke("pick_file", { kind: "image", names: [t("Imagens de disco"), t("Todos os arquivos")] });
    if (p && !members.some((m) => m && m.path === p)) { members.push({ path: p, label: p }); draw(); }
  };
  const miss = el("button", "ghost", t("Membro ausente"));
  miss.title = t("Um disco do RAID que não está disponível (só com parâmetros informados)");
  miss.onclick = () => { members.push(null); draw(); };
  add.append(pick, img, miss);
  box.append(add);
  // Parâmetros.
  const auto = el("label", "check"), manual = el("label", "check");
  const ra = el("input"), rm = el("input");
  ra.type = rm.type = "radio"; ra.name = rm.name = "raidmode"; ra.checked = true;
  auto.append(ra, " ", t("Detectar automaticamente (superblocos md, LVM ou dedução)"));
  manual.append(rm, " ", t("Informar os parâmetros do RAID"));
  box.append(auto, manual);
  const params = el("div", "row gap wrap");
  const sel = (label, values) => {
    const s = el("select");
    s.setAttribute("aria-label", label);
    for (const [v, text] of values) s.append(new Option(text, v));
    return s;
  };
  const level = sel(t("Nível"), [["5", "RAID 5"], ["0", "RAID 0"], ["1", "RAID 1"], ["6", "RAID 6"], ["10", "RAID 10"], ["4", "RAID 4"], ["linear", t("Linear (JBOD)")]]);
  const chunk = sel(t("Tamanho do bloco (chunk)"), ["4K", "8K", "16K", "32K", "64K", "128K", "256K", "512K", "1M", "2M"].map((c) => [c, c]));
  chunk.value = "64K";
  const layout = sel(t("Distribuição da paridade"), [["ls", "left-symmetric"], ["la", "left-asymmetric"], ["rs", "right-symmetric"], ["ra", "right-asymmetric"], ["p0", t("paridade no primeiro")], ["pn", t("paridade no último")]]);
  const offset = el("input");
  offset.value = "0"; offset.size = 8;
  offset.setAttribute("aria-label", t("Início dos dados em cada disco"));
  offset.title = t("Início dos dados em cada disco (ex.: 0, 1M, 0x100000)");
  params.append(level, chunk, layout, offset);
  params.hidden = true;
  ra.onchange = rm.onchange = () => { params.hidden = !rm.checked; };
  box.append(params);
  const err = el("p", "error");
  err.hidden = true;
  box.append(err);
  const cancel = el("button", "ghost", t("Cancelar"));
  const row = el("div", "row gap");
  row.append(cancel);
  box.append(row);
  const chosen = await new Promise((res) => {
    let done = false;
    const finish = (v) => { if (done) return; done = true; $("modal").hidden = true; res(v); };
    cancel.onclick = () => finish(null);
    const ok = () => {
      const present = members.filter(Boolean);
      if (members.length < 2 || !present.length) { err.textContent = t("Adicione pelo menos dois membros."); err.hidden = false; reopen(); return; }
      if (members.includes(null) && !rm.checked) { err.textContent = t("Membro ausente só com os parâmetros informados."); err.hidden = false; reopen(); return; }
      const txt = offset.value.trim();
      if (rm.checked && !/^(0x[0-9a-f]+|[0-9]+[km]?)$/i.test(txt)) { err.textContent = t("Offset inválido"); err.hidden = false; reopen(); return; }
      const off = /^0x/i.test(txt) ? parseInt(txt.slice(2), 16) : txt;
      const base = { paths: members.map((m) => (m ? m.path : null)) };
      if (rm.checked) base.raid = { level: level.value, chunk: chunk.value, layout: layout.value, offsets: off };
      finish({ base, elevate: present.some((m) => m.disk && !m.disk.readable) });
    };
    const reopen = () => { $("modal").hidden = false; $("modal-ok").onclick = ok; };
    modal(t("Vários discos (RAID ou LVM)"), box);
    $("modal-ok").onclick = ok;
    $("modal-ok").textContent = t("Abrir");
  }).finally(() => { $("modal-ok").textContent = t("OK"); });
  if (chosen) await openReq(chosen.base, chosen.elevate);
}

/** Diálogo de reparo: arquivo, referência (vídeo) e destino. O original não é alterado. */
async function repairOpen() {
  const box = el("div");
  box.append(el("p", null, t("O reparo grava um arquivo novo; o original não é alterado. Salve em outro disco se ainda for recuperar arquivos deste.")));
  const st = { file: null, reference: null };
  const line = (label, kind, key, names) => {
    const row = el("div", "row gap wrap");
    const b = el("button", "ghost", label);
    const v = el("span", "muted", t("nenhum arquivo escolhido"));
    b.onclick = async () => {
      const p = await invoke("pick_file", { kind, names });
      if (p) { st[key] = p; v.textContent = p; sync(); }
    };
    row.append(b, v);
    box.append(row);
    return { row, b };
  };
  const file = line(t("Arquivo com defeito…"), "any", "file", []);
  const ref = line(t("Vídeo de referência…"), "video", "reference", [t("Vídeos"), t("Todos os arquivos")]);
  const hint = el("p", "muted", t("A referência é um vídeo que abre normalmente, gravado pela mesma câmera ou celular, na mesma resolução. Dele vêm só os parâmetros de gravação."));
  box.append(hint);
  const isVideo = () => /\.(mp4|mov|m4v|3gp|m4a)$/i.test(st.file || "");
  const sync = () => { ref.row.hidden = hint.hidden = !isVideo(); };
  sync();
  const bar = el("div", "progress"), fill = el("div");
  bar.setAttribute("role", "progressbar"); bar.hidden = true; fill.className = "bar";
  bar.append(fill);
  const err = el("p", "error");
  err.setAttribute("role", "alert"); err.hidden = true;
  const cancel = el("button", "ghost", t("Cancelar"));
  const row = el("div", "row gap");
  row.append(cancel);
  box.append(bar, err, row);
  const fail = (m) => { err.textContent = m; err.hidden = false; };
  let busy = false;
  const result = await new Promise((res) => {
    const finish = (v) => { $("modal").hidden = true; res(v); };
    cancel.onclick = () => { if (busy) invoke("repair_cancel"); else finish(null); };
    const ok = async () => {
      $("modal").hidden = false;
      if (busy) return;
      err.hidden = true;
      if (!st.file) return fail(t("Escolha o arquivo com defeito."));
      if (isVideo() && !st.reference) return fail(t("Escolha o vídeo de referência."));
      const base = st.file.split(/[\\/]/).pop();
      const dot = base.lastIndexOf(".");
      const name = dot > 0 ? `${base.slice(0, dot)}_${t("reparado")}${base.slice(dot)}` : `${base}_${t("reparado")}`;
      const out = await invoke("save_as", { name });
      if (!out) return;
      busy = true;
      S.repairBar = fill; fill.style.width = "0"; bar.hidden = false;
      $("modal-ok").disabled = file.b.disabled = ref.b.disabled = true;
      try {
        const r = await invoke("repair_file", { file: st.file, reference: isVideo() ? st.reference : null, out });
        finish({ r, out });
      } catch (e) {
        fail(tm(e));
      } finally {
        busy = false; S.repairBar = null; bar.hidden = true;
        $("modal-ok").disabled = file.b.disabled = ref.b.disabled = false;
      }
    };
    modal(t("Reparar um arquivo que não abre"), box);
    $("modal-ok").onclick = ok;
    $("modal-ok").textContent = t("Reparar");
  }).finally(() => { $("modal-ok").textContent = t("OK"); });
  if (!result) return;
  const { r, out } = result;
  const done = el("div");
  if (r.kind === "video") {
    const secs = Math.round(r.seconds || 0);
    done.append(el("p", null, t("Vídeo refeito com {t} de duração.", { t: `${Math.floor(secs / 60)}:${String(secs % 60).padStart(2, "0")}` })));
    if (r.skipped) done.append(el("p", "muted", t("{n} de dados não foram reconhecidos (trechos danificados ou de outra trilha).", { n: human(r.skipped) })));
  } else if (r.kind === "document") {
    done.append(el("p", null, t("Partes íntegras: {a}. Partes danificadas: {b}.", { a: r.kept, b: r.lost })));
  } else {
    done.append(el("p", null, t("Objetos do PDF reaproveitados: {n}.", { n: r.kept })));
  }
  if (r.notes.length) {
    const ul = el("ul", "muted");
    for (const n of r.notes.slice(0, 12)) ul.append(el("li", null, tm(n)));
    done.append(ul);
  }
  done.append(el("p", null, t("Salvo em: {p}", { p: out })));
  modal(t("Reparo concluído"), done);
}

/** Pede uma senha; devolve o texto ou null (cancelado). */
function passwordBox(title, text, error) {
  return new Promise((res) => {
    const box = el("div");
    box.append(el("p", null, text));
    const input = el("input");
    input.type = "password";
    input.autocomplete = "off";
    input.spellcheck = false;
    input.setAttribute("aria-label", t("Senha"));
    input.className = "password";
    box.append(input);
    if (error) box.append(el("p", "error", error));
    const row = el("div", "row gap");
    const skip = el("button", "ghost", t("Continuar sem a senha"));
    row.append(skip);
    box.append(row);
    let done = false;
    const finish = (v) => { if (done) return; done = true; $("modal").hidden = true; input.value = ""; res(v); };
    skip.onclick = () => finish(null);
    input.onkeydown = (e) => { if (e.key === "Enter") { e.preventDefault(); finish(input.value); } };
    modal(title, box).then(() => finish(input.value));
    $("modal-ok").textContent = t("Desbloquear");
    input.focus();
  }).finally(() => { $("modal-ok").textContent = t("OK"); });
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
    const ok = await confirmBox(t("Escolha uma pasta em OUTRO disco, com pelo menos {size} livres. Se a cópia for interrompida, escolha a mesma pasta depois para continuar de onde parou.", { size: human(d.size) }));
    if (!ok) return;
    const dest = await invoke("pick_folder");
    if (!dest) return;
    const hash = await openCase();
    const name = (d.model || t("disco")).replace(/[^\p{L}\p{N}_-]+/gu, "_").slice(0, 60) || t("disco");
    showScanScreen(r);
    S.imaging = true;
    if (hash) await hashSource();
    $("scan-title").textContent = t("Copiando o disco para uma imagem…");
    $("btn-results").hidden = true;
    clearInterval(S.statusTimer);
    $("live-counts").replaceChildren();
    await call({ cmd: "image", dest, name });
  } catch (e) {
    S.imaging = false;
    goStep(1);
    step1Error(e.message);
  }
}

// ------------------------------------------------------------------ passo 2

function showScanScreen(r) {
  goStep(2);
  S.scanning = true; S.quickDone = false;
  $("scan-title").textContent = t("Procurando arquivos…");
  $("scan-source").textContent = `${r.source.model || r.source.path} · ${human(r.source.size)} · ` + t("{n} volume(s)", { n: r.volumes.length })
    + (r.io_profile ? " · " + t("leitura otimizada para {p}", { p: t(r.io_profile) }) : "");
  const w = $("source-warnings");
  w.replaceChildren();
  if (r.source.rotational === false) {
    w.append(el("div", "warn-box",
      t("Este é um SSD ou memória flash. Se o TRIM estiver ativo, o próprio disco pode ter apagado o conteúdo dos arquivos excluídos. Os nomes podem aparecer, mas o conteúdo pode vir zerado.")));
  }
  if (r.raid) {
    const how = { md: t("pelos superblocos md"), detectado: t("parâmetros deduzidos"), manual: t("parâmetros informados") }[r.raid.method] || r.raid.method;
    w.append(el("p", "muted", t("RAID montado: {d} ({how})", { d: r.raid.desc, how })));
  }
  if (r.lv) w.append(el("p", "muted", t("Volume lógico (LVM): {lv}", { lv: r.lv })));
  for (const msg of r.warnings || []) w.append(el("div", "warn-box", msg));
  const h = r.health;
  if (h) {
    for (const msg of h.warnings || []) w.append(el("div", "warn-box danger", msg));
    const parts = [];
    if (h.power_on_hours != null) parts.push(t("{n} h ligado", { n: num(h.power_on_hours) }));
    if (h.temperature_c != null) parts.push(`${h.temperature_c} °C`);
    if (h.percent_used != null) parts.push(t("{n}% da vida útil usada", { n: h.percent_used }));
    if (!(h.warnings || []).length) parts.unshift(t("Saúde do disco (SMART): sem problemas aparentes"));
    if (parts.length) w.append(el("p", "muted", parts.join(" · ")));
  }
  $("bar").style.width = "0%";
  $("btn-results").disabled = true;
  S.paused = false;
  $("btn-pause").disabled = false; $("btn-pause").textContent = t("Pausar");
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
      c.append(el("div", "n", num(n)), el("div", "muted", t(label)));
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
        $("scan-phase").textContent = t("Varredura rápida: volume {i} de {n}", { i: p.volume + 1, n: p.of });
        $("bar").style.width = Math.round(((p.volume + 1) / p.of) * (S.deep ? 15 : 100)) + "%";
      } else if (p.phase === "rebuild") {
        $("bar").style.width = "100%";
        $("scan-phase").textContent = t("Remontando pastas de volumes formatados…");
      } else {
        const pct = p.total ? (p.done / p.total) * 100 : 0;
        $("bar").style.width = (15 + pct * 0.85).toFixed(1) + "%";
        $("scan-phase").textContent = t("Varredura profunda: {pct}% ({done} de {total})",
          { pct: pct.toLocaleString(locale(), { minimumFractionDigits: 1, maximumFractionDigits: 1 }), done: human(p.done), total: human(p.total) });
      }
      break;
    case "image_progress": {
      const pct = p.total ? (p.pos / p.total) * 100 : 0;
      $("bar").style.width = pct.toFixed(1) + "%";
      const pass = t(["", "leitura rápida", "áreas puladas", "setor a setor"][p.pass] || "");
      $("scan-phase").textContent = t("Passada {n} ({pass}): copiados {done} de {total}", { n: p.pass, pass, done: human(p.finished), total: human(p.total) }) +
        (p.bad ? " · " + t("ilegíveis {n}", { n: human(p.bad) }) : "");
      break;
    }
    case "hash_progress":
      if (p.total) {
        $("bar").style.width = ((p.done / p.total) * 100).toFixed(1) + "%";
        $("scan-phase").textContent = t("Calculando SHA-256: {done} de {total}", { done: human(p.done), total: human(p.total) });
      }
      break;
    case "hash_done": case "hash_error":
      if (S.hashWait) { S.hashWait(p); S.hashWait = null; }
      break;
    case "image_done": {
      S.imaging = false;
      $("btn-pause").disabled = true; $("btn-stop").disabled = true;
      $("btn-results").hidden = false;
      const title = t(p.stopped ? "Cópia interrompida" : "Cópia concluída");
      $("scan-title").textContent = title;
      const box = el("div");
      box.append(el("p", null, t("Copiados {done} de {total}.", { done: human(p.finished), total: human(p.total) }) +
        (p.bad ? " " + t("{n} ilegíveis (ficaram zerados na imagem).", { n: human(p.bad) }) : "")));
      box.append(el("p", null, t("Imagem: {p}", { p: p.image })));
      box.append(el("p", "muted", t("Mapa: {p}", { p: p.map }) + (p.stopped ? " — " + t("escolha a mesma pasta para continuar a cópia.") : "")));
      if (p.sha256) box.append(el("p", "muted hash", t("SHA-256 da imagem: {h}", { h: p.sha256 })));
      if (p.case_error) box.append(el("p", "error", p.case_error));
      if (!p.stopped) box.append(el("p", null, t("Agora a recuperação será feita a partir da imagem, sem mexer mais no disco.")));
      modal(title, box).then(() => {
        if (!p.stopped) openSource(p.image, false);
        else goStep(1);
      });
      break;
    }
    case "image_error":
      S.imaging = false;
      $("btn-results").hidden = false;
      modal(t("Não foi possível copiar o disco"), p.error || t("erro desconhecido")).then(() => goStep(1));
      break;
    case "repair_progress":
      if (S.repairBar && p.total) S.repairBar.style.width = ((p.done / p.total) * 100).toFixed(1) + "%";
      break;
    case "paused":
      $("scan-phase").textContent = t("Pausado. Você pode salvar a sessão e continuar depois.");
      break;
    case "quick_done":
      S.quickDone = true;
      $("btn-results").disabled = false;
      if (!S.deep) $("bar").style.width = "100%";
      break;
    case "scan_done":
      S.scanning = false;
      $("bar").style.width = p.stopped ? $("bar").style.width : "100%";
      $("scan-title").textContent = t(p.stopped ? "Varredura interrompida" : "Varredura concluída");
      $("scan-phase").textContent = p.stopped ? t("Os resultados até aqui estão disponíveis. Salve a sessão para continuar depois.") : "";
      $("btn-pause").disabled = true; $("btn-stop").disabled = true;
      $("btn-results").disabled = false;
      refreshCounts();
      if (!$("step3").hidden) refreshResults();
      caseError(p.case_error);
      break;
    case "scan_error":
      S.scanning = false;
      modal(t("Erro na varredura"), p.error || t("erro desconhecido"));
      break;
    case "helper_exit":
      S.helper = false; S.elevated = false;
      showCase(null);
      if (S.hashWait) { S.hashWait({ event: "hash_error" }); S.hashWait = null; }
      if (S.scanning || S.imaging) modal(t("O processo de leitura foi encerrado"), t("Abra o disco novamente. Se salvou a sessão, você pode continuar dela."));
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
    b.append(el("span", null, t(label)), el("span", "muted", num(n)));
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
    const match = nameMatcher(f.text);
    S.rows = r.items.filter((x) => !x.dir
      && (!f.deleted || x.origin !== "live")
      && match(x.name)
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
    $("list-count").textContent = t("Erro: {e}", { e: e.message });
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
    cb.setAttribute("aria-label", t("Selecionar {name}", { name: it.name }));
    cb.onclick = (e) => { e.stopPropagation(); toggle(it, cb.checked); };
    const name = el("span", "name", it.name);
    if (it.path && S.view === "type") name.append(el("span", "path", it.path));
    name.title = it.path || it.name;
    r.append(el("span").appendChild(cb).parentNode, name, el("span", null, human(it.size)), el("span", null, date(it.mtime)),
      el("span", "st-" + it.confidence, t(CONF[it.confidence] || "")));
    r.onclick = () => { S.current = it.id; renderList(); preview(it); };
    inner.append(r);
  }
  $("list-count").textContent = t("{n} arquivo(s)", { n: num(S.total) });
}

function toggle(it, on) {
  if (on) S.selected.set(it.id, it.size || 0); else S.selected.delete(it.id);
  updateSelection();
}

function updateSelection() {
  let bytes = 0;
  for (const v of S.selected.values()) bytes += v;
  $("sel-summary").textContent = S.selected.size
    ? t("{n} arquivo(s) selecionado(s) · {size}", { n: num(S.selected.size), size: human(bytes) })
    : t("Nenhum arquivo selecionado");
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
  body.replaceChildren(el("p", "muted", t("Carregando…")));
  body.style.flexDirection = "";
  meta.replaceChildren();
  const addMeta = (k, v) => { if (v) meta.append(el("dt", null, t(k)), el("dd", null, v)); };
  addMeta("Nome", it.name);
  addMeta("Caminho", it.path);
  addMeta("Tamanho", human(it.size));
  addMeta("Data", date(it.mtime));
  addMeta("Origem", ORIGIN[it.origin] && t(ORIGIN[it.origin]));
  addMeta("Estado", CONF[it.confidence] && t(CONF[it.confidence]));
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
        m = el("img"); m.alt = t("Pré-visualização de {name}", { name: it.name });
        m.onerror = () => body.replaceChildren(el("p", "muted", t("A imagem não pôde ser exibida: o conteúdo pode estar danificado.")));
      } else {
        m = el(r.mime.startsWith("audio/") ? "audio" : "video"); m.controls = true;
        m.onerror = () => body.replaceChildren(el("p", "muted", t("Este conteúdo não pôde ser reproduzido: formato sem suporte no visualizador ou arquivo danificado.")));
        if (r.truncated) body.append(el("p", "muted", t("Arquivo grande: só o início (16 MiB) é reproduzido na pré-visualização.")));
      }
      m.src = S.previewUrl;
      body.append(m);
    } else if (r.kind === "office") {
      const txt = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
      body.append(el("p", "muted", t(r.truncated ? "Texto extraído do documento (sem formatação), parcial." : "Texto extraído do documento (sem formatação).")));
      body.append(el("pre", null, txt.trim() ? txt : t("(o documento não tem texto legível)")));
      body.style.flexDirection = "column";
    } else if (r.mime === "text/plain") {
      const txt = new TextDecoder("utf-8", { fatal: false }).decode(bytes.slice(0, 64 * 1024));
      body.append(el("pre", null, txt));
    } else {
      const note = el("p", "muted", t("Sem pré-visualização para este tipo. Primeiros bytes:"));
      body.append(note, el("pre", null, hexdump(bytes, 1024)));
      body.style.flexDirection = "column";
    }
    if (bytes.length && bytes.every((b) => b === 0)) {
      body.prepend(el("p", "error", t("O conteúdo está todo zerado (comum em SSD com TRIM).")));
    }
  } catch (e) {
    body.replaceChildren(el("p", "error", t("Não foi possível ler: {e}", { e: e.message })));
  }
}

async function recover() {
  const dest = await invoke("pick_folder");
  if (!dest) return;
  $("btn-recover").disabled = true;
  $("sel-summary").textContent = t("Recuperando… não desligue o computador.");
  try {
    const r = await call({ cmd: "export", ids: [...S.selected.keys()], dest });
    const box = el("div");
    box.append(el("p", null, t("{n} arquivo(s) recuperado(s) ({size}) em:", { n: num(r.exported), size: human(r.bytes) })));
    box.append(el("p", null, r.dest));
    if (r.failed.length) {
      box.append(el("p", "error", t("{n} arquivo(s) não puderam ser recuperados:", { n: num(r.failed.length) })));
      const ul = el("ul");
      for (const f of r.failed.slice(0, 50)) ul.append(el("li", null, `${f.path}: ${f.error}`));
      box.append(ul);
    }
    if (r.case_error) box.append(el("p", "error", r.case_error));
    await modal(t("Recuperação concluída"), box);
  } catch (e) {
    await modal(t("Não foi possível recuperar"), e.message);
  }
  updateSelection();
}

/** Relatório HTML (para ler/imprimir) ou CSV (planilha) com os filtros atuais. */
async function report() {
  const format = await new Promise((res) => {
    const box = el("div");
    box.append(el("p", null, t("Gera a lista dos arquivos encontrados, com os filtros atuais, numa pasta à sua escolha.")));
    const row = el("div", "row gap");
    const b1 = el("button", "primary", t("HTML (para ler ou imprimir)"));
    const b2 = el("button", null, t("CSV (para planilha)"));
    b1.onclick = () => { $("modal").hidden = true; res("html"); };
    b2.onclick = () => { $("modal").hidden = true; res("csv"); };
    row.append(b1, b2);
    box.append(row);
    modal(t("Relatório"), box).then(() => res(null));
    $("modal-ok").textContent = t("Cancelar");
  }).finally(() => { $("modal-ok").textContent = t("OK"); });
  if (!format) return;
  const dest = await invoke("pick_folder");
  if (!dest) return;
  try {
    const r = await call({ cmd: "report", dest, format, category: S.category, ...filters() });
    await modal(t("Relatório criado"), t("{n} arquivo(s) listado(s) em {path}", { n: num(r.rows), path: r.path }));
  } catch (e) {
    await modal(t("Não foi possível criar o relatório"), e.message);
  }
}

async function saveSession() {
  const path = await invoke("save_file", { names: [t("Sessão do MasterRecover"), t("recuperacao")] });
  if (!path) return;
  try {
    await call({ cmd: "save_session", path });
    await modal(t("Sessão salva"), t("Você pode fechar o programa e continuar depois pelo passo 1, em “Continuar uma recuperação salva”."));
  } catch (e) {
    await modal(t("Não foi possível salvar a sessão"), e.message);
  }
}

async function loadSession() {
  step1Error("");
  const path = await invoke("pick_file", { kind: "session", names: [t("Sessão do MasterRecover")] });
  if (!path) return;
  try {
    await ensureHelper(false);
    let st;
    try {
      st = await loadSessionWithKey(path);
    } catch (e) {
      if (!S.elevated && /permiss|denied|negad/i.test(e.message)) {
        await ensureHelper(true);
        st = await loadSessionWithKey(path);
      } else throw e;
    }
    S.deep = !!st.carve;
    const hash = await openCase();
    if (hash) {
      showScanScreen({ source: { path: "", size: st.carve ? st.carve.len : null }, volumes: st.volumes, warnings: [] });
      await hashSource();
      S.scanning = false;
    }
    await showResults();
    if (st.carve && !st.carve.done) {
      const go = await confirmBox(t("A varredura profunda desta sessão não terminou. Continuar de onde parou?"));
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

/** Sessão de volume criptografado: pede a senha (o helper avisa com `needs_key`). */
async function loadSessionWithKey(path) {
  try {
    return await call({ cmd: "load_session", path });
  } catch (e) {
    if (!/needs_key/.test(e.code || "")) throw e;
  }
  let error = "";
  for (;;) {
    const key = await passwordBox(t("Volume criptografado"), t("Esta sessão é de um volume criptografado. Digite a senha para continuar."), error);
    if (key === null) throw new Error(t("Sessão não aberta: falta a senha do volume criptografado."));
    try {
      return await call({ cmd: "load_session", path, key });
    } catch (e) {
      error = e.message;
    }
  }
}

function confirmBox(text) {
  return new Promise((res) => {
    const box = el("div");
    box.append(el("p", null, text));
    const no = el("button", "ghost", t("Agora não"));
    const row = el("div", "row gap");
    row.append(no);
    box.append(row);
    no.onclick = () => { $("modal").hidden = true; res(false); };
    modal(t("Continuar?"), box).then(() => res(true));
    $("modal-ok").textContent = t("Continuar");
  }).finally(() => { $("modal-ok").textContent = t("OK"); });
}

// ------------------------------------------------------------------ modo avançado

const ADV = { off: 0, size: 0, page: 4096, map: null, sector: 512 };
const OWNER_COLORS = ["#c9c4b8", "#8a63c9", "#3a86c8", "#d0452f", "#e0a020"];
const OWNER_NAMES = ["Sem arquivo conhecido", "Estruturas (partição, boot)", "Arquivos existentes", "Arquivos excluídos", "Achados por assinatura"];
const CONTENT_COLORS = ["#f2f2f2", "#7fb77e", "#f08c3a", "#555555", "#9bb0c4", "#ff00ff"];
const CONTENT_NAMES = ["zeros", "texto", "dados de JPEG", "alta entropia", "outro", "ilegível"];

function openAdvanced() {
  for (const i of [1, 2, 3]) $("step" + i).hidden = true;
  $("adv").hidden = false;
  loadMap(false);
  showHex(ADV.off);
}

/** "4096", "0x1000" ou "8s" (setores). */
function parseOffset(text) {
  const s = text.trim().toLowerCase().replace(/[\s_.]/g, "");
  let v = null;
  if (/^0x[0-9a-f]+$/.test(s)) v = parseInt(s.slice(2), 16);
  else if (/^[0-9]+s$/.test(s)) v = parseInt(s, 10) * ADV.sector;
  else if (/^[0-9]+$/.test(s)) v = parseInt(s, 10);
  return v !== null && Number.isSafeInteger(v) ? v : null;
}

async function loadMap(sample) {
  const c = $("adv-map");
  c.width = Math.max(200, Math.floor(c.clientWidth || 800));
  try {
    ADV.map = await call({ cmd: "sector_map", cells: Math.min(4096, c.width * 4), sample });
    ADV.size = ADV.map.size;
    drawMap();
  } catch (e) {
    $("adv-info").textContent = e.message;
  }
}

function drawMap() {
  const m = ADV.map; if (!m) return;
  const c = $("adv-map"); const g = c.getContext("2d");
  const n = m.owner.length; const rows = 4; const perRow = Math.ceil(n / rows);
  const w = c.width / perRow; const h = c.height / rows;
  const sampled = m.content && m.content.length === n;
  for (let i = 0; i < n; i++) {
    const x = (i % perRow) * w, y = Math.floor(i / perRow) * h;
    g.fillStyle = OWNER_COLORS[m.owner[i]] || "#999";
    g.fillRect(x, y, Math.ceil(w), sampled ? h * 0.6 : h);
    if (sampled) { g.fillStyle = CONTENT_COLORS[m.content[i]] || "#999"; g.fillRect(x, y + h * 0.6, Math.ceil(w), h * 0.4); }
  }
  // Posição atual.
  const cur = Math.floor(ADV.off / m.cell_bytes);
  g.strokeStyle = "#000"; g.lineWidth = 2;
  g.strokeRect((cur % perRow) * w, Math.floor(cur / perRow) * h, Math.max(3, w), h);
  const lg = $("adv-legend"); lg.replaceChildren();
  const add = (color, name) => { const s = el("span"); const i = el("i"); i.style.background = color; s.append(i, t(name)); lg.append(s); };
  OWNER_NAMES.forEach((nm, i) => add(OWNER_COLORS[i], nm));
  if (sampled) CONTENT_NAMES.forEach((nm, i) => add(CONTENT_COLORS[i], nm));
  lg.append(el("span", null, t("cada célula: {size}", { size: human(m.cell_bytes) })));
}

function mapClick(ev) {
  const m = ADV.map; if (!m) return;
  const c = $("adv-map"); const r = c.getBoundingClientRect();
  const n = m.owner.length; const rows = 4; const perRow = Math.ceil(n / rows);
  const col = Math.floor(((ev.clientX - r.left) / r.width) * perRow);
  const row = Math.floor(((ev.clientY - r.top) / r.height) * rows);
  const i = Math.min(n - 1, row * perRow + col);
  showHex(Math.floor((i * m.cell_bytes) / ADV.sector) * ADV.sector);
}

async function showHex(off) {
  off = Math.max(0, off);
  if (ADV.size && off >= ADV.size) off = Math.max(0, ADV.size - ADV.page);
  let r;
  try {
    r = await call({ cmd: "hex", offset: off, length: ADV.page });
  } catch (e) { $("adv-info").textContent = e.message; return; }
  ADV.off = r.offset; ADV.size = r.size; ADV.sector = r.sector || 512;
  $("adv-off").value = "0x" + ADV.off.toString(16);
  const bytes = Uint8Array.from(atob(r.data), (ch) => ch.charCodeAt(0));
  $("adv-info").textContent = t("setor {s} · {pct}% do disco · conteúdo: {c}",
    { s: num(Math.floor(ADV.off / ADV.sector)), pct: ((ADV.off / Math.max(1, ADV.size)) * 100).toFixed(2), c: r.class });
  // Marca de cada byte: a menor estrutura que o contém.
  const kind = new Array(bytes.length).fill(null);
  const label = new Array(bytes.length).fill(null);
  const marks = (r.marks || []).slice().sort((a, b) => b.len - a.len);
  for (const mk of marks) {
    const a = Math.max(0, mk.start - ADV.off), b = Math.min(bytes.length, mk.start + mk.len - ADV.off);
    for (let i = a; i < b; i++) { kind[i] = mk.kind; label[i] = mk.label; }
  }
  const pre = $("adv-hex"); pre.replaceChildren();
  const frag = document.createDocumentFragment();
  for (let row = 0; row < bytes.length; row += 16) {
    frag.append(el("span", "o", (ADV.off + row).toString(16).padStart(12, "0") + "  "));
    let ascii = "";
    for (let j = 0; j < 16; j++) {
      const i = row + j;
      if (i >= bytes.length) { frag.append("   "); continue; }
      const b = bytes[i];
      const txt = b.toString(16).padStart(2, "0");
      if (kind[i]) {
        const sp = el("span", "k-" + kind[i], txt); sp.title = label[i]; frag.append(sp, " ");
      } else frag.append(txt + " ");
      if (j === 7) frag.append(" ");
      ascii += b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : ".";
    }
    frag.append(" " + ascii + "\n");
  }
  pre.append(frag);
  const list = $("adv-marks"); list.replaceChildren();
  if (!marks.length) list.append(el("p", "muted", t("Nenhuma estrutura conhecida neste trecho.")));
  for (const mk of (r.marks || []).slice().sort((a, b) => a.start - b.start)) {
    const b = el("button");
    b.append(el("div", null, mk.label), el("div", "mono", "0x" + mk.start.toString(16) + " · " + num(mk.len) + " B"));
    b.onclick = () => showHex(Math.floor(mk.start / ADV.sector) * ADV.sector);
    list.append(b);
  }
  drawMap();
}

async function scanHere() {
  const off = parseOffset($("adv-off").value);
  if (off === null) { $("adv-info").textContent = t("Offset inválido"); return; }
  try {
    const r = await call({ cmd: "scan_at", offset: off });
    await modal(t("Volume analisado"), t("{fs} no offset {off}: {n} arquivo(s). Eles aparecem na lista de arquivos.", { fs: r.fs, off: "0x" + off.toString(16), n: num(r.files) }));
    await loadMap(false);
  } catch (e) {
    await modal(t("Nada encontrado"), e.message);
  }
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
    const p = await invoke("pick_file", { kind: "image", names: [t("Imagens de disco"), t("Todos os arquivos")] });
    if (p) openSource(p, false);
  };
  $("card-session").onclick = loadSession;
  $("card-raid").onclick = raidOpen;
  $("card-repair").onclick = repairOpen;
  for (const id of ["card-image", "card-raid", "card-session", "card-repair"]) {
    $(id).onkeydown = (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); $(id).click(); } };
  }
  $("btn-pause").onclick = async () => {
    await call({ cmd: S.paused ? "resume" : "pause" });
    S.paused = !S.paused;
    $("btn-pause").textContent = t(S.paused ? "Continuar" : "Pausar");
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
  $("btn-case").onclick = custodyReport;
  $("btn-advanced").onclick = openAdvanced;
  $("adv-back").onclick = showResults;
  $("adv-map").onclick = mapClick;
  $("adv-sample").onclick = () => loadMap(true);
  $("adv-go").onclick = () => { const v = parseOffset($("adv-off").value); if (v === null) $("adv-info").textContent = t("Offset inválido"); else showHex(v); };
  $("adv-off").onkeydown = (e) => { if (e.key === "Enter") $("adv-go").click(); };
  $("adv-prev").onclick = () => showHex(ADV.off - ADV.page);
  $("adv-next").onclick = () => showHex(ADV.off + ADV.page);
  $("adv-scan").onclick = scanHere;
  $("tab-type").onclick = () => { S.view = "type"; $("tab-type").classList.add("active"); $("tab-tree").classList.remove("active"); $("type-list").hidden = false; $("tree").hidden = true; reloadList(); };
  $("tab-tree").onclick = async () => { S.view = "tree"; $("tab-tree").classList.add("active"); $("tab-type").classList.remove("active"); $("type-list").hidden = true; $("tree").hidden = false; S.treeNode = null; await renderTreeRoots(); reloadList(); };
  let searchTimer; // nunca "t": esconderia a função de tradução
  $("search").oninput = () => { clearTimeout(searchTimer); searchTimer = setTimeout(reloadList, 250); };
  $("f-deleted").onchange = reloadList;
  $("f-conf").onchange = reloadList;
  $("sel-all").onchange = (e) => selectAll(e.target.checked);
  $("list").onscroll = () => requestAnimationFrame(renderList);
  window.onresize = () => renderList();
  document.onkeydown = (e) => { if (e.key === "Escape" && !$("modal").hidden) $("modal-ok").click(); };
}

// ------------------------------------------------------------------ idioma

/** Busca dentro de uma pasta (modo "Por pasta"): mesma sintaxe da busca do motor. */
function nameMatcher(text) {
  const fold = (s) => s.normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase().replace(/ß/g, "ss");
  const terms = (text.match(/-?"[^"]*"?|\S+/g) || []).map((w) => {
    const neg = w.length > 1 && w.startsWith("-");
    const parts = fold((neg ? w.slice(1) : w).replace(/"/g, "")).split("*").filter(Boolean);
    return { neg, parts };
  }).filter((x) => x.parts.length);
  const has = (h, parts) => { let at = 0; for (const p of parts) { const i = h.indexOf(p, at); if (i < 0) return false; at = i + p.length; } return true; };
  return (name) => { const h = fold(name); return terms.every((x) => has(h, x.parts) !== x.neg); };
}

async function setLanguage(code) {
  setLang(code);
  applyStatic();
  $("btn-pause").textContent = t(S.paused ? "Continuar" : "Pausar");
  if ($("modal").hidden) $("modal-ok").textContent = t("OK");
  updateSelection();
  try { if (S.helper) await call({ cmd: "set_lang", lang: LANG }); } catch { /* helper antigo: mensagens em português */ }
  if (!$("step1").hidden) loadDisks();
  if (!$("step3").hidden) refreshResults();
}

function bindLanguage() {
  const sel = $("lang");
  for (const [code, name] of Object.entries(LANGS)) {
    const o = el("option", null, name); o.value = code; sel.append(o);
  }
  sel.value = LANG;
  sel.onchange = () => setLanguage(sel.value);
  applyStatic();
  $("modal-ok").textContent = t("OK");
  $("btn-pause").textContent = t("Pausar");
  $("scan-title").textContent = t("Procurando arquivos…");
  updateSelection();
}

listen("helper-event", onEvent);
bindLanguage();
bind();
loadDisks();
