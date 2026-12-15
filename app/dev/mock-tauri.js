// SÓ PARA DESENVOLVIMENTO: imita window.__TAURI__ falando com a ponte local.
// Os seletores de arquivo devolvem caminhos definidos em window.MOCK_PATHS.
"use strict";
window.MOCK_PATHS = { image: "", session: "", folder: "", save: "" };
const post = (u, b) => fetch(u, { method: "POST", headers: { "X-RK-Dev": "1" }, body: JSON.stringify(b || {}) }).then((r) => r.json());
window.__TAURI__ = {
  core: {
    invoke: async (cmd, args) => {
      if (cmd === "helper_start") return post("/start");
      if (cmd === "helper_call") return post("/call", { req: args.req });
      if (cmd === "pick_file") return window.MOCK_PATHS[args.kind] || null;
      if (cmd === "pick_folder") return window.MOCK_PATHS.folder || null;
      if (cmd === "save_file") return window.MOCK_PATHS.save || null;
      throw new Error("comando desconhecido " + cmd);
    },
  },
  event: {
    listen: async (name, cb) => {
      setInterval(async () => {
        const evs = await fetch("/events", { headers: { "X-RK-Dev": "1" } }).then((r) => r.json());
        for (const e of evs) cb({ payload: e });
      }, 300);
    },
  },
};
