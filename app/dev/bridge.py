#!/usr/bin/env python3
"""SÓ PARA DESENVOLVIMENTO: ponte HTTP local (127.0.0.1) entre a interface aberta num
navegador e o rk-helper real, para testar a UI sem o Tauri. Nunca distribuir.

Uso: python3 -I app/dev/bridge.py <pasta-com-index.html> <caminho-do-rk-helper> [porta]
"""
import json, os, subprocess, sys, threading, queue, http.server

UI, HELPER = sys.argv[1], sys.argv[2]
PORT = int(sys.argv[3]) if len(sys.argv) > 3 else 8765
MOCK = os.path.join(os.path.dirname(os.path.abspath(__file__)), "mock-tauri.js")
proc = None; pending = {}; events = queue.Queue(); lock = threading.Lock(); nid = [0]

def reader(p):
    for line in p.stdout:
        try: v = json.loads(line)
        except Exception: continue
        if "id" in v and v["id"] in pending: pending.pop(v["id"]).put(v)
        elif v.get("event") != "ready": events.put(v)

def start():
    global proc
    if proc: proc.stdin.close(); proc.wait()
    proc = subprocess.Popen([HELPER], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
    threading.Thread(target=reader, args=(proc,), daemon=True).start()

class H(http.server.SimpleHTTPRequestHandler):
    def __init__(s, *a, **k): super().__init__(*a, directory=UI, **k)
    def log_message(s, *a): pass
    def do_GET(s):
        if s.path.startswith("/mock-tauri.js"):
            data = open(MOCK, "rb").read(); s.send_response(200); s.send_header("Content-Type", "text/javascript"); s.end_headers(); s.wfile.write(data); return
        if s.path.startswith("/events"):
            if not s.ok_origin(): s.send_response(403); s.end_headers(); return
            out = []
            while not events.empty(): out.append(events.get())
            return s.reply(out)
        if s.path == "/" or s.path.startswith("/index.html"):
            html = open(os.path.join(UI, "index.html")).read().replace('<script src="app.js">', '<script src="mock-tauri.js"></script><script src="app.js">')
            s.send_response(200); s.send_header("Content-Type", "text/html; charset=utf-8"); s.end_headers(); s.wfile.write(html.encode()); return
        return super().do_GET()
    def ok_origin(s):
        # Anti DNS-rebinding/CSRF: só o próprio host local e com cabeçalho próprio
        # (um site qualquer não consegue enviá-lo sem preflight, que não respondemos).
        return s.headers.get("Host") in (f"127.0.0.1:{PORT}", f"localhost:{PORT}") and s.headers.get("X-RK-Dev") == "1"
    def do_POST(s):
        if not s.ok_origin(): s.send_response(403); s.end_headers(); return
        body = json.loads(s.rfile.read(int(s.headers["Content-Length"])) or b"{}")
        if s.path == "/start": start(); return s.reply({"ok": True, "elevated": False})
        if s.path == "/call":
            req = body["req"]
            with lock:
                nid[0] += 1; req["id"] = nid[0]; q = queue.Queue(); pending[nid[0]] = q
                proc.stdin.write(json.dumps(req) + "\n"); proc.stdin.flush()
            return s.reply(q.get(timeout=600))
        s.send_response(404); s.end_headers()
    def reply(s, v):
        d = json.dumps(v).encode(); s.send_response(200); s.send_header("Content-Type", "application/json"); s.end_headers(); s.wfile.write(d)

http.server.ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
