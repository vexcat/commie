#!/usr/bin/env python3
"""Local stand-in for worker/index.js: serves /data and /static from a site dir, else the shell.

Usage: dev.py [site_dir] [port] [host]
"""
import http.server, pathlib, re, sys

root = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "out/site").resolve()
port = int(sys.argv[2]) if len(sys.argv) > 2 else 8787
host = sys.argv[3] if len(sys.argv) > 3 else "127.0.0.1"
shell = re.search(r"const SHELL = `(.*?)`;", (pathlib.Path(__file__).parent.parent / "worker/index.js").read_text(), re.S).group(1)
types = {".js": "text/javascript", ".css": "text/css", ".json": "application/json"}

class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        path = self.path.split("?")[0]
        if path.startswith(("/data/", "/static/")):
            f = (root / path.lstrip("/")).resolve()
            if root not in f.parents or not f.is_file():
                return self.send_error(404)
            body, ctype = f.read_bytes(), types.get(f.suffix, "application/octet-stream")
        else:
            body, ctype = shell.encode(), "text/html; charset=utf-8"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a): pass

http.server.ThreadingHTTPServer((host, port), H).serve_forever()
