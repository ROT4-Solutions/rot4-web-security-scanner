"""Loopback-only web UI for authorized, bounded configuration audits."""
import argparse
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from importlib.resources import files
from .scanner import scan
from .target import ScanError

ASSETS = {"/": ("index.html", "text/html; charset=utf-8"),
          "/index.html": ("index.html", "text/html; charset=utf-8"),
          "/style.css": ("style.css", "text/css; charset=utf-8"),
          "/app.js": ("app.js", "text/javascript; charset=utf-8"),
          "/demo.json": ("demo.json", "application/json")}
CSP = "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"

class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(10)

    def log_message(self, *_):
        # Do not store submitted targets or browser request metadata.
        pass

    @property
    def authority(self):
        return f"127.0.0.1:{self.server.server_port}"

    def valid_host(self):
        return self.headers.get_all("Host") == [self.authority]

    def respond(self, status, body, content_type):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)

    def reply(self, status, data):
        self.respond(status, json.dumps(data, ensure_ascii=False).encode(), "application/json; charset=utf-8")

    def do_GET(self):
        if not self.valid_host():
            return self.reply(403, {"error": "Invalid host."})
        if self.path == "/api/status":
            return self.reply(200, {"live": True})
        if self.path not in ASSETS:
            return self.reply(404, {"error": "Not found."})
        name, kind = ASSETS[self.path]
        self.respond(200, files("rot4_webscan").joinpath("web", name).read_bytes(), kind)

    def do_POST(self):
        if not self.valid_host() or self.headers.get_all("Origin") != ["http://" + self.authority]:
            return self.reply(403, {"error": "Same-origin requests only."})
        if self.path != "/api/scan":
            return self.reply(404, {"error": "Not found."})
        if self.headers.get_all("Content-Type") != ["application/json"] or self.headers.get("Transfer-Encoding"):
            return self.reply(415, {"error": "JSON required."})
        try:
            lengths = self.headers.get_all("Content-Length") or []
            if len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdigit():
                raise ValueError
            count = int(lengths[0])
            if not 1 <= count <= 8192:
                raise ValueError
            data = json.loads(self.rfile.read(count))
        except (ValueError, UnicodeError, OSError):
            return self.reply(400, {"error": "Invalid request body."})
        if (not isinstance(data, dict) or data.get("authorized") is not True
                or not isinstance(data.get("target"), str) or len(data["target"]) > 2048):
            return self.reply(400, {"error": "An authorized website URL is required."})
        try:
            result = scan(data["target"])
        except ScanError as exc:
            return self.reply(400, {"error": str(exc)})
        except Exception:
            return self.reply(500, {"error": "Assessment could not be completed."})
        self.reply(200, result)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("Port must be between 1 and 65535.")
    with HTTPServer(("127.0.0.1", args.port), Handler) as server:
        print(f"Open http://127.0.0.1:{server.server_port} — loopback only.", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass

if __name__ == "__main__":
    main()
