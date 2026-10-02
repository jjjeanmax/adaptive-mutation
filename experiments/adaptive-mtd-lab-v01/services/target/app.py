from http.server import BaseHTTPRequestHandler, HTTPServer
import json, os, time

INSTANCE = os.getenv("INSTANCE_ID", "unknown")
MARKER = os.getenv("MARKER", "resource")

class H(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/health":
            body = {"ok": True, "instance": INSTANCE}
            code = 200
        elif self.path == "/resource":
            # Synthetic research resource: no real secrets or credentials.
            body = {"instance": INSTANCE, "marker": MARKER, "ts": time.time()}
            code = 200
        else:
            body = {"error": "not found", "instance": INSTANCE}
            code = 404
        raw = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)
    def log_message(self, fmt, *args):
        pass

HTTPServer(("0.0.0.0", 8080), H).serve_forever()
