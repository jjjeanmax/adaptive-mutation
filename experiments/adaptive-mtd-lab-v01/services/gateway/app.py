from http.server import BaseHTTPRequestHandler, HTTPServer
import json, urllib.request, time, os

LOG = "/results/gateway.jsonl"

def fetch_target():
    start = time.time()
    try:
        with urllib.request.urlopen("http://target:8080/resource", timeout=1.0) as r:
            data = json.loads(r.read().decode())
            return 200, data, (time.time()-start)*1000
    except Exception as e:
        return 503, {"error": type(e).__name__}, (time.time()-start)*1000

class H(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path not in ("/", "/resource", "/health"):
            self.send_response(404); self.end_headers(); return
        code, data, latency = fetch_target()
        event = {"ts": time.time(), "path": self.path, "status": code, "latency_ms": round(latency, 3), "backend": data.get("instance")}
        with open(LOG, "a") as f:
            f.write(json.dumps(event)+"\n")
        raw = json.dumps({"gateway": True, "backend": data, "latency_ms": event["latency_ms"]}).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers(); self.wfile.write(raw)
    def log_message(self, fmt, *args):
        pass

HTTPServer(("0.0.0.0", 8080), H).serve_forever()
