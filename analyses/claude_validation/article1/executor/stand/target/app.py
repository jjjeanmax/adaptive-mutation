"""Measuring variant of the lab01 target service (declared deviation).

Responses to /resource and /health are the same as in
experiments/adaptive-mtd-lab-v01/services/target/app.py (fields instance,
marker, ts; same single-threaded HTTPServer).  The only addition is one JSONL
line per request in <LOG_DIR>/target_<instance>.jsonl, written after the
response has been sent.  This file is the independent record of the receiver.
"""
from http.server import BaseHTTPRequestHandler, HTTPServer
import json, os, time


# A connection whose request never arrives (its segment was lost when the
# instance was detached from the network) would block this single-threaded
# server for ever.  The socket timeout below ends such a connection; it does not
# change any answer.  Declared in INTERPRETATION.md, deviation A.
SILENT_CONNECTION_TIMEOUT_S = 5.0


def make_handler(instance, marker, log_path):
    class H(BaseHTTPRequestHandler):
        timeout = SILENT_CONNECTION_TIMEOUT_S

        def do_GET(self):
            t_recv_mono, t_recv_wall = time.monotonic_ns(), time.time_ns()
            if self.path == "/health":
                body = {"ok": True, "instance": instance}
                code = 200
            elif self.path == "/resource":
                # Synthetic research resource: no real secrets or credentials.
                body = {"instance": instance, "marker": marker, "ts": time.time()}
                code = 200
            else:
                body = {"error": "not found", "instance": instance}
                code = 404
            raw = json.dumps(body).encode()
            write_error = None
            try:
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                self.wfile.flush()
            except OSError as exc:
                write_error = type(exc).__name__
            event = {"t_recv_mono_ns": t_recv_mono, "t_recv_wall_ns": t_recv_wall,
                     "t_done_mono_ns": time.monotonic_ns(), "instance": instance,
                     "client_ip": self.client_address[0],
                     "client_port": self.client_address[1],
                     "path": self.path, "status": code, "write_error": write_error}
            with open(log_path, "a") as f:
                f.write(json.dumps(event) + "\n")

        def log_message(self, fmt, *args):
            pass
    return H


def make_server(instance, marker, log_path, host="0.0.0.0", port=8080):
    return HTTPServer((host, port), make_handler(instance, marker, log_path))


if __name__ == "__main__":
    INSTANCE = os.getenv("INSTANCE_ID", "unknown")
    MARKER = os.getenv("MARKER", "resource")
    LOG = os.path.join(os.getenv("LOG_DIR", "/log"), "target_%s.jsonl" % INSTANCE)
    make_server(INSTANCE, MARKER, LOG).serve_forever()
