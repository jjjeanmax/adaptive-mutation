"""Shared helpers of the stand programs (standard library only).

* Journal: one JSONL file per process start, created exclusively (an existing file is
  refused), every line flushed and fsync'ed before the call returns.  Each line carries the
  clock_id of the writing process, its own seq, mono_ns (time.monotonic_ns of that process,
  taken under the journal lock, i.e. at recording time) and wall_utc_ns (time.time_ns).
* Line-JSON over TCP on 127.0.0.1 only: one request line, one reply line per connection.
"""
from __future__ import annotations

import json
import os
import secrets
import socket
import socketserver
import sys
import threading
import time
from pathlib import Path

HOST = "127.0.0.1"


def new_clock_id(role: str) -> str:
    """Random identifier of one process start (one monotonic clock origin)."""
    return f"{role}-{secrets.token_hex(6)}"


class Journal:
    def __init__(self, path: str | os.PathLike, role: str):
        self.path = Path(path)
        if not self.path.parent.is_dir():
            raise SystemExit(f"journal directory does not exist: {self.path.parent.name}")
        self.role = role
        self.clock_id = new_clock_id(role)
        self._lock = threading.Lock()
        self._seq = 0
        # mode "x": refuses an existing journal, never appends to old evidence
        try:
            self._fh = open(self.path, "x", encoding="utf-8", newline="\n")
        except FileExistsError:
            raise SystemExit(f"refusing an existing journal: {self.path.name}") from None

    def write(self, event: str, **fields) -> dict:
        with self._lock:
            self._seq += 1
            rec = {"event": event, "role": self.role, "clock_id": self.clock_id,
                   "seq": self._seq, "mono_ns": time.monotonic_ns(), "wall_utc_ns": time.time_ns()}
            for k, v in fields.items():
                if k in rec:
                    raise ValueError(f"reserved field {k}")
                rec[k] = v
            self._fh.write(json.dumps(rec, ensure_ascii=False, sort_keys=True) + "\n")
            self._fh.flush()
            os.fsync(self._fh.fileno())
            return rec

    def close(self) -> None:
        with self._lock:
            self._fh.close()


def call(port: int, msg: dict, timeout: float = 2.0) -> dict | None:
    """Send one JSON line to 127.0.0.1:port and return the decoded reply line (None if empty)."""
    with socket.create_connection((HOST, port), timeout=timeout) as s:
        s.sendall((json.dumps(msg, ensure_ascii=False) + "\n").encode("utf-8"))
        with s.makefile("r", encoding="utf-8") as f:
            line = f.readline()
    return json.loads(line) if line else None


class _Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = False


def serve(handle, on_ready=None):
    """Start a threaded line-JSON server on 127.0.0.1 with an ephemeral port.

    handle(msg, server) -> reply dict.  Prints 'READY <port>' on stdout once listening.
    Returns the server; the caller runs serve_forever().
    """

    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            line = self.rfile.readline()
            if not line:
                return
            try:
                msg = json.loads(line.decode("utf-8"))
                reply = handle(msg, self.server)
            except Exception as exc:  # a malformed request must not stop the process
                reply = {"status": 500, "error": type(exc).__name__}
            if reply is not None:
                try:
                    self.wfile.write((json.dumps(reply, ensure_ascii=False) + "\n").encode("utf-8"))
                    self.wfile.flush()
                except OSError:
                    pass

    server = _Server((HOST, 0), Handler)
    port = server.server_address[1]
    if on_ready:
        on_ready(port)
    sys.stdout.write(f"READY {port}\n")
    sys.stdout.flush()
    return server


def stop_server_later(server) -> None:
    threading.Thread(target=server.shutdown, daemon=True).start()


def sleep_until(mono_ns: int) -> None:
    while True:
        rest = mono_ns - time.monotonic_ns()
        if rest <= 0:
            return
        time.sleep(min(rest / 1e9, 0.05))
