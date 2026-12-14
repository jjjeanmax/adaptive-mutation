"""Loopback-only service and ordinary clients for Article 5 mechanism checks.

No attack, vulnerability, arbitrary target, remote command or filesystem endpoint
is implemented. A service binding version controls access to one fixed document.
The authoritative task state and the pointer read by the HTTP handler use the
same coordinator lock as local mutation commitment.
"""
from __future__ import annotations

import hashlib
import http.client
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit


DOCUMENT = b"article5 ordinary service document\nalpha\nbeta\ngamma\n"
DOCUMENT_SHA256 = hashlib.sha256(DOCUMENT).hexdigest()


class ControlledFileTask:
    """An actual three-part local read with a controlled completion barrier.

    This is an ordinary service task. Phase and intervention labels are not
    inferred here. Completion is the authoritative task-finalization transition,
    serialized with the binding update under Coordinator.lock.
    """

    def __init__(self, coordinator, key: str, file_path: Path):
        self.coordinator = coordinator
        self.key = key
        self.file_path = file_path
        self.ready = threading.Event()
        self.release = threading.Event()
        self.done = threading.Event()
        self.record: dict = {"key": key, "reads": []}
        self.thread = threading.Thread(target=self._run, name="ordinary-file-task", daemon=True)

    def start(self):
        self.thread.start()
        if not self.ready.wait(3):
            raise RuntimeError("ordinary task did not reach its barrier")
        if "error" in self.record:
            raise RuntimeError(self.record["error"])

    def _run(self):
        try:
            with self.coordinator.lock:
                self.coordinator.set_fact(self.key, True)
                self.record["begin_ns"] = time.monotonic_ns()
            chunks = []
            with self.file_path.open("rb") as stream:
                for size in (12, 12):
                    left = time.monotonic_ns()
                    chunks.append(stream.read(size))
                    self.record["reads"].append([left, time.monotonic_ns()])
                self.ready.set()
                if not self.release.wait(5):
                    raise TimeoutError("ordinary task release barrier timed out")
                left = time.monotonic_ns()
                chunks.append(stream.read())
                self.record["reads"].append([left, time.monotonic_ns()])
            data = b"".join(chunks)
            self.record["bytes"] = len(data)
            self.record["content_sha256"] = hashlib.sha256(data).hexdigest()
            with self.coordinator.lock:
                self.record["end_ns"] = time.monotonic_ns()
                self.coordinator.complete_task(self.key)
                self.record["finalized_ns"] = time.monotonic_ns()
        except Exception as exc:
            self.record["error"] = type(exc).__name__ + ": " + str(exc)
            self.ready.set()
        finally:
            self.done.set()

    def finish(self):
        self.release.set()
        if not self.done.wait(3):
            raise RuntimeError("ordinary task did not finish")
        self.thread.join(timeout=1)
        if "error" in self.record:
            raise RuntimeError(self.record["error"])


class BenignHTTPService:
    """Serve a constant byte string on an OS-assigned loopback port only."""

    def __init__(self, coordinator):
        self.coordinator = coordinator
        self.events: list[dict] = []
        self.events_lock = threading.Lock()
        owner = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self):
                request_started_ns = time.monotonic_ns()
                route = urlsplit(self.path)
                parameters = parse_qs(route.query)
                with owner.coordinator.lock:
                    binding = owner.coordinator.read_fact("config.binding")
                    endpoint = owner.coordinator.read_fact("config.endpoint")
                    observed_ns = time.monotonic_ns()
                    if route.path == "/binding":
                        code = 200
                        body = json.dumps({"binding": binding, "endpoint": endpoint}).encode()
                    elif route.path == "/object":
                        supplied = parameters.get("binding", [""])[0]
                        supplied_endpoint = parameters.get("endpoint", [""])[0]
                        if supplied == str(binding) and supplied_endpoint == str(endpoint):
                            code, body = 200, DOCUMENT
                        else:
                            code, body = 409, b"binding version changed\n"
                    else:
                        code, body = 404, b"no such fixed service path\n"
                self.send_response(code)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                try:
                    self.wfile.write(body)
                    sent = True
                except (BrokenPipeError, ConnectionResetError):
                    sent = False
                with owner.events_lock:
                    owner.events.append({
                        "request_started_ns": request_started_ns,
                        "state_observed_ns": observed_ns,
                        "response_finished_ns": time.monotonic_ns(),
                        "path": route.path,
                        "slot": parameters.get("slot", [None])[0],
                        "role": parameters.get("role", [None])[0],
                        "binding": binding,
                        "endpoint": endpoint,
                        "supplied_binding": parameters.get("binding", [None])[0],
                        "supplied_endpoint": parameters.get("endpoint", [None])[0],
                        "status": code,
                        "body_sha256": hashlib.sha256(body).hexdigest(),
                        "sent": sent,
                    })

            def log_message(self, *_):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=lambda: self.server.serve_forever(poll_interval=0.005),
            name="article5-loopback-service", daemon=True,
        )

    def start(self):
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def request(self, path: str, timeout: float = 1.0):
        """The destination is constructed internally, never taken from input."""
        start = time.monotonic_ns()
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        try:
            connection.request("GET", path)
            response = connection.getresponse()
            body = response.read()
            return {"started_ns": start, "returned_ns": time.monotonic_ns(),
                    "status": response.status, "body_hex": body.hex(),
                    "body_sha256": hashlib.sha256(body).hexdigest()}
        except (OSError, TimeoutError, http.client.HTTPException) as exc:
            return {"started_ns": start, "returned_ns": time.monotonic_ns(),
                    "status": None, "error": type(exc).__name__}
        finally:
            connection.close()

    def probe(self, binding: int, endpoint: int, role: str):
        return self.request(f"/object?binding={binding}&endpoint={endpoint}&role={role}")


def workload(service: BenignHTTPService, *, origin_ns: int, assigned: int,
             interval_ns: int, deadline_ns: int, records: list[dict], started: threading.Event,
             stale_binding_slot: int | None = None, on_outcome=None):
    """Ordinary client; an optional registered stale-cache fault affects one slot.

    The controlled fault is part of the assigned workload and its denominator;
    it is never an extra probe silently charged to that window's error budget.
    """

    def one(slot, scheduled_ns):
        entered_ns = time.monotonic_ns()
        row = {"slot": slot, "scheduled_ns": scheduled_ns, "entered_ns": entered_ns}
        if entered_ns > scheduled_ns + deadline_ns:
            row.update(status=None, correct=False, timely=False, missed=True,
                       returned_ns=entered_ns, reason="slot_deadline_already_missed")
            return row
        binding_reply = service.request(f"/binding?slot={slot}&role=legitimate", timeout=deadline_ns/1e9)
        row["binding_reply"] = binding_reply
        if binding_reply.get("status") != 200:
            row.update(status=None, correct=False, timely=False, missed=False,
                       returned_ns=time.monotonic_ns(), reason="binding_lookup_failed")
            return row
        binding = json.loads(bytes.fromhex(binding_reply["body_hex"]))
        remaining_ns = scheduled_ns + deadline_ns - time.monotonic_ns()
        if remaining_ns <= 0:
            row.update(status=None, correct=False, timely=False, missed=False,
                       returned_ns=time.monotonic_ns(), reason="deadline_after_binding")
            return row
        if slot == stale_binding_slot:
            binding["binding"] -= 1
            row["registered_fault"] = "one_legitimate_client_uses_stale_cached_binding"
        reply = service.request(
            f"/object?binding={binding['binding']}&endpoint={binding['endpoint']}&slot={slot}&role=legitimate",
            timeout=remaining_ns/1e9,
        )
        row["object_reply"] = reply
        row.update(status=reply.get("status"), returned_ns=reply["returned_ns"], missed=False,
                   correct=reply.get("status")==200 and reply.get("body_sha256")==DOCUMENT_SHA256,
                   timely=reply["returned_ns"]<=scheduled_ns+deadline_ns)
        return row

    started.set()
    for slot in range(assigned):
        scheduled_ns = origin_ns + slot * interval_ns
        wait_ns = scheduled_ns - time.monotonic_ns()
        if wait_ns > 0:
            time.sleep(wait_ns / 1e9)
        try:
            row = one(slot, scheduled_ns)
        except Exception as exc:
            row = {"slot":slot,"scheduled_ns":scheduled_ns,
                   "entered_ns":time.monotonic_ns(),"returned_ns":time.monotonic_ns(),
                   "status":None,"correct":False,"timely":False,"missed":True,
                   "reason":"unexpected_client_exception", "error":type(exc).__name__+": "+str(exc)}
        records.append(row)
        if on_outcome is not None:
            try:
                on_outcome(row)
            except Exception as exc:
                row["observer_error"] = type(exc).__name__+": "+str(exc)
