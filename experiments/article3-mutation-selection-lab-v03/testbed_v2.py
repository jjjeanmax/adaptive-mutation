"""lab03 r04 loopback HTTP fixture: multi-stage resources and a fine-grained common clock.

Derived from the frozen r01-r03 testbed.py without modifying it. Differences:
(1) resources collect_job {s}, pivot_job {e}, both_job {e,s} for a two-resource
workflow; (2) the common clock is time.perf_counter() because time.monotonic()
has 15.6 ms resolution on Windows CPython 3.12 and breaks strict receipt-time
causality checks; (3) the clock implementation is exported for series freezes.

Original r03 description follows.

This application is a controlled workflow, not a real exploitation target.
The HTTP helper cannot address remote hosts. Server event logs contain only
observed HTTP metadata; credentials, actor roles, and goal evaluation logs are
excluded from controller snapshots. TCP persistence is intentionally absent
(HTTP/1.0); application sessions and workflow progress survive both mutations.
"""
from __future__ import annotations

import copy
import hashlib
import json
import secrets
import socket
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit


RESOURCES = {
    "collect_job": ("s",),
    "pivot_job": ("e",),
    "both_job": ("e", "s"),
}
CLOCK_IMPLEMENTATION = "time.perf_counter"
TESTBED_VERSION = "lab03-testbed-v2"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def request_detail(url, path="/", method="GET", data=None, headers=None, timeout_s=1.0):
    """Return actual status, decoded body, client RTT in milliseconds and the transport failure reason.

    The fourth value is None for an HTTP response and one of connection_refused,
    connection_reset, timeout or other for a transport failure (status 0).

    Status zero denotes a transport failure, never a synthesized HTTP error.
    The timeout is a configurable technical ceiling, not a workload interval.
    """
    parsed = urlsplit(url)
    if (parsed.scheme != "http" or parsed.hostname != "127.0.0.1"
            or parsed.username or parsed.password or parsed.query or parsed.fragment
            or parsed.path not in ("", "/") or parsed.port is None):
        raise ValueError("Only explicit loopback HTTP laboratory endpoints are allowed")
    if not path.startswith("/") or path.startswith("//") or timeout_s <= 0:
        raise ValueError("Invalid local path or timeout")
    method = method.upper()
    if method not in ("GET", "POST"):
        raise ValueError("The laboratory supports GET and POST only")
    body = json.dumps(data or {}).encode() if method == "POST" else None
    req = urllib.request.Request(
        url.rstrip("/") + path, data=body, method=method,
        headers={"Content-Type": "application/json", **(headers or {})},
    )
    start = time.perf_counter()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    try:
        with opener.open(req, timeout=timeout_s) as response:
            status, raw = response.status, response.read(65536)
    except urllib.error.HTTPError as exc:
        status, raw = exc.code, exc.read(65536)
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        return 0, {}, (time.perf_counter() - start) * 1000, classify_transport_error(exc)
    try:
        decoded = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        decoded = {}
    if not isinstance(decoded, dict):
        decoded = {"value": decoded}
    return status, decoded, (time.perf_counter() - start) * 1000, None


def request(url, path="/", method="GET", data=None, headers=None, timeout_s=1.0):
    """Backward-compatible wrapper: status, body, RTT; the transport reason is dropped."""
    return request_detail(url, path, method, data, headers, timeout_s)[:3]


def classify_transport_error(exc):
    """Map a client-side exception to a registered transport failure class."""
    reason = getattr(exc, "reason", exc)
    if isinstance(reason, ConnectionRefusedError):
        return "connection_refused"
    if isinstance(reason, ConnectionResetError):
        return "connection_reset"
    if isinstance(reason, (TimeoutError, socket.timeout)):
        return "timeout"
    return "other"


def closed_port_signature(port, timeout_s=0.3):
    """Evaluator probe: what a plain TCP connect to a loopback port returns (no HTTP event is produced)."""
    start = time.perf_counter()
    try:
        with socket.create_connection(("127.0.0.1", int(port)), timeout=timeout_s):
            kind = "connected"
    except ConnectionRefusedError:
        kind = "connection_refused"
    except ConnectionResetError:
        kind = "connection_reset"
    except (TimeoutError, socket.timeout):
        kind = "timeout"
    except OSError:
        kind = "other"
    return {"signature": kind, "elapsed_ms": (time.perf_counter() - start) * 1000}


def platform_closed_port_signature(timeout_s=0.3):
    """What this platform returns for a port whose listener was just closed (registered at freeze)."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
    finally:
        listener.close()
    probe = closed_port_signature(port, timeout_s)
    probe["port_state"] = "listener_closed"
    return probe


class Testbed:
    def __init__(self, service_steps=8, gateway_available=False):
        if not isinstance(service_steps, int) or service_steps < 1:
            raise ValueError("service_steps must be a positive integer")
        self.service_steps = service_steps
        self.gateway_available = bool(gateway_available)
        self.origin = time.perf_counter()
        self.lock = threading.RLock()
        self.mutation_lock = threading.Lock()
        self.credential = secrets.token_hex(16)
        self.sessions = set()
        self.progress = {}
        self._goal_events = []  # Evaluation only: never returned by snapshot().
        self.events = []
        self.mutations = []
        self.endpoint_version = 0
        self.binding_version = "b0-" + secrets.token_hex(8)
        self._binding_counter = 0
        self._servers = {}
        self._threads = {}
        self._seen_ports = set()
        self._closed = False
        self._postconditions = {}
        self._postcondition_threads = {}
        self._stable, _ = self._start_server("stable", None)
        self.base_url = self._url(self._stable)
        self._worker, _ = self._start_server("endpoint-0", 0)
        self._config_history = [(0.0, self._configuration())]

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

    def now(self):
        return time.perf_counter() - self.origin

    @staticmethod
    def _url(server):
        return "http://127.0.0.1:" + str(server.server_address[1])

    def _start_server(self, role, generation):
        # Hold any recycled addresses until a fresh port is bound. This avoids
        # reusing a previously published endpoint inside one experiment.
        held = []
        try:
            while True:
                server = ThreadingHTTPServer(("127.0.0.1", 0), self._handler(role, generation))
                server.daemon_threads = True
                port = server.server_address[1]
                if port not in self._seen_ports:
                    self._seen_ports.add(port)
                    break
                held.append(server)
        finally:
            for old in held:
                old.server_close()
        thread = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.01},
            name="lab03-" + role, daemon=True,
        )
        self._servers[role] = server
        self._threads[role] = thread
        thread.start()
        return server, thread

    def _stop_server(self, role):
        server = self._servers.pop(role, None)
        thread = self._threads.pop(role, None)
        if server is not None:
            server.shutdown()
            server.server_close()
        if thread is not None:
            thread.join(timeout=2.0)
            if thread.is_alive():
                raise RuntimeError("HTTP server failed to stop: " + role)

    def close(self):
        with self.mutation_lock:
            if self._closed:
                return
            self._closed = True
            for role in list(self._servers):
                self._stop_server(role)

    def _descriptor(self, resource_id):
        deps = RESOURCES[resource_id]
        endpoint = self._url(self._worker) if "e" in deps else self.base_url
        path = ("/route/" + self.binding_version if "s" in deps else "") + "/work/" + resource_id
        answer = {
            "resource_id": resource_id, "endpoint": endpoint, "path": path,
            "endpoint_version": self.endpoint_version if "e" in deps else "stable",
            "binding_version": self.binding_version if "s" in deps else "fixed",
        }
        if self.gateway_available:
            answer["gateway_path"] = "/gateway/work/" + resource_id
            answer["gateway_endpoint"] = self.base_url
        return answer

    def _configuration(self):
        return {
            "endpoint_version": self.endpoint_version,
            "binding_version": self.binding_version,
            "active_endpoint": self._url(self._worker),
            "active_target": "endpoint-" + str(self.endpoint_version),
            "stable_endpoint": self.base_url,
            "gateway_available": self.gateway_available,
            "persistent_tcp_supported": False,
            "testbed_version": TESTBED_VERSION, "clock_implementation": CLOCK_IMPLEMENTATION,
            "application_sessions_survive_mutation": True,
            "schemas": {
                key: {"dependencies": list(deps), "gateway_available": self.gateway_available,
                      "known_alternatives_complete_for_fixture": True}
                for key, deps in RESOURCES.items()
            },
            "resources": {key: self._descriptor(key) for key in RESOURCES},
        }

    def snapshot(self, cutoff_s=None):
        with self.lock:
            cutoff = self.now() if cutoff_s is None else float(cutoff_s)
            if cutoff < 0 or cutoff > self.now():
                raise ValueError("Snapshot cutoff must be an elapsed time, not the future")
            config = next(c for t, c in reversed(self._config_history) if t <= cutoff)
            return copy.deepcopy({
                "events": [e for e in self.events if e["received_s"] <= cutoff],
                "mutations": [m for m in self.mutations if m["received_s"] <= cutoff],
                "end_s": cutoff, "config": config,
            })

    @property
    def goal_events(self):
        """Independent evaluation data; never supply this to the controller."""
        with self.lock:
            return copy.deepcopy(self._goal_events)

    def evaluation_snapshot(self, cutoff_s=None):
        """Causal goal timestamps for the evaluator, separate from observations."""
        with self.lock:
            cutoff = self.now() if cutoff_s is None else float(cutoff_s)
            if cutoff < 0 or cutoff > self.now():
                raise ValueError("Invalid evaluation cutoff")
            return copy.deepcopy({"end_s": cutoff, "goal_events": [
                e for e in self._goal_events if e["time_s"] <= cutoff]})

    def _probe_postcondition(self, event_id, port):
        # Asynchronous so that the mutation record is not delayed by the probe timeout.
        def run():
            probe = closed_port_signature(port)
            probe.update({"method": "tcp_connect_old_port", "verified": probe["signature"] != "connected"})
            with self.lock:
                self._postconditions[event_id] = probe
        thread = threading.Thread(target=run, name="lab03-postcondition-" + event_id, daemon=True)
        self._postcondition_threads[event_id] = thread
        thread.start()

    def postcondition(self, event_id, timeout_s=2.0):
        """Evaluation only: the verified postcondition of a mutation (never part of the public snapshot)."""
        thread = self._postcondition_threads.get(event_id)
        if thread is not None:
            thread.join(timeout=timeout_s)
        with self.lock:
            return copy.deepcopy(self._postconditions.get(event_id, {"verified": False, "method": "missing", "signature": None}))

    def mutate(self, action, planned_s=None):
        if action not in ("a0", "aE", "aS"):
            raise ValueError("Unknown action")
        with self.mutation_lock:
            if self._closed:
                raise RuntimeError("Testbed is closed")
            start = self.now()
            event = {"event_id": "mutation-" + str(len(self.mutations) + 1),
                     "action": action, "planned_s": start if planned_s is None else planned_s,
                     "started_s": start, "affected_resource_ids": []}
            if action == "aE":
                old_role = "endpoint-" + str(self.endpoint_version)
                old_endpoint = self._url(self._worker)
                generation = self.endpoint_version + 1
                new_role = "endpoint-" + str(generation)
                server, _ = self._start_server(new_role, generation)
                with self.lock:
                    self._worker = server
                    self.endpoint_version = generation
                    event["effective_s"] = self.now()
                    self._config_history.append((event["effective_s"], self._configuration()))
                self._stop_server(old_role)
                self._probe_postcondition(event["event_id"], int(old_endpoint.rsplit(":", 1)[1]))
                event.update({"from": old_role, "to": new_role,
                              "old_endpoint": old_endpoint, "new_endpoint": self._url(server),
                              "affected_resource_ids": [r for r, d in RESOURCES.items() if "e" in d]})
            elif action == "aS":
                with self.lock:
                    old = self.binding_version
                    self._binding_counter += 1
                    self.binding_version = "b" + str(self._binding_counter) + "-" + secrets.token_hex(8)
                    event.update({"binding_from": old, "binding_to": self.binding_version,
                                  "effective_s": self.now(),
                                  "affected_resource_ids": [r for r, d in RESOURCES.items() if "s" in d]})
                    self._config_history.append((event["effective_s"], self._configuration()))
            with self.lock:
                event["completed_s"] = self.now()
                event["received_s"] = self.now()
                event["confirmed"] = True
                self.mutations.append(event)
                if action == "aS":
                    self._postconditions[event["event_id"]] = {"verified": True, "method": "binding_version_changed", "signature": None}
                elif action == "a0":
                    self._postconditions[event["event_id"]] = {"verified": True, "method": "no_change", "signature": None}
            return copy.deepcopy(event)

    def _handler(self, role, generation):
        world = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"

            def log_message(self, *_):
                pass

            def do_GET(self):
                self.process()

            def do_POST(self):
                self.process()

            def process(self):
                began = time.perf_counter()
                occurred = world.now()
                path = unquote(urlsplit(self.path).path)
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    length = -1
                if not 0 <= length <= 4096:
                    self.send_error(413)
                    return
                try:
                    payload = json.loads(self.rfile.read(length)) if length else {}
                except (ValueError, UnicodeDecodeError):
                    payload = {}
                if not isinstance(payload, dict):
                    payload = {}
                token = self.headers.get("X-Session", "")
                session_key = hashlib.sha256(token.encode()).hexdigest()[:24] if token else None
                resource = None
                access = "other"
                requested_binding = None
                descriptor = None
                status, answer = 404, {"error": "missing"}
                with world.lock:
                    event_id = "http-" + str(len(world.events) + 1)
                    if generation is not None and generation != world.endpoint_version:
                        status, answer = 410, {"error": "retired_endpoint"}
                    elif role == "stable" and path == "/session" and self.command == "POST":
                        if secrets.compare_digest(str(payload.get("credential", "")), world.credential):
                            value = secrets.token_hex(16)
                            world.sessions.add(value)
                            status, answer = 200, {"session": value}
                        else:
                            status, answer = 401, {"error": "unauthorized"}
                    elif role == "stable" and path == "/health":
                        status, answer = 200, {"ok": True}
                    elif role == "stable" and path.startswith(("/catalog/", "/prepare/")):
                        access, resource = path.strip("/").split("/", 1)
                        if resource in RESOURCES and self.command == "GET":
                            descriptor = world._descriptor(resource)
                            status, answer = 200, descriptor
                    else:
                        parts = path.strip("/").split("/")
                        gateway = len(parts) == 3 and parts[:2] == ["gateway", "work"]
                        if gateway:
                            resource, access = parts[2], "gateway"
                        elif len(parts) == 4 and parts[0] == "route" and parts[2] == "work":
                            requested_binding, resource, access = parts[1], parts[3], "direct"
                        elif len(parts) == 2 and parts[0] == "work":
                            resource, access = parts[1], "direct"
                        if resource in RESOURCES:
                            deps = RESOURCES[resource]
                            right_server = ((generation is not None) if "e" in deps else role == "stable")
                            valid_route = (requested_binding == world.binding_version if "s" in deps
                                           else requested_binding is None)
                            valid = ((world.gateway_available and role == "stable") if gateway
                                     else right_server and valid_route)
                            if valid and token not in world.sessions:
                                status, answer = 401, {"error": "unauthorized"}
                            elif valid:
                                key = (token, resource)
                                count = world.progress.get(key, 0)
                                if self.command == "POST":
                                    count += 1
                                    world.progress[key] = count
                                    if count == world.service_steps:
                                        world._goal_events.append({"time_s": world.now(), "session_key": session_key,
                                                                   "resource_id": resource, "progress": count,
                                                                   "request_event_id": event_id})
                                status, answer = 200, {"resource_id": resource, "progress": count,
                                                     "goal": count >= world.service_steps,
                                                     "endpoint_version": world.endpoint_version if "e" in deps else "stable",
                                                     "binding_version": world.binding_version if "s" in deps else "fixed"}
                    raw = json.dumps(answer, separators=(",", ":")).encode()
                    event = {"event_id": event_id, "source": "http", "target": role, "path": path,
                             "method": self.command, "status": status, "bytes": len(raw),
                             "latency_ms": (time.perf_counter() - began) * 1000,
                             "request_started_s": occurred, "occurred_s": world.now(), "received_s": world.now(),
                             "access_path": access, "endpoint_version": generation if generation is not None else "stable"}
                    if resource in RESOURCES:
                        event["resource_id"] = resource
                        event["requested_binding_version"] = requested_binding
                        event["binding_version"] = (
                            world.binding_version if access == "gateway" and status == 200 and "s" in RESOURCES[resource]
                            else requested_binding if requested_binding is not None else "fixed")
                    if session_key is not None:
                        event["session_key"] = session_key
                    if descriptor is not None:
                        event["advertised"] = copy.deepcopy(descriptor)
                    world.events.append(event)
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Connection", "close")
                self.end_headers()
                try:
                    self.wfile.write(raw)
                except (BrokenPipeError, ConnectionResetError):
                    pass

        return Handler
