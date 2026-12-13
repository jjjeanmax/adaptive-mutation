"""Loopback-only service for a defensive reconfiguration experiment.

The document and directory are test fixtures.  The descriptor is a routing
version, not a credential.  No external endpoint, command, file, scan or exploit
is accepted.  E closes the previous listener and opens the same port on another
loopback address.  S replaces the accepted descriptor and performs fixed work
before marking the service ready again.

All event times use time.monotonic_ns().  The parent and child processes are on
the same host, so those timestamps share the same clock domain.
"""

from __future__ import annotations

import hashlib
import json
import multiprocessing
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


FIXTURE = "lab04-fixture-v1"
DIRECTORY_HOST = "127.0.0.1"
ENDPOINT_A = "127.0.0.2"
ENDPOINT_B = "127.0.0.3"
CPU_SAMPLE_SECONDS = 0.05


def _iterations(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 10_000_000:
        raise ValueError(f"{name} must be an integer in [0, 10000000]")
    return value


class _State:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.condition = threading.Condition(self.lock)
        self.host = ENDPOINT_A
        self.port = 0
        self.directory_port = 0
        self.descriptor = "s0"
        self.generation = 0
        self.ready = True
        self.episode_id = ""
        self.request_iterations = 10_000
        self.binding_iterations = 500_000
        self.binding_digest = ""
        self.events: list[dict[str, Any]] = []
        self.cpu_samples: list[dict[str, Any]] = []
        self.sequence = 0
        self.active_documents = 0
        self.cpu_last_wall_ns = time.monotonic_ns()
        self.cpu_last_process_ns = time.process_time_ns()
        self.sample_stop = threading.Event()
        self.affinity: list[int] | None = None
        self.affinity_applied = False
        self.affinity_error: str | None = None

    def event(self, event: str, **fields: Any) -> dict[str, Any]:
        with self.lock:
            self.sequence += 1
            row = {
                "seq": self.sequence,
                "event": event,
                "monotonic_ns": time.monotonic_ns(),
                "episode_id": self.episode_id,
                "generation": self.generation,
                **fields,
            }
            self.events.append(row)
            return row

    def metadata(self) -> dict[str, Any]:
        with self.lock:
            return {
                "directory": (DIRECTORY_HOST, self.directory_port),
                "endpoint": (self.host, self.port),
                "host": self.host,
                "port": self.port,
                "descriptor": self.descriptor,
                "generation": self.generation,
                "ready": self.ready,
                "episode_id": self.episode_id,
                "pid": os.getpid(),
                "request_iterations": self.request_iterations,
                "binding_iterations": self.binding_iterations,
                "fixture": FIXTURE,
                "cpu_sample_seconds": CPU_SAMPLE_SECONDS,
                "cpu_normalization": "process CPU time / wall time, one-core equivalent",
                "cpu_bounded_definition": "min(100, max(0, raw_pct))",
                "affinity": self.affinity,
                "affinity_applied": self.affinity_applied,
                "affinity_error": self.affinity_error,
                "clock": "time.monotonic_ns",
            }

    def clear_observations(self, episode_id: str) -> dict[str, Any]:
        with self.lock:
            self.episode_id = episode_id
            self.events = []
            self.cpu_samples = []
            self.sequence = 0
            self.cpu_last_wall_ns = time.monotonic_ns()
            self.cpu_last_process_ns = time.process_time_ns()
            marker = self.event("episode_begin")
            return {**self.metadata(), "begin_ns": marker["monotonic_ns"]}


class _HTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = False
    allow_reuse_address = True
    request_queue_size = 128


def _handler_type(state: _State, *, directory: bool):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "Lab04Fixture/1"
        sys_version = ""

        def log_message(self, fmt: str, *args: Any) -> None:
            pass

        def setup(self) -> None:
            super().setup()
            self.connection.settimeout(1.0)

        def do_GET(self) -> None:
            role = self.headers.get("X-Client-Role", "unknown")
            if role not in {"legitimate", "probe", "readiness", "mechanism", "unknown"}:
                role = "unknown"
            request_id = self.headers.get("X-Request-ID", "")[:128]
            descriptor = self.headers.get("X-Descriptor", "")[:128]
            path = self.path.split("?", 1)[0]
            request_fields = {
                "role": role,
                "request_id": request_id,
                "request_descriptor": descriptor,
                "path": path,
                "listener_host": self.server.server_address[0],
                "listener_port": self.server.server_address[1],
                "listener": "directory" if directory else "document",
            }
            receipt = state.event("request_received", **request_fields)
            is_document = not directory and path == "/document"
            if is_document:
                with state.lock:
                    state.active_documents += 1
            try:
                if directory and path == "/directory":
                    status = 200
                    with state.lock:
                        payload = {
                            "host": state.host,
                            "port": state.port,
                            "descriptor": state.descriptor,
                            "generation": state.generation,
                            "ready": state.ready,
                            "episode_id": state.episode_id,
                        }
                elif is_document:
                    with state.lock:
                        status = self._document_status(descriptor)
                        iterations = state.request_iterations
                    if status == 200 and iterations:
                        # The work is executed, not substituted with a response delay.
                        hashlib.pbkdf2_hmac("sha256", b"fixture-operation", b"lab04", iterations)
                    with state.lock:
                        # An in-flight operation must not report a current successful
                        # request after its required version became inapplicable.
                        if status == 200:
                            status = self._document_status(descriptor)
                        payload = {
                            "payload": FIXTURE if status == 200 else None,
                            "episode_id": state.episode_id,
                            "generation": state.generation,
                            "descriptor": state.descriptor,
                            "ready": state.ready,
                            "status": status,
                        }
                else:
                    status = 404
                    payload = {"error": "fixture route not found"}
                # The final version check and the small fixture write form one
                # ordered event with respect to mutation_start/mutation_end.
                # Socket timeout bounds this short critical section.
                with state.lock:
                    if is_document and status == 200:
                        status = self._document_status(descriptor)
                        payload.update(
                            payload=FIXTURE if status == 200 else None,
                            episode_id=state.episode_id,
                            generation=state.generation,
                            descriptor=state.descriptor,
                            ready=state.ready,
                            status=status,
                        )
                    body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
                    self.send_response(status)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(body)
                    self.wfile.flush()
                    state.event(
                        "response_sent", **request_fields, status=status,
                        receipt_seq=receipt["seq"], receipt_ns=receipt["monotonic_ns"],
                        response_generation=payload.get("generation"),
                        fixture_issued=bool(is_document and status == 200),
                        body_bytes=len(body),
                    )
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError) as exc:
                state.event("response_failed", **request_fields,
                            receipt_seq=receipt["seq"], error=type(exc).__name__)
            finally:
                self.close_connection = True
                if is_document:
                    with state.condition:
                        state.active_documents -= 1
                        state.condition.notify_all()

        def _document_status(self, descriptor: str) -> int:
            if not state.ready:
                return 503
            if self.server.server_address[0] != state.host:
                return 410
            if descriptor != state.descriptor:
                return 409
            return 200

    return Handler


def _start_server(state: _State, host: str, port: int, *, directory: bool):
    if host not in {DIRECTORY_HOST, ENDPOINT_A, ENDPOINT_B}:
        raise ValueError("only the fixed loopback fixture addresses are allowed")
    server = _HTTPServer((host, port), _handler_type(state, directory=directory))
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.005}, daemon=True)
    thread.start()
    return server, thread


def _close_server(server, thread) -> None:
    server.shutdown()
    server.server_close()
    thread.join(timeout=2)


def _sample_cpu(state: _State) -> None:
    while not state.sample_stop.wait(CPU_SAMPLE_SECONDS):
        with state.lock:
            now_wall = time.monotonic_ns()
            now_process = time.process_time_ns()
            dt = now_wall - state.cpu_last_wall_ns
            dc = now_process - state.cpu_last_process_ns
            raw = 100.0 * dc / dt if dt > 0 else 0.0
            state.cpu_samples.append({
                "episode_id": state.episode_id,
                "start_ns": state.cpu_last_wall_ns,
                "monotonic_ns": now_wall,
                "elapsed_ns": dt,
                "cpu_ns": dc,
                "raw_pct": raw,
                "bounded_pct": min(100.0, max(0.0, raw)),
            })
            state.cpu_last_wall_ns = now_wall
            state.cpu_last_process_ns = now_process


def _worker(connection) -> None:
    state = _State()
    directory_server = document_server = None
    directory_thread = document_thread = None
    try:
        if hasattr(os, "sched_getaffinity") and hasattr(os, "sched_setaffinity"):
            try:
                allowed = sorted(os.sched_getaffinity(0))
                if not allowed:
                    raise RuntimeError("empty CPU affinity set")
                os.sched_setaffinity(0, {allowed[0]})
                state.affinity = sorted(os.sched_getaffinity(0))
                state.affinity_applied = len(state.affinity) == 1
            except (OSError, RuntimeError) as exc:
                state.affinity_error = f"{type(exc).__name__}: {exc}"
        else:
            state.affinity_error = "CPU affinity is unavailable on this platform"
        document_server, document_thread = _start_server(state, ENDPOINT_A, 0, directory=False)
        state.port = document_server.server_address[1]
        directory_server, directory_thread = _start_server(state, DIRECTORY_HOST, 0, directory=True)
        state.directory_port = directory_server.server_address[1]
        sampler = threading.Thread(target=_sample_cpu, args=(state,), daemon=True)
        sampler.start()
        connection.send({"ok": True, "result": state.metadata()})
        while True:
            message = connection.recv()
            name = message.get("command")
            arguments = message.get("arguments", {})
            try:
                if name == "stop":
                    connection.send({"ok": True, "result": {"stopped": True}})
                    break
                if name == "info":
                    result = state.metadata()
                elif name == "begin":
                    episode_id = arguments.get("episode_id", "")
                    if not isinstance(episode_id, str) or not episode_id or len(episode_id) > 160:
                        raise ValueError("episode_id must be a nonempty string of at most 160 characters")
                    result = state.clear_observations(episode_id)
                elif name == "reset":
                    request_iterations = _iterations(arguments.get("request_iterations", 10_000), "request_iterations")
                    binding_iterations = _iterations(arguments.get("binding_iterations", 500_000), "binding_iterations")
                    with state.lock:
                        state.ready = False
                    _close_server(document_server, document_thread)
                    document_server = document_thread = None
                    with state.condition:
                        if not state.condition.wait_for(lambda: state.active_documents == 0, timeout=15):
                            raise RuntimeError("previous document requests did not drain before reset")
                        state.host = ENDPOINT_A
                        state.descriptor = "s0"
                        state.generation = 0
                        state.request_iterations = request_iterations
                        state.binding_iterations = binding_iterations
                        state.binding_digest = ""
                    document_server, document_thread = _start_server(state, ENDPOINT_A, state.port, directory=False)
                    with state.lock:
                        state.ready = True
                    result = state.clear_observations("")
                elif name == "mutate":
                    action = arguments.get("action")
                    if action not in {"a0", "aE", "aS"}:
                        raise ValueError("action must be a0, aE, or aS")
                    start = state.event("mutation_start", action=action)
                    if action == "aE":
                        with state.lock:
                            state.ready = False
                            next_host = ENDPOINT_B if state.host == ENDPOINT_A else ENDPOINT_A
                        _close_server(document_server, document_thread)
                        document_server = document_thread = None
                        with state.lock:
                            state.host = next_host
                            state.generation += 1
                        document_server, document_thread = _start_server(state, next_host, state.port, directory=False)
                        with state.lock:
                            state.ready = True
                    elif action == "aS":
                        with state.lock:
                            state.ready = False
                            state.generation += 1
                            state.descriptor = f"s{state.generation}"
                            iterations = state.binding_iterations
                        digest = hashlib.pbkdf2_hmac("sha256", b"binding-generation", b"lab04", iterations) if iterations else b""
                        with state.lock:
                            state.binding_digest = digest.hex()
                            state.ready = True
                    end = state.event("mutation_end", action=action)
                    result = {
                        **state.metadata(), "action": action,
                        "mutation_start_ns": start["monotonic_ns"],
                        "mutation_end_ns": end["monotonic_ns"],
                    }
                elif name == "snapshot":
                    with state.lock:
                        result = {
                            "events": list(state.events),
                            "cpu_samples": list(state.cpu_samples),
                            "metadata": state.metadata(),
                            "snapshot_ns": time.monotonic_ns(),
                        }
                else:
                    raise ValueError(f"unknown command: {name!r}")
                connection.send({"ok": True, "result": result})
            except Exception as exc:
                connection.send({"ok": False, "error": f"{type(exc).__name__}: {exc}"})
    except (EOFError, BrokenPipeError):
        pass
    except Exception as exc:
        try:
            connection.send({"ok": False, "error": f"{type(exc).__name__}: {exc}"})
        except (BrokenPipeError, EOFError, OSError):
            pass
    finally:
        state.sample_stop.set()
        for server, thread in [(document_server, document_thread), (directory_server, directory_thread)]:
            if server is not None:
                try:
                    _close_server(server, thread)
                except Exception:
                    pass
        connection.close()


class ServiceProcess:
    """Parent-side controller for the fixed local fixture.

    ``command`` serializes IPC calls.  An HTTP load generator can run in other
    threads during a synchronous mutation.  Snapshot is read-only.  Reset must
    be called after the previous load generators have finished.
    """

    def __init__(self, *, timeout: float = 30.0, start_method: str = "spawn") -> None:
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        self.timeout = float(timeout)
        self.context = multiprocessing.get_context(start_method)
        self.process = None
        self.connection = None
        self._lock = threading.Lock()
        self._start_info = None

    def start(self) -> dict[str, Any]:
        if self.process is not None and self.process.is_alive():
            return self.command("info")
        parent_connection, child_connection = self.context.Pipe(duplex=True)
        self.process = self.context.Process(target=_worker, args=(child_connection,), daemon=True)
        self.process.start()
        child_connection.close()
        self.connection = parent_connection
        self._start_info = self._receive()
        return self._start_info

    def _receive(self) -> dict[str, Any]:
        if self.connection is None or not self.connection.poll(self.timeout):
            raise TimeoutError("loopback service did not reply before the IPC timeout")
        answer = self.connection.recv()
        if not answer.get("ok"):
            raise RuntimeError(answer.get("error", "loopback service error"))
        return answer["result"]

    def command(self, name: str, **arguments: Any) -> dict[str, Any]:
        with self._lock:
            if self.process is None or not self.process.is_alive() or self.connection is None:
                raise RuntimeError("loopback service has not been started")
            self.connection.send({"command": name, "arguments": arguments})
            return self._receive()

    def stop(self) -> None:
        process = self.process
        if process is not None:
            if process.is_alive():
                try:
                    self.command("stop")
                except (RuntimeError, TimeoutError, EOFError, BrokenPipeError, OSError):
                    pass
                process.join(timeout=3)
                if process.is_alive():
                    process.terminate()
                    process.join(timeout=3)
            else:
                process.join(timeout=1)
        if self.connection is not None:
            self.connection.close()
        self.connection = None
        self.process = None

    def __enter__(self) -> "ServiceProcess":
        self.start()
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.stop()
