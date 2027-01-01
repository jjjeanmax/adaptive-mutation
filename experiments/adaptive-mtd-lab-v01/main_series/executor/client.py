#!/usr/bin/env python3
"""Single-stream client of protocol article1-access-control-final-1.

One process is one stream (probe or legit) of one run.  Standard library only;
the file runs inside python:3.12-alpine and is imported by the tests.

The schedule logic (run_schedule), the strategy logic (Stream) and the I/O
(ThreadedResolver, SocketRequester, real clocks) are separate, so that the
first two can be checked with fake clocks, fake resolution and fake requests.

No protocol number has a default here: every one is a required argument that
the executor reads from ARTICLE1_FINAL_PROTOCOL.json.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import socket
import sys
import threading
import time
from decimal import Decimal

STRATEGIES = ("cached_ip", "refresh_after_failure", "resolve_each_request", "gateway")
OUTCOMES = ("ok", "http_status", "connect_error", "dns_error", "deadline_exceeded",
            "invalid_payload", "skipped_busy", "skipped_late")
VALID_INSTANCES = ("A", "B")
NS = 1_000_000_000


def s_to_ns(text) -> int:
    """Exact decimal seconds -> integer nanoseconds (no binary float rounding)."""
    return int((Decimal(str(text)) * NS).to_integral_value())


# --------------------------------------------------------------------------
# Schedule logic (no I/O)
# --------------------------------------------------------------------------
def blank_record() -> dict:
    return {
        "admitted": False, "start_mono_ns": None, "end_mono_ns": None,
        "duration_ms": None, "outcome": None, "detail": None,
        "deadline_stage": None, "error_type": None, "attempted_ip": None,
        "attempted_port": None, "http_attempted": False, "request_sent": False,
        "http_status": None, "responder_instance": None, "local_ip": None,
        "local_port": None, "resolved_this_action": False, "resolved_ip": None,
        "resolution_status": None, "resolution_ms": None,
    }


def run_schedule(*, clock, sleep_until, perform, emit, t0_ns, phase_ns, n_slots,
                 interval_ns, deadline_ns, late_tol_ns, horizon_ns) -> None:
    """Dispatch n_slots preplanned slots; emit exactly one record per slot.

    Slot k is planned at t0 + phase + k*interval.  The grid never shifts and
    nothing is caught up.  A slot is skipped_busy when the previous admitted
    action ended after this slot's planned start, skipped_late when the
    dispatcher is more than late_tol behind the plan (or the horizon has
    passed); otherwise perform(k, scheduled, scheduled + deadline) is called.
    Actions run in the dispatcher thread, so at most one action is in flight.
    """
    if n_slots <= 0 or interval_ns <= 0 or deadline_ns <= 0:
        raise ValueError("slots, interval and deadline must be positive")
    if phase_ns < 0 or phase_ns + (n_slots - 1) * interval_ns >= horizon_ns:
        raise ValueError("planned slots must lie inside [0, horizon)")
    prev_end = None
    for k in range(n_slots):
        scheduled = t0_ns + phase_ns + k * interval_ns
        if clock() < scheduled:
            sleep_until(scheduled)
        now = clock()
        rec = blank_record()
        rec.update(slot=k, scheduled_mono_ns=scheduled,
                   scheduled_offset_ns=scheduled - t0_ns,
                   deadline_mono_ns=scheduled + deadline_ns,
                   decided_mono_ns=now, lateness_ns=now - scheduled)
        if prev_end is not None and prev_end > scheduled:
            rec.update(outcome="skipped_busy", detail="previous_action_outstanding",
                       busy_until_mono_ns=prev_end)
        elif now - t0_ns >= horizon_ns:
            rec.update(outcome="skipped_late", detail="after_horizon")
        elif now - scheduled > late_tol_ns:
            rec.update(outcome="skipped_late", detail="dispatcher_late")
        else:
            rec.update(perform(k, scheduled, scheduled + deadline_ns))
            rec["admitted"] = True
            prev_end = rec["end_mono_ns"]
        emit(rec)


# --------------------------------------------------------------------------
# Response parsing and classification (no I/O)
# --------------------------------------------------------------------------
def parse_http_response(raw: bytes):
    """Return (status_code or None, body or None, complete).

    complete is True/False when Content-Length is present and None when the
    body is delimited by end of stream only.
    """
    head, sep, body = raw.partition(b"\r\n\r\n")
    if not sep:
        return None, None, False
    lines = head.split(b"\r\n")
    parts = lines[0].split(None, 2)
    if len(parts) < 2 or not parts[0].startswith(b"HTTP/") or not parts[1].isdigit():
        return None, None, False
    code = int(parts[1])
    length = None
    for line in lines[1:]:
        name, _, value = line.partition(b":")
        if name.strip().lower() == b"content-length":
            try:
                length = int(value.strip())
            except ValueError:
                return code, body, False
    if length is None:
        return code, body, None
    return code, body[:length], len(body) >= length


def http_result(**kw) -> dict:
    """Result of one HTTP attempt; the fake requesters in tests build the same."""
    res = {"http_attempted": False, "request_sent": False, "error_kind": None,
           "error_type": None, "stage": "connect", "status_code": None, "body": None,
           "complete": False, "local_ip": None, "local_port": None}
    res.update(kw)
    return res


def classify_http(res: dict, route: str) -> dict:
    """Map an HTTP attempt to an outcome class.  route is 'direct' or 'gateway'."""
    out = {"outcome": None, "detail": None, "deadline_stage": None,
           "error_type": None, "http_status": res.get("status_code"),
           "responder_instance": None}
    if res["error_kind"] == "timeout":
        out.update(outcome="deadline_exceeded", deadline_stage=res["stage"])
        return out
    if res["error_kind"] == "os_error":
        out.update(outcome="connect_error", error_type=res["error_type"],
                   detail="stage_" + res["stage"])
        return out
    code = res["status_code"]
    if code is None:
        out.update(outcome="invalid_payload", detail="no_status_line")
        return out
    if code != 200:
        out.update(outcome="http_status")
        return out
    if not res["complete"]:
        out.update(outcome="invalid_payload", detail="incomplete_body")
        return out
    try:
        obj = json.loads(res["body"].decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        out.update(outcome="invalid_payload", detail="unparseable_json")
        return out
    inner = obj
    if route == "gateway":
        if not (isinstance(obj, dict) and obj.get("gateway") is True
                and isinstance(obj.get("backend"), dict)):
            out.update(outcome="invalid_payload", detail="not_gateway_envelope")
            return out
        inner = obj["backend"]
    if (not isinstance(inner, dict) or inner.get("instance") not in VALID_INSTANCES
            or inner.get("marker") != "resource-" + inner["instance"]):
        out.update(outcome="invalid_payload", detail="unexpected_marker")
        return out
    out.update(outcome="ok", responder_instance=inner["instance"])
    return out


# --------------------------------------------------------------------------
# Strategy logic (resolution and request are injected)
# --------------------------------------------------------------------------
class Stream:
    """One stream's address policy.  perform() is one admitted action."""

    def __init__(self, *, strategy, target_name, port, path, clock, resolver,
                 requester, saved_ip, resolver_log):
        if strategy not in STRATEGIES:
            raise ValueError("unknown strategy")
        self.strategy = strategy
        self.route = "gateway" if strategy == "gateway" else "direct"
        self.target_name = target_name
        self.port = port
        self.path = path
        self.clock = clock
        self.resolver = resolver
        self.requester = requester
        self.saved_ip = saved_ip
        self.refresh_flag = False
        self.resolver_log = resolver_log

    def perform(self, slot, scheduled_ns, deadline_ns) -> dict:
        start = self.clock()
        rec = blank_record()
        rec["start_mono_ns"] = start
        purpose = None
        if self.strategy == "resolve_each_request":
            purpose = "each_request"
        elif self.strategy == "refresh_after_failure" and self.refresh_flag:
            purpose = "refresh_after_failure"
        ip = self.saved_ip
        res = None
        prior_ip = self.saved_ip
        if purpose is not None:
            res = self.resolver.resolve(self.target_name, deadline_ns)
            rec.update(resolved_this_action=True, resolution_status=res["status"],
                       resolved_ip=res["ip"],
                       resolution_ms=(res["end_mono_ns"] - res["start_mono_ns"]) / 1e6)
            if res["status"] == "ok":
                ip = res["ip"]
                if self.strategy == "refresh_after_failure":
                    self.saved_ip = ip
                    self.refresh_flag = False
            else:
                ip = None
        if ip is None:
            if res is not None and res["status"] == "timeout":
                rec.update(outcome="deadline_exceeded", deadline_stage="resolve")
            else:
                rec.update(outcome="dns_error",
                           error_type=res["error"] if res else "no_saved_address")
        else:
            http = self.requester.get(ip, self.port, self.path, deadline_ns)
            rec.update(attempted_ip=ip, attempted_port=self.port,
                       http_attempted=http["http_attempted"],
                       request_sent=http["request_sent"],
                       local_ip=http["local_ip"], local_port=http["local_port"])
            rec.update(classify_http(http, self.route))
        end = self.clock()
        if rec["outcome"] == "ok" and end >= deadline_ns:
            # The protocol requires success BEFORE the action deadline, so an answer
            # read exactly at the deadline is late as well. A complete valid answer
            # read at or after the deadline is not a success; the responder stays recorded.
            rec.update(outcome="deadline_exceeded", deadline_stage="read",
                       detail="complete_response_after_deadline")
        if self.strategy == "refresh_after_failure" and rec["outcome"] != "ok":
            self.refresh_flag = True
        rec.update(end_mono_ns=end, duration_ms=(end - start) / 1e6)
        if res is not None:
            self.resolver_log({
                "type": "resolution", "purpose": purpose, "slot": slot,
                "name": self.target_name, "start_mono_ns": res["start_mono_ns"],
                "end_mono_ns": res["end_mono_ns"],
                "duration_ms": (res["end_mono_ns"] - res["start_mono_ns"]) / 1e6,
                "status": res["status"], "error": res["error"],
                "prior_saved_ip": prior_ip,
                "next_resolved_ip": res["ip"],
                "actual_attempted_ip": rec.get("attempted_ip"),
                "http_attempted": rec.get("http_attempted", False),
            })
        return rec


# --------------------------------------------------------------------------
# Real I/O
# --------------------------------------------------------------------------
class ThreadedResolver:
    """Name resolution with an enforced deadline.

    The blocking resolve function runs in a helper thread.  The caller waits no
    longer than the time left to the deadline.  When the wait expires the
    resolution is abandoned: its later completion is reported through on_late
    and has no effect on the stream.
    """

    def __init__(self, clock, resolve_fn=None, on_late=None):
        self.clock = clock
        self.resolve_fn = resolve_fn or socket.gethostbyname
        self.on_late = on_late or (lambda rec: None)
        self.abandoned = 0
        self.late_completed = 0

    def resolve(self, name, deadline_ns) -> dict:
        start = self.clock()
        lock = threading.Lock()
        done = threading.Event()
        box = {}

        def work():
            try:
                ip, error = self.resolve_fn(name), None
            except OSError as exc:
                ip, error = None, "%s:%s" % (type(exc).__name__, exc.errno)
            end = self.clock()
            with lock:
                box.update(ip=ip, error=error, end=end)
                late = box.get("abandoned", False)
            done.set()
            if late:
                self.late_completed += 1
                self.on_late({"type": "late_completion", "purpose": "abandoned",
                              "name": name, "start_mono_ns": start, "end_mono_ns": end,
                              "duration_ms": (end - start) / 1e6,
                              "status": "late_ok" if error is None else "late_error",
                              "error": error, "next_resolved_ip": ip,
                              "actual_attempted_ip": None, "used": False})

        threading.Thread(target=work, daemon=True).start()
        remaining = deadline_ns - self.clock()
        if remaining > 0:
            done.wait(remaining / 1e9)
        with lock:
            if "end" in box:
                return {"status": "ok" if box["error"] is None else "error",
                        "ip": box["ip"], "error": box["error"],
                        "start_mono_ns": start, "end_mono_ns": box["end"]}
            box["abandoned"] = True
        self.abandoned += 1
        return {"status": "timeout", "ip": None, "error": "deadline",
                "start_mono_ns": start, "end_mono_ns": self.clock()}


class SocketRequester:
    """One GET per call on a new TCP connection, no retry, no reuse.

    Before every blocking operation the time left to the deadline is computed
    again and set as the socket timeout, so connect, send and read together
    cannot outlive the deadline.
    """

    def __init__(self, clock, endpoint_map=None, socket_factory=None):
        self.clock = clock
        self.endpoint_map = endpoint_map or (lambda ip, port: (ip, port))
        self.socket_factory = socket_factory or (
            lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM))

    def _arm(self, sock, deadline_ns):
        remaining = deadline_ns - self.clock()
        if remaining <= 0:
            raise socket.timeout("deadline")
        sock.settimeout(remaining / 1e9)

    def get(self, ip, port, path, deadline_ns) -> dict:
        res = http_result()
        raw = b""
        sock = None
        request = ("GET %s HTTP/1.1\r\nHost: %s:%d\r\nUser-Agent: a1v-client\r\n"
                   "Accept: application/json\r\nConnection: close\r\n\r\n"
                   % (path, ip, port)).encode("ascii")
        try:
            host, real_port = self.endpoint_map(ip, port)
            sock = self.socket_factory()
            self._arm(sock, deadline_ns)
            res["http_attempted"] = True
            sock.connect((host, real_port))
            local = sock.getsockname()
            res.update(local_ip=local[0], local_port=local[1])
            res["stage"] = "send"
            self._arm(sock, deadline_ns)
            sock.sendall(request)
            res["request_sent"] = True
            res["stage"] = "read"
            while True:
                self._arm(sock, deadline_ns)
                chunk = sock.recv(65536)
                if not chunk:
                    break
                raw += chunk
                if parse_http_response(raw)[2] is True:
                    break
        except socket.timeout:
            res["error_kind"] = "timeout"
        except OSError as exc:
            res["error_kind"] = "os_error"
            res["error_type"] = "%s:%s" % (type(exc).__name__, exc.errno)
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
        if res["error_kind"] is None:
            code, body, complete = parse_http_response(raw)
            # Without Content-Length the end of stream completes the body.
            res.update(status_code=code, body=body,
                       complete=bool(complete) or (complete is None and code is not None))
        return res


def real_sleep_until(target_ns, clock=time.monotonic_ns):
    while True:
        remaining = target_ns - clock()
        if remaining <= 0:
            return
        time.sleep(remaining / 1e9)


def clock_pair() -> list:
    a = time.monotonic_ns()
    wall = time.time_ns()
    return [a, wall, time.monotonic_ns()]


class JsonlWriter:
    """Append-only JSONL file that refuses to overwrite and is thread safe."""

    def __init__(self, path):
        self._file = open(path, "x", encoding="utf-8", newline="\n")
        self._lock = threading.Lock()
        self.dropped_after_close = 0

    def write(self, obj):
        with self._lock:
            if self._file is None:
                self.dropped_after_close += 1
                return
            self._file.write(json.dumps(obj, ensure_ascii=False, sort_keys=True) + "\n")
            self._file.flush()

    def close(self):
        with self._lock:
            if self._file is not None:
                self._file.close()
                self._file = None


def _read_json_retry(path):
    for _ in range(50):
        try:
            with open(path, encoding="utf-8") as handle:
                return json.load(handle)
        except (OSError, ValueError):
            time.sleep(0.005)
    raise OSError("cannot read test hook file " + path)


def _test_hook_resolver(path):
    def resolve(name):
        table = _read_json_retry(path)
        if name not in table or table[name] is None:
            raise socket.gaierror(-2, "name not in test hosts file")
        return table[name]
    return resolve


def _test_hook_endpoints(path):
    def endpoint(ip, port):
        table = _read_json_retry(path)
        if ip not in table:
            raise ConnectionRefusedError(111, "address not in test endpoints file")
        return table[ip][0], int(table[ip][1])
    return endpoint


# --------------------------------------------------------------------------
# One run of one stream
# --------------------------------------------------------------------------
def run_client(cfg: dict, *, clock=time.monotonic_ns, sleep_until=None,
               resolve_fn=None, endpoint_map=None) -> int:
    """cfg holds the validated command-line values.  Returns the exit code."""
    if cfg["role"] == "legit" and cfg["strategy"] != "gateway":
        raise ValueError("the legit stream always uses the gateway")
    sleep_until = sleep_until or (lambda target: real_sleep_until(target, clock))
    out = JsonlWriter(cfg["out"])
    res_out = JsonlWriter(cfg["resolver_out"])
    ident = {"run_id": cfg["run_id"], "role": cfg["role"]}

    def log_resolution(rec):
        res_out.write({**ident, **rec})

    start_pair = clock_pair()
    resolver = ThreadedResolver(clock, resolve_fn, on_late=log_resolution)
    requester = SocketRequester(clock, endpoint_map)

    setup, saved_ip, setup_ok = [], None, True
    setup_name = {"cached_ip": cfg["target_name"],
                  "refresh_after_failure": cfg["target_name"],
                  "gateway": cfg["gateway_name"]}.get(cfg["strategy"])
    if setup_name is not None:
        res = resolver.resolve(setup_name, clock() + s_to_ns(cfg["setup_timeout_s"]))
        entry = {"type": "resolution", "purpose": "setup", "slot": None,
                 "name": setup_name, "start_mono_ns": res["start_mono_ns"],
                 "end_mono_ns": res["end_mono_ns"],
                 "duration_ms": (res["end_mono_ns"] - res["start_mono_ns"]) / 1e6,
                 "status": res["status"], "error": res["error"],
                 "prior_saved_ip": None, "next_resolved_ip": res["ip"],
                 "actual_attempted_ip": None, "http_attempted": False}
        setup.append(entry)
        log_resolution(entry)
        saved_ip, setup_ok = res["ip"], res["status"] == "ok"

    t0 = cfg["t0_ns"]
    ready = clock()
    ready_margin = s_to_ns(cfg["ready_margin_s"])
    header = {
        "type": "header", **ident, "strategy": cfg["strategy"],
        "route": "gateway" if cfg["strategy"] == "gateway" else "direct",
        "t0_mono_ns": t0, "phase_s": str(cfg["phase_s"]),
        "phase_ns": s_to_ns(cfg["phase_s"]), "slots": cfg["slots"],
        "interval_ns": s_to_ns(cfg["interval_s"]),
        "deadline_ns": s_to_ns(cfg["deadline_s"]),
        "late_tolerance_ns": s_to_ns(cfg["late_tolerance_s"]),
        "horizon_ns": s_to_ns(cfg["horizon_s"]),
        "target_name": cfg["target_name"], "gateway_name": cfg["gateway_name"],
        "port": cfg["port"], "path": "/resource", "http_retries": 0,
        "connection_reuse": False, "setup_resolutions": setup,
        "setup_ok": setup_ok, "saved_ip_at_start": saved_ip,
        "clock_pair_start": start_pair, "ready_mono_ns": ready,
        "ready_before_t0_ns": t0 - ready, "ready_margin_ns": ready_margin,
        "ready_in_time": t0 - ready >= ready_margin,
        "test_hooks": {"hosts_file": cfg.get("test_hosts_file"),
                       "endpoints_file": cfg.get("test_endpoints_file")},
        "python": platform.python_version(), "platform": platform.platform(),
        "hostname": socket.gethostname(), "pid": os.getpid(),
        "clock": "time.monotonic_ns",
    }
    out.write(header)
    written = 0
    status, code = "complete", 0
    if not setup_ok:
        status, code = "setup_failed", 3
    else:
        stream = Stream(strategy=cfg["strategy"], target_name=cfg["target_name"],
                        port=cfg["port"], path="/resource", clock=clock,
                        resolver=resolver, requester=requester, saved_ip=saved_ip,
                        resolver_log=log_resolution)

        def emit(rec):
            nonlocal written
            out.write({"type": "slot", **ident, **rec})
            written += 1

        run_schedule(clock=clock, sleep_until=sleep_until, perform=stream.perform,
                     emit=emit, t0_ns=t0, phase_ns=header["phase_ns"],
                     n_slots=cfg["slots"], interval_ns=header["interval_ns"],
                     deadline_ns=header["deadline_ns"],
                     late_tol_ns=header["late_tolerance_ns"],
                     horizon_ns=header["horizon_ns"])
    out.write({"type": "footer", **ident, "status": status, "slot_lines": written,
               "clock_pair_end": clock_pair(),
               "abandoned_resolutions": resolver.abandoned,
               "late_completions_logged": resolver.late_completed})
    out.close()
    res_out.close()
    return code


def run_check(args) -> int:
    """State check used by the executor outside the measured workload."""
    clock = time.monotonic_ns
    resolve_fn = _test_hook_resolver(args.test_hosts_file) if args.test_hosts_file else None
    endpoint = _test_hook_endpoints(args.test_endpoints_file) if args.test_endpoints_file else None
    resolver = ThreadedResolver(clock, resolve_fn)
    requester = SocketRequester(clock, endpoint)
    budget = s_to_ns(args.timeout_s)

    def get(ip, route):
        if ip is None:
            return {"outcome": "dns_error", "attempted_ip": None}
        out = classify_http(requester.get(ip, args.port, "/resource", clock() + budget), route)
        out["attempted_ip"] = ip
        return out

    target = resolver.resolve(args.target_name, clock() + budget)
    gateway = resolver.resolve(args.gateway_name, clock() + budget)
    report = {"mono_ns": clock(), "wall_ns": time.time_ns(),
              "resolved": {k: target[k] for k in ("status", "ip", "error")},
              "gateway_resolved": {k: gateway[k] for k in ("status", "ip", "error")},
              "direct": get(target["ip"], "direct"),
              "gateway": get(gateway["ip"], "gateway"), "also": None}
    if args.also_ip:
        report["also"] = get(args.also_ip, "direct")
    print(json.dumps(report, sort_keys=True))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    run = sub.add_parser("run", help="one stream of one run")
    run.add_argument("--role", required=True, choices=("probe", "legit"))
    run.add_argument("--strategy", required=True, choices=STRATEGIES)
    run.add_argument("--t0-ns", required=True, type=int)
    run.add_argument("--phase-s", required=True)
    run.add_argument("--slots", required=True, type=int)
    run.add_argument("--interval-s", required=True)
    run.add_argument("--deadline-s", required=True)
    run.add_argument("--late-tolerance-s", required=True)
    run.add_argument("--horizon-s", required=True)
    run.add_argument("--target-name", required=True)
    run.add_argument("--gateway-name", required=True)
    run.add_argument("--port", required=True, type=int)
    run.add_argument("--run-id", required=True)
    run.add_argument("--out", required=True)
    run.add_argument("--resolver-out", required=True)
    run.add_argument("--setup-timeout-s", required=True)
    run.add_argument("--ready-margin-s", required=True)
    run.add_argument("--test-hosts-file")
    run.add_argument("--test-endpoints-file")
    chk = sub.add_parser("check", help="state check outside the measured workload")
    chk.add_argument("--target-name", required=True)
    chk.add_argument("--gateway-name", required=True)
    chk.add_argument("--port", required=True, type=int)
    chk.add_argument("--timeout-s", required=True)
    chk.add_argument("--also-ip")
    chk.add_argument("--test-hosts-file")
    chk.add_argument("--test-endpoints-file")
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd == "check":
        return run_check(args)
    cfg = {k: getattr(args, k) for k in (
        "role", "strategy", "t0_ns", "phase_s", "slots", "interval_s", "deadline_s",
        "late_tolerance_s", "horizon_s", "target_name", "gateway_name", "port",
        "run_id", "out", "resolver_out", "setup_timeout_s", "ready_margin_s",
        "test_hosts_file", "test_endpoints_file")}
    resolve_fn = _test_hook_resolver(args.test_hosts_file) if args.test_hosts_file else None
    endpoint = _test_hook_endpoints(args.test_endpoints_file) if args.test_endpoints_file else None
    try:
        return run_client(cfg, resolve_fn=resolve_fn, endpoint_map=endpoint)
    except (OSError, ValueError) as exc:
        print("CLIENT STOP: %s: %s" % (type(exc).__name__, exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
