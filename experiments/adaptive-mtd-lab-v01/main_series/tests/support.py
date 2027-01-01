"""Shared helpers of the tests: fake clock, loopback servers, a local stand
that replaces Docker, and a generator of synthetic evidence.  Nothing here is
a measurement."""
from __future__ import annotations

import atexit
import json
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.dont_write_bytecode = True
ARTICLE = Path(__file__).resolve().parents[1]
for sub in ("executor", "analysis", "executor/stand/target"):
    path = str(ARTICLE / sub)
    if path not in sys.path:
        sys.path.insert(0, path)

import a1exec  # noqa: E402
import client  # noqa: E402
import app as target_app  # noqa: E402  (executor/stand/target/app.py)

MS = 1_000_000


class FakeClock:
    """Deterministic clock.  sleep_until jumps to the target plus a planned lateness."""

    def __init__(self, start=0):
        self.now = start
        self.lateness = {}          # target time -> extra nanoseconds
        self.sleeps = []

    def __call__(self):
        return self.now

    def sleep_until(self, target):
        self.sleeps.append(target)
        self.now = max(self.now, target) + self.lateness.get(target, 0)

    def advance(self, ns):
        self.now += ns


_DEAD_SOCKETS = []


def dead_port() -> int:
    """A loopback port with no listener.

    The socket stays bound and never listens.  A connection attempt is refused
    or times out, and the kernel cannot hand the port out as a source port
    (on Linux a closed port in the ephemeral range can connect to itself).
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    _DEAD_SOCKETS.append(sock)
    return sock.getsockname()[1]


@atexit.register
def _close_dead_sockets():
    for sock in _DEAD_SOCKETS:
        sock.close()


def start_server(server) -> threading.Thread:
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
    thread.start()
    return thread


def start_target(instance: str, log_path: Path):
    """The measuring target service of the stand, on 127.0.0.1 and a free port."""
    server = target_app.make_server(instance, "resource-" + instance, str(log_path), "127.0.0.1", 0)
    start_server(server)
    return server


def make_gateway(lookup, log_path: Path, upstream_timeout=1.0):
    """Loopback stand-in for services/gateway/app.py with the same log format.

    lookup() returns (host, port) of the current target or raises OSError.
    """
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            start = time.time()
            try:
                host, port = lookup()
                with urllib.request.urlopen("http://%s:%d/resource" % (host, port), timeout=upstream_timeout) as r:
                    code, data = 200, json.loads(r.read().decode())
            except Exception as exc:        # same breadth as the original gateway
                code, data = 503, {"error": type(exc).__name__}
            event = {"ts": time.time(), "path": self.path, "status": code,
                     "latency_ms": round((time.time() - start) * 1000, 3), "backend": data.get("instance")}
            with open(log_path, "a") as handle:
                handle.write(json.dumps(event) + "\n")
            raw = json.dumps({"gateway": True, "backend": data, "latency_ms": event["latency_ms"]}).encode()
            try:
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
            except OSError:
                pass

        def log_message(self, fmt, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), H)
    start_server(server)
    return server


def write_atomic(path: Path, obj) -> None:
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(obj), encoding="utf-8")
    for _ in range(100):
        try:
            os.replace(tmp, path)
            return
        except PermissionError:
            time.sleep(0.005)
    raise PermissionError(str(path))


class LocalStand:
    """Loopback replacement of DockerStand for tests of the orchestration.

    A, B and the gateway are threads of the test process.  'Disconnecting' an
    instance maps its address to a port without a listener; the alias target
    is a line in a hosts file that the clients re-read at every resolution.
    """
    IPS = dict(a1exec.DockerStand.IPS)
    allow_test_hooks = True

    def __init__(self, root: Path, options: dict, fail_switch=False):
        self.live = root / "live"
        for sub in ("gateway", "target_a", "target_b", "probe", "legit"):
            (self.live / sub).mkdir(parents=True)
        self.options = options
        self.fail_switch = fail_switch
        self.hosts = root / "hosts.json"
        self.endpoints = root / "endpoints.json"
        logs = self.live_logs()
        self.servers = {"A": start_target("A", logs["target_A"]), "B": start_target("B", logs["target_B"])}
        self.dead = dead_port()
        self.connected = {"A": True, "B": True}
        self.alias = "A"
        self.gateway = make_gateway(self._lookup, logs["gateway"])
        self._publish()

    def close(self):
        for server in list(self.servers.values()) + [self.gateway]:
            server.shutdown()
            server.server_close()

    def _port(self, key):
        if key == "gateway":
            return self.gateway.server_address[1]
        return self.servers[key].server_address[1] if self.connected[key] else self.dead

    def _lookup(self):
        if self.alias is None:
            raise socket.gaierror(-2, "no alias")
        return "127.0.0.1", self._port(self.alias)

    def _publish(self):
        write_atomic(self.endpoints, {self.IPS[k]: ["127.0.0.1", self._port(k)] for k in ("A", "B", "gateway")})
        write_atomic(self.hosts, {"target": self.IPS[self.alias] if self.alias else None,
                                  "gateway": self.IPS["gateway"]})

    def describe(self):
        return {"kind": "local-loopback", "gateway_source_ips": ["127.0.0.1"], "ips": self.IPS,
                "target_name": "target", "gateway_name": "gateway", "port": 8080}

    def ip(self, key):
        return self.IPS[key]

    def _command(self, into, verb, key, rc=0):
        start = time.monotonic_ns()
        time.sleep(0.01)
        into.append({"argv": ["local", "network", verb, key], "start_mono_ns": start,
                     "end_mono_ns": time.monotonic_ns(), "start_wall_ns": time.time_ns(), "rc": rc,
                     "timed_out": False, "os_error": None, "stderr": "",
                     "error_tolerated_by_design": rc != 0})

    def _disconnect(self, into, key):
        rc = 0 if self.connected[key] else 1
        self.connected[key] = False
        if self.alias == key:
            self.alias = None
        self._publish()
        self._command(into, "disconnect", key, rc)

    def _connect(self, into, key):
        self.connected[key] = True
        self.alias = key
        self._publish()
        self._command(into, "connect", key)

    def reset_to_a(self, into):
        self._disconnect(into, "B")
        self._disconnect(into, "A")
        self._connect(into, "A")

    def switch_to_b(self, into):
        if self.fail_switch:
            record = {"argv": ["local", "network", "disconnect", "A"], "rc": 1}
            raise a1exec.CommandError("command failed (injected)", record)
        self._disconnect(into, "A")
        self._disconnect(into, "B")
        self._connect(into, "B")

    def check_state(self, role, also_ip=None):
        argv = [sys.executable, "-B", str(ARTICLE / "executor" / "client.py"), "check",
                "--target-name", "target", "--gateway-name", "gateway", "--port", "8080",
                "--timeout-s", self.options["state_check_timeout_s"], *self.extra_client_args()]
        if also_ip:
            argv += ["--also-ip", also_ip]
        done = subprocess.run(argv, capture_output=True, text=True, timeout=30)
        return json.loads(done.stdout)

    def topology(self):
        summary = {"local_" + k: self.IPS[k] for k in ("gateway", "probe", "legit")}
        summary.update({"local_" + k: self.IPS[k] for k in ("A", "B") if self.connected[k]})
        return {"local": summary}, summary

    def expected_topology(self, instance):
        expected = {"local_" + k: self.IPS[k] for k in ("gateway", "probe", "legit")}
        expected["local_" + instance] = self.IPS[instance]
        return expected

    def client_dirs(self, role, kind, run_id):
        path = self.live / role / kind / run_id
        return path, path.as_posix()

    def start_client(self, role, args, stdout, stderr):
        argv = [sys.executable, "-B", str(ARTICLE / "executor" / "client.py"), "run", *args]
        return argv, subprocess.Popen(argv, stdout=stdout, stderr=stderr)

    def extra_client_args(self):
        return ["--test-hosts-file", str(self.hosts), "--test-endpoints-file", str(self.endpoints)]

    def live_logs(self):
        return {"gateway": self.live / "gateway" / "gateway.jsonl",
                "target_A": self.live / "target_a" / "target_A.jsonl",
                "target_B": self.live / "target_b" / "target_B.jsonl"}


SHORT_TIMING = {   # test-only timing; the protocol numbers are never replaced in a main or rehearsal series
    "slots": 30, "post_slots": 20, "horizon_ns": 3000 * MS, "intervention_ns": 1000 * MS,
    "interval_ns": 100 * MS, "deadline_ns": 160 * MS, "late_tolerance_ns": 50 * MS,
    "cooldown_ns": 100 * MS, "max_clock_uncertainty_ns": 5 * MS,
    "horizon_s": "3.0", "interval_s": "0.1", "deadline_s": "0.16", "late_tolerance_s": "0.05",
}
SHORT_OPTIONS = dict(a1exec.DEFAULT_OPTIONS, start_margin_s="2.5", settle_s="0.6",
                     health_timeout_s="15", state_check_timeout_s="1")


# --------------------------------------------------------------------------
# Synthetic evidence with a known answer
# --------------------------------------------------------------------------
WALL_OFFSET = 1_700_000_000 * 1_000_000_000
PROBE_IP, GATEWAY_IP = "172.28.100.20", "172.28.100.10"


def synth_stream(run_dir, role, strategy, run_id, t0, phase_s, timing, bad, instance_of, port_base):
    """Write one client log; return (target records, gateway records).

    bad: slot -> outcome for not-served slots; instance_of(slot) -> 'A' or 'B'.
    """
    phase_ns = a1exec.to_ns(phase_s)
    route = "gateway" if strategy == "gateway" else "direct"
    ident = {"run_id": run_id, "role": role}
    header = {"type": "header", **ident, "strategy": strategy, "route": route, "t0_mono_ns": t0,
              "phase_ns": phase_ns, "slots": timing["slots"], "interval_ns": timing["interval_ns"],
              "deadline_ns": timing["deadline_ns"], "late_tolerance_ns": timing["late_tolerance_ns"],
              "horizon_ns": timing["horizon_ns"], "http_retries": 0, "connection_reuse": False,
              "test_hooks": {"hosts_file": None, "endpoints_file": None}, "ready_in_time": True,
              "ready_margin_ns": 500 * MS, "ready_before_t0_ns": 3000 * MS, "setup_resolutions": [],
              "clock_pair_start": [t0 - 3000 * MS, t0 - 3000 * MS + WALL_OFFSET, t0 - 3000 * MS]}
    rows, target, gateway = [header], [], []
    prev_end = None
    for k in range(timing["slots"]):
        scheduled = t0 + phase_ns + k * timing["interval_ns"]
        rec = client.blank_record()
        rec.update(type="slot", **ident, slot=k, scheduled_mono_ns=scheduled,
                   scheduled_offset_ns=scheduled - t0, deadline_mono_ns=scheduled + timing["deadline_ns"],
                   decided_mono_ns=scheduled + 100_000, lateness_ns=100_000)
        outcome = bad.get(k, "ok")
        if prev_end is not None and prev_end > scheduled:
            outcome = "skipped_busy"
        if outcome in ("skipped_busy", "skipped_late"):
            rec.update(outcome=outcome)
            rows.append(rec)
            continue
        start = scheduled + 1 * MS
        end = scheduled + timing["deadline_ns"] if outcome == "deadline_exceeded" else start + 3 * MS
        inst = instance_of(k)
        rec.update(admitted=True, start_mono_ns=start, end_mono_ns=end, duration_ms=(end - start) / 1e6,
                   outcome=outcome, attempted_ip="172.28.100.11", attempted_port=8080,
                   http_attempted=True, request_sent=outcome != "connect_error")
        if outcome == "ok":
            rec.update(responder_instance=inst, local_ip=PROBE_IP, local_port=port_base + k, http_status=200)
            if route == "direct":
                target.append({"t_recv_mono_ns": start + MS, "t_done_mono_ns": start + 2 * MS, "instance": inst,
                               "client_ip": PROBE_IP, "client_port": port_base + k, "path": "/resource",
                               "status": 200, "write_error": None})
            else:
                target.append({"t_recv_mono_ns": start + MS, "t_done_mono_ns": start + 2 * MS, "instance": inst,
                               "client_ip": GATEWAY_IP, "client_port": 40000 + port_base % 1000 + k,
                               "path": "/resource", "status": 200, "write_error": None})
                gateway.append({"ts": (start + 2 * MS + WALL_OFFSET) / 1e9, "path": "/resource", "status": 200,
                                "latency_ms": 1.0, "backend": inst})
        rows.append(rec)
        prev_end = end
    end_mono = t0 + timing["horizon_ns"] + timing["deadline_ns"]
    rows.append({"type": "footer", **ident, "status": "complete", "slot_lines": timing["slots"],
                 "clock_pair_end": [end_mono, end_mono + WALL_OFFSET, end_mono]})
    with open(run_dir / ("%s.jsonl" % role), "w", encoding="utf-8", newline="\n") as handle:
        for row in rows:
            handle.write(json.dumps(row, sort_keys=True) + "\n")
    resolutions = []
    if strategy == "refresh_after_failure" and bad:
        slot = max(bad) + 1
        when = t0 + phase_ns + slot * timing["interval_ns"]
        resolutions.append({"type": "resolution", **ident, "purpose": "refresh_after_failure", "slot": slot,
                            "name": "target", "start_mono_ns": when, "end_mono_ns": when + MS,
                            "duration_ms": 1.0, "status": "ok", "error": None,
                            "prior_saved_ip": "172.28.100.11", "next_resolved_ip": "172.28.100.12",
                            "actual_attempted_ip": "172.28.100.12", "http_attempted": True})
    with open(run_dir / ("%s_resolver.jsonl" % role), "w", encoding="utf-8", newline="\n") as handle:
        for row in resolutions:
            handle.write(json.dumps(row, sort_keys=True) + "\n")
    return target, gateway


def default_fails(strategy, mode, block):
    """Number of not-served probe slots at the start of the window (known answer)."""
    table = {("cached_ip", "switch"): [40, 40, 40], ("cached_ip", "static"): [0, 0, 0],
             ("refresh_after_failure", "switch"): [1, 2, 3], ("refresh_after_failure", "static"): [0, 1, 0],
             ("resolve_each_request", "switch"): [1, 1, 1], ("resolve_each_request", "static"): [0, 0, 0],
             ("gateway", "switch"): [2, 2, 2], ("gateway", "static"): [0, 0, 0]}
    return table[(strategy, mode)][(block - 1) % 3]


def synth_series(root: Path, *, blocks=3, fails=default_fails, bad_outcome="connect_error",
                 stop_after=None) -> Path:
    """Write a synthetic series with protocol timing.  stop_after: number of runs
    executed before an injected technical failure."""
    frozen = a1exec.load_frozen()
    timing, protocol = frozen["timing"], frozen["protocol"]
    series_dir = root / "selftest"
    (series_dir / "runs").mkdir(parents=True)
    (series_dir / "protocol.json").write_bytes(frozen["protocol_raw"])
    assignments = []
    for block in range(1, blocks + 1):
        for strategy in protocol["strategies"]:
            for mode in protocol["infrastructure_conditions"]:
                assignments.append({
                    "run_order": len(assignments) + 1, "block": block,
                    "run_id": "synth-b%03d-%s-%s" % (block, strategy, mode), "strategy": strategy,
                    "mode": mode, "probe_phase_s": 0.123456, "legitimate_phase_s": 0.25})
    (series_dir / "plan.json").write_text(json.dumps(assignments, indent=2) + "\n", encoding="utf-8")
    stand = {"kind": "synthetic", "gateway_source_ips": [GATEWAY_IP]}
    a1exec.write_json(series_dir / "series.json", {
        "kind": "selftest", "protocol_id": protocol["protocol_id"], "timing": timing, "stand": stand,
        "planned_runs": len(assignments), "options": {}})
    rows = []
    first_window_slot = timing["intervention_ns"] // timing["interval_ns"]
    for index, a in enumerate(assignments):
        row = dict(a, status="not_started", reason=None, t0_mono_ns=None, files={})
        rows.append(row)
        if stop_after is not None and index >= stop_after:
            if index == stop_after:
                row.update(status="technical_failure", reason="injected")
            continue
        run_dir = series_dir / "runs" / a["run_id"]
        run_dir.mkdir()
        t0 = 1_000_000 * MS + index * 40_000 * MS
        count = fails(a["strategy"], a["mode"], a["block"])
        bad = {first_window_slot + i: bad_outcome for i in range(count)}
        switched = a["mode"] == "switch"
        instance_of = (lambda k: "B" if switched and k >= first_window_slot else "A")
        t_probe, g_probe = synth_stream(run_dir, "probe", a["strategy"], a["run_id"], t0,
                                        a["probe_phase_s"], timing, bad, instance_of, 50000)
        t_legit, g_legit = synth_stream(run_dir, "legit", "gateway", a["run_id"], t0,
                                        a["legitimate_phase_s"], timing, {}, instance_of, 51000)
        target = sorted(t_probe + t_legit, key=lambda r: r["t_recv_mono_ns"])
        for inst in ("A", "B"):
            with open(run_dir / ("target_%s.slice.jsonl" % inst), "w", encoding="utf-8", newline="\n") as handle:
                for rec in target:
                    if rec["instance"] == inst:
                        handle.write(json.dumps(rec) + "\n")
        with open(run_dir / "gateway.slice.jsonl", "w", encoding="utf-8", newline="\n") as handle:
            for rec in sorted(g_probe + g_legit, key=lambda r: r["ts"]):
                handle.write(json.dumps(rec) + "\n")
        requested = t0 + timing["intervention_ns"]
        commands = []
        if switched:
            for i, rc in enumerate((0, 1, 0)):
                commands.append({"argv": ["synthetic", str(i)], "start_mono_ns": requested + MS + i * 50 * MS,
                                 "end_mono_ns": requested + MS + (i + 1) * 50 * MS, "rc": rc})
        a1exec.write_json(run_dir / "run.json", {
            "run_id": a["run_id"], "kind": "selftest", "assignment": a, "status": "executed",
            "reason": None, "timing": timing, "stand": stand, "t0_mono_ns": t0,
            "intervention": {"mode": a["mode"], "requested_mono_ns": requested, "commands": commands,
                             "network_changed": switched, "actual_start_mono_ns": requested + MS,
                             "actual_end_mono_ns": requested + (151 * MS if switched else MS)}})
        row.update(status="executed", t0_mono_ns=t0)
    a1exec.write_json(series_dir / "manifest.json", {
        "kind": "selftest", "planned": len(rows), "assignments": rows,
        "counts": {s: sum(r["status"] == s for r in rows)
                   for s in ("executed", "technical_failure", "not_started")}})
    a1exec.write_sums(series_dir)
    return series_dir
