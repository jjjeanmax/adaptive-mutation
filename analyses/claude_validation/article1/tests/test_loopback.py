"""Real sockets on 127.0.0.1: requester, resolver deadline, whole client runs, clock probe.

The checks do not depend on whether a closed port refuses at once (Linux) or
only times out (Windows)."""
import json
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path

from support import MS, client, dead_port, make_gateway, start_target
import clockprobe

A, B, GW = "172.28.100.11", "172.28.100.12", "172.28.100.10"
NOT_SERVED_BY_CLOSED_PORT = ("connect_error", "deadline_exceeded")


def read_log(path, expected, wait_s=2.0):
    """The target service writes its log line after the response; wait for it."""
    stop = time.monotonic() + wait_s
    while True:
        lines = [json.loads(l) for l in path.read_text().splitlines()] if path.exists() else []
        if len(lines) >= expected or time.monotonic() > stop:
            return lines
        time.sleep(0.01)


def raw_server(reply, hold_s=0.0):
    """Accept connections; send `reply` (may be None) and optionally keep the socket open."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    listener.settimeout(0.05)
    stop = threading.Event()

    def loop():
        held = []
        while not stop.is_set():
            try:
                conn, _ = listener.accept()
            except OSError:
                continue
            conn.settimeout(0.2)
            try:
                conn.recv(4096)
                if reply:
                    conn.sendall(reply)
            except OSError:
                pass
            if hold_s:
                held.append((time.monotonic() + hold_s, conn))
            else:
                conn.close()
            held = [(t, c) for t, c in held if time.monotonic() < t or c.close()]
        for _, conn in held:
            conn.close()
        listener.close()
    threading.Thread(target=loop, daemon=True).start()
    return listener.getsockname()[1], stop


class RequesterTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.log = Path(self.tmp.name) / "target_A.jsonl"
        self.server = start_target("A", self.log)
        self.port = self.server.server_address[1]
        self.requester = client.SocketRequester(time.monotonic_ns)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.tmp.cleanup()

    def get(self, port, path="/resource", budget_ms=500, requester=None):
        start = time.monotonic_ns()
        res = (requester or self.requester).get("127.0.0.1", port, path, start + budget_ms * MS)
        return res, client.classify_http(res, "direct"), (time.monotonic_ns() - start) / 1e6

    def test_success_and_receiver_log(self):
        res, cls, _ = self.get(self.port)
        self.assertEqual((cls["outcome"], cls["responder_instance"]), ("ok", "A"))
        self.assertTrue(res["http_attempted"] and res["request_sent"])
        lines = read_log(self.log, 1)
        self.assertEqual(len(lines), 1)                         # one request, one receiver record
        self.assertEqual((lines[0]["client_port"], lines[0]["path"], lines[0]["status"]),
                         (res["local_port"], "/resource", 200))
        self.assertEqual(lines[0]["instance"], "A")

    def test_target_service_answers_like_the_original(self):
        res, _, _ = self.get(self.port)
        self.assertEqual(sorted(json.loads(res["body"])), ["instance", "marker", "ts"])
        res, cls, _ = self.get(self.port, "/health")
        self.assertEqual(json.loads(res["body"]), {"ok": True, "instance": "A"})
        res, cls, _ = self.get(self.port, "/other")
        self.assertEqual((cls["outcome"], cls["http_status"]), ("http_status", 404))
        self.assertEqual(json.loads(res["body"]), {"error": "not found", "instance": "A"})

    def test_closed_port_is_a_failed_attempt_on_any_platform(self):
        res, cls, elapsed = self.get(dead_port(), budget_ms=300)
        self.assertIn(cls["outcome"], NOT_SERVED_BY_CLOSED_PORT)
        self.assertTrue(res["http_attempted"])
        self.assertFalse(res["request_sent"])
        self.assertLess(elapsed, 300 + 250)

    def test_read_deadline_is_enforced(self):
        port, stop = raw_server(None, hold_s=3.0)               # accepts, never answers
        try:
            res, cls, elapsed = self.get(port, budget_ms=300)
        finally:
            stop.set()
        self.assertEqual((cls["outcome"], cls["deadline_stage"]), ("deadline_exceeded", "read"))
        self.assertTrue(res["request_sent"])
        self.assertLess(elapsed, 300 + 250)

    def test_partial_body_then_stall_hits_the_deadline(self):
        port, stop = raw_server(b"HTTP/1.0 200 OK\r\nContent-Length: 50\r\n\r\n{\"inst", hold_s=3.0)
        try:
            _, cls, elapsed = self.get(port, budget_ms=300)
        finally:
            stop.set()
        self.assertEqual((cls["outcome"], cls["deadline_stage"]), ("deadline_exceeded", "read"))
        self.assertLess(elapsed, 300 + 250)

    def test_invalid_payloads(self):
        cases = {
            b"HTTP/1.0 200 OK\r\nContent-Length: 50\r\n\r\n{\"inst": "incomplete_body",
            b"HTTP/1.0 200 OK\r\nContent-Length: 6\r\n\r\n<html>": "unparseable_json",
            b"HTTP/1.0 200 OK\r\n\r\n{\"instance\": \"A\", \"marker\": \"other\"}": "unexpected_marker",
            b"nonsense\r\n\r\n": "no_status_line",
        }
        for reply, detail in cases.items():
            port, stop = raw_server(reply)
            try:
                _, cls, _ = self.get(port)
            finally:
                stop.set()
            self.assertEqual((cls["outcome"], cls["detail"]), ("invalid_payload", detail), reply)

    def test_connect_and_send_deadline_stages(self):
        class Slow:
            def __init__(self, fail_at):
                self.fail_at = fail_at

            def settimeout(self, value):
                assert value > 0

            def connect(self, addr):
                if self.fail_at == "connect":
                    raise socket.timeout("timed out")

            def getsockname(self):
                return ("127.0.0.1", 1)

            def sendall(self, data):
                raise socket.timeout("timed out")

            def close(self):
                pass
        for stage in ("connect", "send"):
            requester = client.SocketRequester(time.monotonic_ns, socket_factory=lambda s=stage: Slow(s))
            res, cls, _ = self.get(1, requester=requester)
            self.assertEqual((cls["outcome"], cls["deadline_stage"]), ("deadline_exceeded", stage))
            self.assertFalse(res["request_sent"])

    def test_exhausted_deadline_makes_no_connection(self):
        res = self.requester.get("127.0.0.1", self.port, "/resource", time.monotonic_ns() - 1)
        self.assertEqual((res["error_kind"], res["stage"], res["http_attempted"]), ("timeout", "connect", False))
        self.assertFalse(self.log.exists())


class ResolverTest(unittest.TestCase):
    def test_deadline_abandons_resolution_and_logs_late_completion(self):
        late = []

        def slow(name):
            time.sleep(0.4)
            return "10.0.0.9"
        resolver = client.ThreadedResolver(time.monotonic_ns, slow, on_late=late.append)
        start = time.monotonic_ns()
        res = resolver.resolve("target", start + 100 * MS)
        waited = (time.monotonic_ns() - start) / 1e6
        self.assertEqual((res["status"], res["ip"]), ("timeout", None))
        self.assertLess(waited, 300)
        time.sleep(0.6)
        self.assertEqual(len(late), 1)
        self.assertEqual((late[0]["type"], late[0]["status"], late[0]["used"]), ("late_completion", "late_ok", False))
        self.assertEqual(late[0]["next_resolved_ip"], "10.0.0.9")
        self.assertEqual((resolver.abandoned, resolver.late_completed), (1, 1))

    def test_error_and_success(self):
        def fail(name):
            raise socket.gaierror(-2, "Name does not resolve")
        resolver = client.ThreadedResolver(time.monotonic_ns, fail)
        res = resolver.resolve("target", time.monotonic_ns() + 500 * MS)
        self.assertEqual((res["status"], res["error"]), ("error", "gaierror:-2"))
        resolver = client.ThreadedResolver(time.monotonic_ns, lambda name: "10.0.0.1")
        self.assertEqual(resolver.resolve("x", time.monotonic_ns() + 500 * MS)["ip"], "10.0.0.1")


class ClientRunTest(unittest.TestCase):
    """Whole client runs with a 'switch': A's address starts pointing at a closed
    port and the name target starts resolving to B.  Shortened horizon and step."""
    SLOTS, INTERVAL, DEADLINE, SWITCH_S = 16, "0.1", "0.16", 0.65

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.logs = {k: root / ("target_%s.jsonl" % k) for k in "AB"}
        self.gw_log = root / "gateway.jsonl"
        self.servers = {k: start_target(k, self.logs[k]) for k in "AB"}
        self.lock = threading.Lock()
        self.endpoints = {A: self.servers["A"].server_address[1], B: self.servers["B"].server_address[1]}
        self.hosts = {"target": A, "gateway": GW}
        self.gateway = make_gateway(lambda: ("127.0.0.1", self.endpoint(self.resolve("target"), 0)[1]), self.gw_log)
        self.endpoints[GW] = self.gateway.server_address[1]
        self.root = root

    def tearDown(self):
        for server in list(self.servers.values()) + [self.gateway]:
            server.shutdown()
            server.server_close()
        self.tmp.cleanup()

    def resolve(self, name):
        with self.lock:
            return self.hosts[name]

    def endpoint(self, ip, port):
        with self.lock:
            return "127.0.0.1", self.endpoints[ip]

    def switch(self):
        with self.lock:
            self.endpoints[A] = dead_port()
            self.hosts["target"] = B

    def run_stream(self, role, strategy):
        t0 = time.monotonic_ns() + 300 * MS
        cfg = {"role": role, "strategy": strategy, "t0_ns": t0, "phase_s": "0.03", "slots": self.SLOTS,
               "interval_s": self.INTERVAL, "deadline_s": self.DEADLINE, "late_tolerance_s": "0.05",
               "horizon_s": "1.7", "target_name": "target", "gateway_name": "gateway", "port": 8080,
               "run_id": "loop-%s-%s" % (role, strategy), "out": str(self.root / (strategy + role + ".jsonl")),
               "resolver_out": str(self.root / (strategy + role + "_res.jsonl")),
               "setup_timeout_s": "2.0", "ready_margin_s": "0.1"}
        timer = threading.Timer(0.3 + self.SWITCH_S, self.switch)
        timer.start()
        code = client.run_client(cfg, resolve_fn=self.resolve, endpoint_map=self.endpoint)
        timer.join()
        rows = [json.loads(l) for l in Path(cfg["out"]).read_text().splitlines()]
        res = [json.loads(l) for l in Path(cfg["resolver_out"]).read_text().splitlines()]
        self.assertEqual(code, 0)
        self.assertEqual((rows[0]["type"], rows[-1]["type"]), ("header", "footer"))
        slots = rows[1:-1]
        self.assertEqual(len(slots), self.SLOTS)                 # exactly one line per planned slot
        self.assertTrue(all(s["scheduled_mono_ns"] == t0 + 30 * MS + k * 100 * MS for k, s in enumerate(slots)))
        self.assertTrue(all(s["outcome"] in client.OUTCOMES for s in slots))
        for s in slots:
            if not s["admitted"]:
                self.assertFalse(s["http_attempted"] or s["request_sent"])
            if s["outcome"] == "ok":
                self.assertLessEqual(s["end_mono_ns"], s["deadline_mono_ns"])
        self.assertIn("ok", [s["outcome"] for s in slots[:5]])   # A answered before the switch
        self.assertTrue(all(s["responder_instance"] == "A" for s in slots[:5] if s["outcome"] == "ok"))
        return rows[0], slots, res

    def receiver_records(self):
        time.sleep(0.3)             # the service writes its line after the response has been sent
        return [json.loads(l) for k in "AB" if self.logs[k].exists() for l in self.logs[k].read_text().splitlines()]

    def test_cached_ip(self):
        header, slots, res = self.run_stream("probe", "cached_ip")
        after = slots[9:]
        self.assertTrue(all(s["outcome"] != "ok" for s in after))
        admitted = [s for s in after if s["admitted"]]
        self.assertTrue(admitted)
        self.assertTrue(all(s["outcome"] in NOT_SERVED_BY_CLOSED_PORT and s["attempted_ip"] == A for s in admitted))
        self.assertEqual([r["purpose"] for r in res], ["setup"])   # never resolved again
        # No fictitious HTTP events: the receivers saw exactly the successful requests.
        self.assertEqual(len(self.receiver_records()), sum(s["outcome"] == "ok" for s in slots))
        self.assertFalse(self.logs["B"].exists())

    def test_refresh_after_failure(self):
        header, slots, res = self.run_stream("probe", "refresh_after_failure")
        from_b = [s for s in slots if s["outcome"] == "ok" and s["responder_instance"] == "B"]
        self.assertTrue(from_b)
        refresh = [r for r in res if r["purpose"] == "refresh_after_failure"]
        self.assertGreaterEqual(len(refresh), 1)
        self.assertEqual((refresh[0]["prior_saved_ip"], refresh[0]["next_resolved_ip"]), (A, B))
        first_b = from_b[0]["slot"]
        failed = [s for s in slots[:first_b] if s["admitted"] and s["outcome"] != "ok"]
        self.assertTrue(failed)                                   # the crossing failure is kept, not dropped
        self.assertTrue(all(s["attempted_ip"] == A and not s["resolved_this_action"] for s in failed[:1]))
        self.assertEqual(len(self.receiver_records()), sum(s["outcome"] == "ok" for s in slots))

    def test_resolve_each_request(self):
        header, slots, res = self.run_stream("probe", "resolve_each_request")
        admitted = [s for s in slots if s["admitted"]]
        self.assertTrue(all(s["resolved_this_action"] for s in admitted))
        self.assertEqual(len([r for r in res if r["purpose"] == "each_request"]), len(admitted))
        self.assertEqual(header["setup_resolutions"], [])
        self.assertTrue(any(s["responder_instance"] == "B" for s in slots[9:] if s["outcome"] == "ok"))
        self.assertTrue(all(s["attempted_ip"] == B for s in slots[9:] if s["outcome"] == "ok"))

    def test_legit_through_gateway(self):
        header, slots, res = self.run_stream("legit", "gateway")
        self.assertEqual(header["route"], "gateway")
        self.assertTrue(all(s["attempted_ip"] == GW for s in slots if s["admitted"]))
        self.assertTrue(any(s["responder_instance"] == "B" for s in slots[9:] if s["outcome"] == "ok"))
        self.assertEqual([r["purpose"] for r in res], ["setup"])
        time.sleep(1.2)                                           # let the gateway finish abandoned requests
        gateway = [json.loads(l) for l in self.gw_log.read_text().splitlines()]
        self.assertEqual(len(gateway), sum(bool(s["request_sent"]) for s in slots))
        self.assertGreaterEqual(sum(g["status"] == 200 for g in gateway), sum(s["outcome"] == "ok" for s in slots))


class ClockProbeTest(unittest.TestCase):
    def test_loopback_exchange_passes(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        thread = threading.Thread(target=clockprobe.serve, args=("127.0.0.1", port, 3.0, sock), daemon=True)
        thread.start()
        samples = clockprobe.measure("127.0.0.1", port, 30)
        result = clockprobe.evaluate(samples, 5 * MS)
        self.assertEqual((result["exchanges"], result["answered"]), (30, 30))
        self.assertEqual(result["verdict"], "pass", result)

    def test_evaluate_rules(self):
        def sample(half, offset):
            return {"ok": True, "half_rtt_ns": half, "offset_ns": offset}
        self.assertEqual(clockprobe.evaluate([sample(100_000, 50_000), sample(900_000, 9 * MS)], 5 * MS)["verdict"], "pass")
        too_wide = clockprobe.evaluate([sample(6 * MS, 0)], 5 * MS)
        self.assertEqual((too_wide["verdict"], too_wide["uncertainty_ns"]), ("fail", 6 * MS))
        other_clock = clockprobe.evaluate([sample(100_000, 3 * MS)], 5 * MS)
        self.assertEqual(other_clock["verdict"], "fail")
        self.assertIn("not one clock", other_clock["reason"])
        self.assertEqual(clockprobe.evaluate([{"ok": False}], 5 * MS)["verdict"], "fail")
        self.assertEqual(clockprobe.evaluate([sample(100_000, -1_100_000)], 5 * MS)["verdict"], "pass")
        self.assertEqual(clockprobe.evaluate([sample(100_000, -1_100_001)], 5 * MS)["verdict"], "fail")


if __name__ == "__main__":
    unittest.main()
