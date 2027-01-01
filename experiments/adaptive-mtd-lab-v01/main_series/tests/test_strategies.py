"""Address strategies and outcome classes with fake resolution and fake requests."""
import json
import unittest

from support import FakeClock, MS, client

A, B, GW = "172.28.100.11", "172.28.100.12", "172.28.100.10"


def body(instance="A", marker=None, gateway=False):
    inner = {"instance": instance, "marker": marker or "resource-" + instance, "ts": 1.0}
    return json.dumps({"gateway": True, "backend": inner, "latency_ms": 1} if gateway else inner).encode()


def ok(instance="A", gateway=False):
    return client.http_result(http_attempted=True, request_sent=True, stage="read", status_code=200,
                              body=body(instance, gateway=gateway), complete=True,
                              local_ip="172.28.100.20", local_port=40001)


def refused():
    return client.http_result(http_attempted=True, error_kind="os_error",
                              error_type="ConnectionRefusedError:111", stage="connect")


def timeout(stage):
    return client.http_result(http_attempted=True, request_sent=stage == "read", error_kind="timeout", stage=stage)


class Fakes:
    def __init__(self, strategy, http, resolutions=(), saved=A, step=5 * MS):
        self.clock = FakeClock(1000 * MS)
        self.http, self.resolutions = list(http), list(resolutions)
        self.requests, self.resolve_calls, self.log, self.step = [], 0, [], step
        self.stream = client.Stream(strategy=strategy, target_name="target", port=8080, path="/resource",
                                    clock=self.clock, resolver=self, requester=self, saved_ip=saved,
                                    resolver_log=self.log.append)

    def resolve(self, name, deadline_ns):
        self.resolve_calls += 1
        start = self.clock()
        self.clock.advance(MS)
        status, ip = self.resolutions.pop(0)
        return {"status": status, "ip": ip, "error": None if status == "ok" else "gaierror:-2",
                "start_mono_ns": start, "end_mono_ns": self.clock()}

    def get(self, ip, port, path, deadline_ns):
        self.requests.append(ip)
        self.clock.advance(self.step)
        return self.http.pop(0)

    def act(self, slot):
        scheduled = self.clock()
        return self.stream.perform(slot, scheduled, scheduled + 800 * MS)


class StrategyTest(unittest.TestCase):
    def test_cached_ip_never_resolves_again(self):
        f = Fakes("cached_ip", [ok(), refused(), refused(), timeout("connect")])
        outcomes = [f.act(k)["outcome"] for k in range(4)]
        self.assertEqual(outcomes, ["ok", "connect_error", "connect_error", "deadline_exceeded"])
        self.assertEqual(f.resolve_calls, 0)
        self.assertEqual(f.requests, [A] * 4)
        self.assertEqual(f.log, [])

    def test_refresh_after_failure_resolves_once_at_next_action(self):
        f = Fakes("refresh_after_failure", [ok(), refused(), ok("B"), ok("B")], [("ok", B)])
        first, failed, recovered, later = [f.act(k) for k in range(4)]
        self.assertEqual(failed["outcome"], "connect_error")
        self.assertEqual(failed["attempted_ip"], A)
        self.assertFalse(failed["resolved_this_action"])          # no resolution and no retry in the failed action
        self.assertEqual(len(f.requests), 4)                       # one HTTP attempt per admitted action
        self.assertTrue(recovered["resolved_this_action"])
        self.assertEqual((recovered["attempted_ip"], recovered["responder_instance"]), (B, "B"))
        self.assertFalse(later["resolved_this_action"])
        self.assertEqual(f.resolve_calls, 1)
        line = f.log[0]
        self.assertEqual((line["prior_saved_ip"], line["next_resolved_ip"], line["actual_attempted_ip"]), (A, B, B))
        self.assertEqual(line["purpose"], "refresh_after_failure")

    def test_refresh_failed_resolution_keeps_flag_and_sends_no_http(self):
        f = Fakes("refresh_after_failure", [refused(), ok("B")], [("error", None), ("timeout", None), ("ok", B)])
        f.act(0)
        dns = f.act(1)
        self.assertEqual(dns["outcome"], "dns_error")
        self.assertFalse(dns["http_attempted"])
        self.assertIsNone(dns["attempted_ip"])
        late = f.act(2)
        self.assertEqual((late["outcome"], late["deadline_stage"]), ("deadline_exceeded", "resolve"))
        self.assertFalse(late["http_attempted"])
        good = f.act(3)
        self.assertEqual(good["outcome"], "ok")
        self.assertEqual(f.resolve_calls, 3)                       # the flag stayed set through both failures
        self.assertEqual(len(f.requests), 2)
        self.assertEqual([l["actual_attempted_ip"] for l in f.log], [None, None, B])
        self.assertEqual([l["next_resolved_ip"] for l in f.log], [None, None, B])

    def test_refresh_flag_is_set_again_when_http_fails_after_resolution(self):
        f = Fakes("refresh_after_failure", [refused(), refused(), ok("B")], [("ok", B), ("ok", B)])
        [f.act(k) for k in range(3)]
        self.assertEqual(f.resolve_calls, 2)

    def test_resolve_each_request(self):
        f = Fakes("resolve_each_request", [ok(), ok("B")], [("ok", A), ("ok", B), ("error", None)], saved=None)
        first, second, third = [f.act(k) for k in range(3)]
        self.assertEqual(f.requests, [A, B])
        self.assertEqual(third["outcome"], "dns_error")
        self.assertFalse(third["http_attempted"])
        self.assertEqual(f.resolve_calls, 3)
        self.assertTrue(all(r["resolved_this_action"] for r in (first, second, third)))

    def test_gateway_uses_saved_address_and_envelope(self):
        f = Fakes("gateway", [ok("A", gateway=True), ok("B", gateway=True), ok("A")], saved=GW)
        first, second, direct_shape = [f.act(k) for k in range(3)]
        self.assertEqual((first["responder_instance"], second["responder_instance"]), ("A", "B"))
        self.assertEqual(f.requests, [GW] * 3)
        self.assertEqual(f.resolve_calls, 0)
        self.assertEqual((direct_shape["outcome"], direct_shape["detail"]), ("invalid_payload", "not_gateway_envelope"))

    def test_complete_answer_after_deadline_is_not_success_but_responder_is_kept(self):
        f = Fakes("cached_ip", [ok("A")], step=900 * MS)
        rec = f.act(0)
        self.assertEqual((rec["outcome"], rec["deadline_stage"]), ("deadline_exceeded", "read"))
        self.assertEqual(rec["responder_instance"], "A")

    def test_answer_read_exactly_at_the_deadline_is_late(self):
        # Protocol: success "before the action deadline"; equality is a late answer.
        f = Fakes("cached_ip", [ok("A")], step=800 * MS)
        rec = f.act(0)
        self.assertEqual(rec["end_mono_ns"] - rec["start_mono_ns"], 800 * MS)
        self.assertEqual((rec["outcome"], rec["deadline_stage"], rec["detail"]),
                         ("deadline_exceeded", "read", "complete_response_after_deadline"))
        self.assertEqual(rec["responder_instance"], "A")

    def test_answer_read_one_nanosecond_before_the_deadline_is_success(self):
        f = Fakes("cached_ip", [ok("A")], step=800 * MS - 1)
        rec = f.act(0)
        self.assertEqual(rec["outcome"], "ok")


class ClassificationTest(unittest.TestCase):
    def classify(self, route="direct", **kw):
        base = dict(http_attempted=True, request_sent=True, stage="read", status_code=200, complete=True)
        base.update(kw)
        return client.classify_http(client.http_result(**base), route)

    def test_classes(self):
        self.assertEqual(self.classify(body=body("B"))["outcome"], "ok")
        got = self.classify(status_code=404, body=b"{}")
        self.assertEqual((got["outcome"], got["http_status"]), ("http_status", 404))
        got = self.classify(route="gateway", status_code=503, body=b"{}")
        self.assertEqual((got["outcome"], got["http_status"]), ("http_status", 503))
        self.assertEqual(self.classify(body=b"<html>")["detail"], "unparseable_json")
        self.assertEqual(self.classify(body=body("A", marker="resource-B"))["detail"], "unexpected_marker")
        self.assertEqual(self.classify(body=body("C"))["detail"], "unexpected_marker")
        self.assertEqual(self.classify(body=body("A", gateway=True))["outcome"], "invalid_payload")
        self.assertEqual(self.classify(body=body("A")[:10], complete=False)["detail"], "incomplete_body")
        self.assertEqual(self.classify(status_code=None, body=None, complete=False)["detail"], "no_status_line")
        for stage in ("connect", "send", "read"):
            got = client.classify_http(timeout(stage), "direct")
            self.assertEqual((got["outcome"], got["deadline_stage"]), ("deadline_exceeded", stage))
        got = client.classify_http(refused(), "direct")
        self.assertEqual((got["outcome"], got["error_type"]), ("connect_error", "ConnectionRefusedError:111"))

    def test_parse_http_response(self):
        parse = client.parse_http_response
        self.assertEqual(parse(b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\n{}"), (200, b"{}", True))
        self.assertEqual(parse(b"HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\n{}"), (200, b"{}", False))
        self.assertEqual(parse(b"HTTP/1.0 200 OK\r\n\r\n{}"), (200, b"{}", None))
        self.assertEqual(parse(b"garbage"), (None, None, False))
        self.assertEqual(parse(b"SMTP ready\r\n\r\n"), (None, None, False))

    def test_legit_role_must_use_gateway(self):
        with self.assertRaises(ValueError):
            client.run_client({"role": "legit", "strategy": "cached_ip"})


if __name__ == "__main__":
    unittest.main()
