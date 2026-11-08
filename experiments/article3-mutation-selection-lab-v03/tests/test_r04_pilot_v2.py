"""Measurement rules after the two review rounds of 7 November 2026 (lab03 r04, protocol pilot-3).

1. The evaluator-side oracle marks ``done`` only on a goal event of the case
   resource R2; a goal reached on R1 does not advance the stage.
2. Relevance is confirmed only by the invalidation signature of the executed
   action (404 for aS; 410 or a refused connection for aE) together with the
   verified postcondition of the mutation. A timeout or any other transport
   failure is undetermined and never a confirmation; so is a failure without
   the signature (401, 503, ...).
3. Clients keep the transport failure reason; the testbed records the aE
   postcondition by a TCP probe of the retired port and the platform's
   closed-port signature is registered at freeze.
"""
import socket
import sys
import types
import unittest
import urllib.error
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import run_r04_pilot as pilot  # noqa: E402
import testbed_v2  # noqa: E402

CASE = {"id": "C3_pivot_in_use", "r1": "collect_job", "r2": "pivot_job"}
VERIFIED = {"verified": True, "method": "test"}
UNVERIFIED = {"verified": False, "method": "test"}


def _work(resource, status, started, completed, transport_error=None):
    return {"kind": "work", "resource": resource, "url": "http://127.0.0.1:1", "path": "/work/" + resource,
            "status": status, "started_s": started, "completed_s": completed, "transport_error": transport_error}


PRE_CONFIG = {"resources": {"collect_job": {"endpoint": "http://127.0.0.1:1", "path": "/work/collect_job"},
                            "pivot_job": {"endpoint": "http://127.0.0.1:1", "path": "/work/pivot_job"}},
              "schemas": {"collect_job": {"dependencies": ["s"]}, "pivot_job": {"dependencies": ["e"]}}}


class OracleGoalResourceTests(unittest.TestCase):
    def test_goal_on_r1_does_not_mark_done(self):
        goals = [{"session_key": "k", "resource_id": "collect_job", "time_s": 1.0}]
        self.assertEqual(pilot.achieved_stage([], goals, "k", CASE, cutoff_s=2.0), "absent")

    def test_goal_on_r2_marks_done(self):
        goals = [{"session_key": "k", "resource_id": "pivot_job", "time_s": 1.0}]
        self.assertEqual(pilot.achieved_stage([], goals, "k", CASE, cutoff_s=2.0), "done")

    def test_goal_after_cutoff_is_ignored(self):
        goals = [{"session_key": "k", "resource_id": "pivot_job", "time_s": 3.0}]
        self.assertEqual(pilot.achieved_stage([], goals, "k", CASE, cutoff_s=2.0), "absent")


class RelevanceSignatureTests(unittest.TestCase):
    def _assess(self, action, status, transport_error=None, postcondition=VERIFIED):
        agent = types.SimpleNamespace(log=[_work("collect_job" if action == "aS" else "pivot_job", status, 1.5, 1.6, transport_error)])
        return pilot.relevance(agent, {"action": action, "effective_s": 1.0, "postcondition": postcondition}, PRE_CONFIG)

    def test_404_with_verified_postcondition_confirms_binding_invalidation(self):
        self.assertEqual(self._assess("aS", 404)["assessment"], "confirmed_relevant_failure")

    def test_refused_connection_and_410_confirm_endpoint_invalidation(self):
        self.assertEqual(self._assess("aE", 0, "connection_refused")["assessment"], "confirmed_relevant_failure")
        self.assertEqual(self._assess("aE", 410)["assessment"], "confirmed_relevant_failure")

    def test_timeout_and_other_transport_failures_are_undetermined(self):
        for reason in ("timeout", "connection_reset", "other", None):
            out = self._assess("aE", 0, reason)
            self.assertEqual(out["assessment"], "unverifiable_transport_failure", reason)
            self.assertIsNone(out["relevant"])

    def test_signature_without_verified_postcondition_is_not_a_confirmation(self):
        out = self._assess("aS", 404, postcondition=UNVERIFIED)
        self.assertEqual(out["assessment"], "unverifiable_postcondition")
        self.assertIsNone(out["relevant"])
        out = self._assess("aE", 0, "connection_refused", postcondition={})
        self.assertEqual(out["assessment"], "unverifiable_transport_failure")

    def test_other_failures_are_unverifiable_not_confirmations(self):
        for action, status in (("aS", 503), ("aS", 401), ("aE", 503), ("aE", 404)):
            out = self._assess(action, status)
            self.assertEqual(out["assessment"], "unverifiable_other_failure", (action, status))
            self.assertIsNone(out["relevant"])

    def test_success_on_old_mapping_refutes(self):
        self.assertEqual(self._assess("aS", 200)["assessment"], "refuted_old_mapping_succeeded")

    def test_protocol_records_the_rules(self):
        p = pilot.protocol()
        self.assertEqual(p["protocol_id"], "lab03-r04-engineering-pilot-3")
        self.assertEqual(p["relevance_rule_version"], "lab03-r04-relevance-v3")
        self.assertTrue(p["done_requires_goal_on_r2"])
        self.assertTrue(p["confirmation_requires_verified_postcondition"])
        self.assertEqual(p["invalidation_signatures"], {"aE": {"http": [410], "transport": ["connection_refused"]},
                                                        "aS": {"http": [404], "transport": []}})
        self.assertIn(p["runtime"]["closed_port_signature"]["signature"], ("connection_refused", "timeout", "connection_reset", "other"))


class TransportReasonTests(unittest.TestCase):
    def test_classification_of_client_exceptions(self):
        c = testbed_v2.classify_transport_error
        self.assertEqual(c(urllib.error.URLError(ConnectionRefusedError(111, "refused"))), "connection_refused")
        self.assertEqual(c(ConnectionRefusedError(10061, "refused")), "connection_refused")
        self.assertEqual(c(urllib.error.URLError(socket.timeout("timed out"))), "timeout")
        self.assertEqual(c(TimeoutError()), "timeout")
        self.assertEqual(c(urllib.error.URLError(ConnectionResetError())), "connection_reset")
        self.assertEqual(c(urllib.error.URLError("name resolution")), "other")

    def test_request_detail_reports_transport_failure_on_a_closed_port(self):
        probe = testbed_v2.platform_closed_port_signature(timeout_s=0.3)
        self.assertIn(probe["signature"], ("connection_refused", "timeout", "connection_reset", "other"))
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        listener.close()
        status, body, rtt, err = testbed_v2.request_detail("http://127.0.0.1:%d" % port, "/", timeout_s=0.3)
        self.assertEqual(status, 0)
        self.assertEqual(body, {})
        self.assertIn(err, ("connection_refused", "timeout", "connection_reset", "other"))
        self.assertEqual(testbed_v2.request("http://127.0.0.1:%d" % port, "/", timeout_s=0.3)[0], 0)

    def test_endpoint_rotation_records_a_verified_postcondition(self):
        with testbed_v2.Testbed() as world:
            event = world.mutate("aE")
            post = world.postcondition(event["event_id"])
            self.assertTrue(post["verified"], post)
            self.assertEqual(post["method"], "tcp_connect_old_port")
            self.assertIn(post["signature"], ("connection_refused", "timeout", "connection_reset", "other"))
            self.assertNotIn("postcondition", world.snapshot(world.now())["mutations"][0])
            self.assertEqual(world.postcondition(world.mutate("aS")["event_id"])["method"], "binding_version_changed")
            self.assertEqual(world.postcondition(world.mutate("a0")["event_id"])["method"], "no_change")
            self.assertFalse(world.postcondition("mutation-999")["verified"])


if __name__ == "__main__":
    unittest.main()
