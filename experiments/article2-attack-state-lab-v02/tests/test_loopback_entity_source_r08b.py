"""Pure source-identity fixtures; no server/socket/traffic is started."""
import json
import unittest
from unittest.mock import patch

import loopback_entity_testbed_r08b as source
from method import windows


class LoopbackEntitySourceTests(unittest.TestCase):
    def setUp(self):self.world = source.World();self.world.begin(1)

    def test_server_mints_separate_sessions_and_client_chosen_id_is_not_proof(self):
        one = self.world.request_context(None, "", "A");two = self.world.request_context(None, "", "A")
        self.assertNotEqual(one["server_session_id"], two["server_session_id"])
        retained = self.world.request_context(source.COOKIE_NAME+"="+one["_cookie"], "", "A")
        self.assertEqual(retained["server_session_id"], one["server_session_id"])
        forged = self.world.request_context(source.COOKIE_NAME+"="+one["server_session_id"], "", "A")
        self.assertNotEqual(forged["server_session_id"], one["server_session_id"])

    def test_successful_actual_session_rotates_without_backfilling_anonymous_events(self):
        context = self.world.request_context(None, "", "A");old = context["server_session_id"]
        with patch.object(source._HANDLER, "context", context, create=True):
            self.world.emit("http", target="A", path="/info", method="GET", status=200, bytes=5, latency_ms=1.)
            self.world.sessions.add("synthetic-private-access-token")
            self.world.issue_observed_session("synthetic-private-access-token")
            self.world.emit("auth", success=True)
        new = context["server_session_id"]
        self.assertNotEqual(new, old)
        self.assertEqual(self.world.events[0]["server_session_id"], old)
        self.assertEqual(self.world.events[0]["session_quality"], "anonymous_session")
        self.assertEqual(self.world.events[1]["server_session_id"], new)
        self.assertEqual(self.world.events[1]["session_quality"], "authenticated_session")
        self.assertEqual(self.world.public_rotations[0]["before_session_id"], old)
        observed = json.dumps(self.world.events)+json.dumps(self.world.public_rotations)
        self.assertNotIn("synthetic-private-access-token", observed);self.assertNotIn(context["_cookie"], observed)

    def test_unissued_token_cannot_create_an_authenticated_source_binding(self):
        context = self.world.request_context(None, "", "A")
        with patch.object(source._HANDLER, "context", context, create=True), self.assertRaises(ValueError):
            self.world.issue_observed_session("client-chosen-access-token")
        self.assertEqual(context["session_quality"], "anonymous_session")

    def test_peer_session_token_is_not_an_application_session(self):
        context = self.world.request_context(None, "", "peer")
        with patch.object(source._HANDLER, "context", context, create=True):
            self.world.peer_sessions.add("synthetic-peer-token");self.world.issue_observed_session("synthetic-peer-token", peer=True)
        peer = self.world.request_context(None, "synthetic-peer-token", "peer")
        application = self.world.request_context(None, "synthetic-peer-token", "A")
        self.assertEqual(peer["server_session_id"], context["server_session_id"])
        self.assertNotEqual(peer["server_session_id"], application["server_session_id"])

    def test_unbound_flow_is_kept_and_private_fields_refuse(self):
        with patch.object(source._HANDLER, "context", None, create=True), patch.object(source._CLIENT, "last_exchange", None, create=True):
            self.world.emit("flow", bytes=12)
            with self.assertRaises(ValueError):self.world.emit("http", actor="private-agent")
        self.assertEqual(self.world.events[0]["session_binding_status"], "unresolved")
        self.assertIsNone(self.world.events[0]["downstream_request_id"])

    def test_observed_identifiers_do_not_change_legacy_feature_values(self):
        context = self.world.request_context(None, "", "A")
        with patch.object(source._HANDLER, "context", context, create=True):
            self.world.emit("http", target="A", path="/info", method="GET", status=200, bytes=5, latency_ms=1.)
        enriched = {"events": self.world.events, "mutations": [], "end_s": .2, "observation_end_s": .2}
        old_fields = {"source", "occurred_s", "received_s", "target", "path", "method", "status", "bytes", "latency_ms"}
        plain = {**enriched, "events": [{key: value for key, value in event.items() if key in old_fields} for event in self.world.events]}
        self.assertEqual(windows(enriched, .2, 4.), windows(plain, .2, 4.))


if __name__ == "__main__":unittest.main()
