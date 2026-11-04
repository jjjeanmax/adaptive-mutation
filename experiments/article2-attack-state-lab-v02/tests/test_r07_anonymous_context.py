"""Server-observed session correlation must not grant source authorization."""
import copy
import json
import unittest
from pathlib import Path

from enterprise_applicability import assess_applicability, attach_transitions
from enterprise_context import build_windows
from source_trust import assess_source_context
from telemetry_adapter import normalize_events


def event(identifier="a", session="session-a", sensor="edge-1", instant=.1, **extra):
    return {"event_id": identifier, "source": "http", "occurred_s": instant,
            "received_s": instant + .05, "occurred_epoch": 1700000000 + instant,
            "subject_id": "198.51.100.8", "peer_ip": "198.51.100.8",
            "session_id": session, "request_id": identifier, "sensor_id": sensor,
            "target": "api.corp", "operation": "http_request", **extra}


def session_binding(session="session-a", sensor="edge-1", **extra):
    return {"verified": True, "authority": "application", "entity_kind": "server_session",
            "namespace": "corp", "issuer_sensor_id": sensor, "server_session_id": session,
            "selector": {"sensor_id": sensor, "session_id": session},
            "valid_from_epoch": 1700000000, "valid_until_epoch": 1700000010, **extra}


class AnonymousSessionContextTests(unittest.TestCase):
    def test_two_sessions_behind_one_nat_keep_distinct_histories(self):
        events = [event("a"), event("b", "session-b"),
                  event("c", instant=1.1, peer_ip="203.0.113.20", subject_id="203.0.113.20")]
        rows = build_windows(events, identity_enrichment=[session_binding(), session_binding("session-b")])
        first = next(r for r in rows if r["events"][0]["event_id"] == "a")
        second = next(r for r in rows if r["events"][0]["event_id"] == "b")
        later = next(r for r in rows if r["events"][0]["event_id"] == "c")
        self.assertNotEqual(first["family_id"], second["family_id"])
        self.assertEqual(first["family_id"], later["family_id"])
        self.assertEqual(later["window_index"], 1)
        self.assertEqual(first["correlation"]["entity_scope"], "session")
        self.assertEqual(first["correlation"]["basis"], "verified_server_session")

    def test_same_session_identifier_is_scoped_to_issuer_and_namespace(self):
        first = build_windows([event()], identity_enrichment=[session_binding()])[0]
        other_issuer = build_windows([event(sensor="edge-2")], identity_enrichment=[
            session_binding(sensor="edge-2")])[0]
        other_namespace = build_windows([event()], identity_enrichment=[
            session_binding(namespace="another-corporation")])[0]
        self.assertEqual(len({r["family_id"] for r in (first, other_issuer, other_namespace)}), 3)

    def test_other_sensor_requires_explicit_trusted_join(self):
        events = [event("a"), event("b", sensor="backend-1", source="application")]
        unmatched = build_windows(events, identity_enrichment=[session_binding()])
        self.assertEqual(sum(r["correlation"]["entity_verified"] for r in unmatched), 1)
        backend_join = session_binding(authority="trusted_proxy", selector={
            "sensor_id": "backend-1", "event_id": "b"})
        joined = build_windows(events, identity_enrichment=[session_binding(), backend_join])
        self.assertEqual(len(joined), 1)
        self.assertEqual(len(joined[0]["events"]), 2)

    def test_anonymous_correlation_never_authenticates_even_with_identity_claim(self):
        claims = {"identity_verified": True, "principal_type": "tester"}
        raw = event(source_context=claims)
        row = build_windows([raw], identity_enrichment=[session_binding(source_context=claims)])[0]
        normalized = normalize_events(row["events"])["events"][0]
        trust = assess_source_context(normalized["source_context"])
        self.assertTrue(row["correlation"]["entity_verified"])
        self.assertTrue(row["correlation"]["identity_verified"])  # Legacy correlation alias.
        self.assertFalse(normalized["source_context"]["identity_verified"])
        self.assertEqual(normalized["source_context"]["principal_type"], "unknown")
        self.assertEqual(trust["source_trust_score"], 0.)
        self.assertEqual(trust["source_known_principal"], 0)
        self.assertEqual(trust["source_untrusted_external"], 1)
        self.assertEqual(trust["source_authorized_test"], 0)
        self.assertNotIn("issuer_sensor_id", normalized)
        self.assertNotIn("server_session_id", normalized)
        self.assertTrue(assess_applicability(row, 1, {"require_verified_entity": True})["applicable"])
        self.assertTrue(raw["source_context"]["identity_verified"])

    def test_anonymous_session_cannot_authorize_qa_despite_other_context_flags(self):
        claims = {"identity_verified": True, "principal_type": "tester", "allowlisted": True,
                  "corporate_vpn": True, "approved_ticket_active": True,
                  "scope_match": True, "window_valid": True}
        row = build_windows([event()], identity_enrichment=[session_binding(source_context=claims)])[0]
        trust = assess_source_context(row["events"][0]["source_context"])
        self.assertEqual(trust["source_identity_verified"], 0)
        self.assertEqual(trust["source_authorized_test"], 0)
        self.assertEqual(trust["source_known_principal"], 0)
        self.assertAlmostEqual(trust["source_trust_score"], .55)

    def test_client_fields_and_headers_cannot_create_session_binding(self):
        rows = build_windows([event("a", entity_kind="server_session", issuer_sensor_id="edge-1",
                                    server_session_id="session-a", forwarded_for="10.0.0.1",
                                    source_context={"identity_verified": True}), event("b")])
        self.assertEqual(len(rows), 2)
        for row in rows:
            self.assertFalse(row["correlation"]["entity_verified"])
            self.assertTrue(row["correlation"]["ambiguous"])
            self.assertFalse(row["events"][0]["source_context"]["identity_verified"])

    def test_unverified_expired_or_conflicting_bindings_do_not_establish_entity(self):
        examples = [
            [session_binding(verified=False)],
            [session_binding(valid_until_epoch=1700000000.1)],
            [session_binding(), session_binding(server_session_id="different-server-session")],
        ]
        for bindings in examples:
            with self.subTest(bindings=bindings):
                row = build_windows([event()], identity_enrichment=bindings)[0]
                self.assertFalse(row["correlation"]["entity_verified"])
                self.assertTrue(row["correlation"]["ambiguous"])
                self.assertFalse(assess_applicability(row, 1, {})["applicable"])

    def test_server_session_contract_rejects_incomplete_or_mixed_identity(self):
        changes = [{"authority": "iam"}, {"entity_kind": "unknown-kind"},
                   {"namespace": ""}, {"issuer_sensor_id": ""}, {"server_session_id": ""},
                   {"selector": {"event_id": "a"}}, {"principal_id": "anonymous:session-a"},
                   {"device_id": "device-a"}, {"vpn_session_id": "vpn-a"}]
        for change in changes:
            with self.subTest(change=change), self.assertRaises(ValueError):
                build_windows([event()], identity_enrichment=[session_binding(**change)])
        for key in ("entity_kind", "namespace", "issuer_sensor_id", "server_session_id"):
            incomplete = session_binding()
            incomplete.pop(key)
            with self.subTest(missing=key), self.assertRaises(ValueError):
                build_windows([event()], identity_enrichment=[incomplete])

    def test_explicit_identity_denial_survives_legacy_entity_proof(self):
        for identity in ({"authority": "iam", "principal_id": "alice"},
                         {"authority": "vpn", "vpn_session_id": "vpn-a"},
                         {"authority": "endpoint", "device_id": "device-a"}):
            binding = {"verified": True, "namespace": "corp", "selector": {"event_id": "a"},
                       "valid_from_s": 0, "valid_until_s": 10, **identity}
            for explicit_denial in (False, True):
                with self.subTest(identity=identity, explicit_denial=explicit_denial):
                    current = copy.deepcopy(binding)
                    if explicit_denial:
                        current["source_context"] = {"identity_verified": False}
                    row = build_windows([event()], identity_enrichment=[current])[0]
                    self.assertTrue(row["correlation"]["entity_verified"])
                    self.assertEqual(row["events"][0]["source_context"]["identity_verified"],
                                     not explicit_denial)

    def test_identity_denial_wins_when_verified_authorities_agree_on_entity(self):
        common = {"verified": True, "namespace": "corp", "selector": {"event_id": "a"},
                  "valid_from_s": 0, "valid_until_s": 10, "principal_id": "alice"}
        bindings = [{**common, "authority": "iam", "source_context": {"identity_verified": True}},
                    {**common, "authority": "application", "source_context": {"identity_verified": False}}]
        row = build_windows([event()], identity_enrichment=bindings)[0]
        self.assertTrue(row["correlation"]["entity_verified"])
        self.assertFalse(row["events"][0]["source_context"]["identity_verified"])

    def test_entity_contract_prefers_explicit_new_flag_and_keeps_legacy_windows(self):
        row = {"events": [event()], "correlation": {
            "identity_verified": True, "ambiguous": False, "basis": "verified_principal"}}
        self.assertTrue(assess_applicability(row, 1, {"require_verified_identity": True})["applicable"])
        self.assertTrue(assess_applicability(row, 1, {"require_verified_entity": True})["applicable"])
        row["correlation"]["entity_verified"] = False
        rejected = assess_applicability(row, 1, {"require_verified_entity": True})
        self.assertIn("identity_correlation_unverified_or_ambiguous", rejected["reasons"])
        self.assertTrue(assess_applicability(row, 1, {
            "require_verified_entity": False, "require_verified_identity": True})["applicable"])
        row["correlation"]["identity_verified"] = False
        row["correlation"]["entity_verified"] = True
        self.assertTrue(assess_applicability(row, 1, {"require_verified_entity": True})["applicable"])

    def test_session_correlation_does_not_replace_state_modalities(self):
        profile = json.loads((Path(__file__).parents[1] / "config" /
                              "enterprise_profile_r07.json").read_text(encoding="utf-8"))
        row = build_windows([event(source="flow")], identity_enrichment=[session_binding()])[0]
        self.assertTrue(assess_applicability(row, 1, profile)["applicable"])
        for state in (3, 4, 5):
            result = assess_applicability(row, state, profile)
            self.assertFalse(result["applicable"])
            self.assertTrue(any(r.startswith("missing_state_evidence:") for r in result["reasons"]))

    def test_session_transitions_do_not_bridge_abstention_or_unobserved_time(self):
        rows = [{"family_id": "session-family", "window_index": i, "predicted_state": state,
                 "uncertainty": {"confidence": .9}}
                for i, state in ((0, 1), (1, 2), (2, None), (3, 3), (5, 4))]
        attach_transitions(rows, [[1.] * 6 for _ in range(6)])
        self.assertEqual(rows[1]["state_transition"]["status"], "changed")
        self.assertEqual(rows[3]["state_transition"]["status"], "unavailable")
        self.assertEqual(rows[4]["state_transition"]["status"], "unobserved_interval")


if __name__ == "__main__":
    unittest.main()
