"""Source-independent dry fixtures; no loopback server or model fit is run."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import loopback_entity_diagnostic_r08b as diagnostic


class Engine:
    def step(self, row):
        return {"window": row["index"], "end_s": row["end_s"], "prediction": 1, "fusion_prediction": 1, "observation_prediction": 1}


def event(identifier, received, sid="server-minted", scope="A"):
    return {"event_id": identifier, "occurred_s": received, "received_s": received, "source": "http", "target": scope,
        "path": "/info", "method": "GET", "status": 200, "bytes": 5, "latency_ms": 1., "request_id": "request-"+identifier,
        "server_session_id": sid, "target_scope_id": scope, "session_binding_status": "actual_server_request_session"}


class LoopbackDryTests(unittest.TestCase):
    def test_frozen_plan_all_twelve_cells_same_family_seed_and_no_fitting(self):
        self.assertEqual(diagnostic.protocol()["frozen_model_sha256"], diagnostic.MODEL_SHA256)
        first = diagnostic.make_plan();self.assertEqual(first, diagnostic.make_plan());self.assertEqual(len(first), 12)
        self.assertEqual({row["scenario"] for row in first}, {0, 3, 5})
        families = {}
        for row in first:families.setdefault(row["family"], []).append(row)
        self.assertEqual(len(families), 6)
        for rows in families.values():
            self.assertEqual({row["mode"] for row in rows}, {"static", "mutated"})
            self.assertEqual(len({row["seed"] for row in rows}), 1)
            self.assertTrue(all(row["seed"] >= 2**51 for row in rows))

    def test_private_control_fields_never_enter_model_feed(self):
        class Guarded(dict):
            def __getitem__(self, key):
                if key in {"truth", "clients", "scenario", "actor"}:raise AssertionError("oracle read before prediction seal")
                return super().__getitem__(key)
        run = Guarded(events=[event("one", .1)], mutations=[], end_s=1., observation_end_s=1., truth="forbidden", clients="forbidden")
        feed = diagnostic.public_feed(run)
        with patch.object(diagnostic.legacy, "estimators", return_value={"fixture": Engine()}):
            result = diagnostic.entity_predictions(feed, {})
        self.assertEqual(result["observed_events"], 1)
        self.assertTrue(all(row["runtime_private_controls_used"] is False for row in result["entity_rows"]))

    def test_exact_legacy_right_boundary_and_unresolved_events_are_retained(self):
        unbound = {"event_id": "unbound-flow", "source": "flow", "occurred_s": .1, "received_s": .1, "bytes": 10,
                   "session_binding_status": "unresolved"}
        feed = {"events": [event("edge", 1.), unbound], "mutations": [], "end_s": 1.2, "observation_end_s": 1.2}
        with patch.object(diagnostic.legacy, "estimators", return_value={"fixture": Engine()}):result = diagnostic.entity_predictions(feed, {})
        self.assertEqual(result["entity_rows"][0]["window"], 5)
        self.assertEqual(result["entity_rows"][0]["event_ids"], ["edge"])
        self.assertEqual(result["unresolved_event_ids"], ["unbound-flow"])
        self.assertEqual(result["unresolved_source_groups_masked"], [])
        self.assertEqual(result["unresolved_source_groups_unattributed"], ["flow"])
        self.assertEqual(result["observed_events"], result["bound_events"]+result["unresolved_events"])

    def test_future_unresolved_fact_cannot_change_earlier_entity_source_mask(self):
        feed = {"events": [event("early", .1)], "mutations": [], "end_s": .6, "observation_end_s": .6}
        future = {"event_id": "future-unresolved", "source": "flow", "occurred_s": .5, "received_s": .5, "bytes": 10,
                  "session_binding_status": "unresolved"}
        with patch.object(diagnostic.legacy, "estimators", side_effect=lambda model: {"fixture": Engine()}):
            before = diagnostic.entity_predictions(feed, {})
            after = diagnostic.entity_predictions({**feed, "events": feed["events"]+[future]}, {})
        self.assertEqual(before["entity_rows"], after["entity_rows"])
        self.assertEqual(after["entity_rows"][0]["source_mask"], [1, 1, 1])
        self.assertEqual(after["unresolved_events"], 1)

    def test_known_controlled_truth_does_not_depend_on_model_prediction(self):
        entity = {"server_session_id": "known-session", "target_scope_id": "A", "window": 1, "end_s": .4,
                  "methods": {"fixture": {"prediction": -1}}}
        run = {"clients": [{"actor": "agent", "actual_response_binding": {"request_id": "actual-response"}}],
            "events": [{"request_id": "actual-response", "server_session_id": "known-session", "target_scope_id": "A", "source": "http"}],
            "truth": [{"state": 0, "time_s": 0.}, {"state": 3, "time_s": .2}]}
        self.assertEqual(diagnostic.controlled_labels(run, [entity])[0]["state_label"], 3)
        run["clients"][0]["actor"] = "legit"
        self.assertEqual(diagnostic.controlled_labels(run, [entity])[0]["state_label"], 0)

    def test_only_actual_server_child_response_edge_links_peer_and_mixed_scope_unknown(self):
        entity = {"server_session_id": "peer-session", "target_scope_id": "peer", "window": 1, "end_s": .4}
        run = {"clients": [{"actor": "agent", "actual_response_binding": {"request_id": "parent"}}],
            "events": [{"source": "flow", "request_id": "parent", "downstream_request_id": "child", "server_session_id": "source-session", "target_scope_id": "A"},
                       {"source": "http", "request_id": "child", "server_session_id": "peer-session", "target_scope_id": "peer"}],
            "truth": [{"state": 4, "time_s": 0.}]}
        self.assertEqual(diagnostic.controlled_labels(run, [entity])[0]["state_label"], 4)
        run["clients"].append({"actor": "legit", "actual_response_binding": {"request_id": "child"}})
        self.assertIsNone(diagnostic.controlled_labels(run, [entity])[0]["state_label"])

    def test_bad_model_refuses_before_output_or_network(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory);model = root/"wrong-model.json";model.write_bytes(b"{}")
            with patch.object(diagnostic.source, "Testbed", side_effect=AssertionError("network must not start")):
                with self.assertRaisesRegex(ValueError, "exact original frozen model"):diagnostic.prepare(model, root/"out")
            self.assertFalse((root/"out").exists())


if __name__ == "__main__":unittest.main()
