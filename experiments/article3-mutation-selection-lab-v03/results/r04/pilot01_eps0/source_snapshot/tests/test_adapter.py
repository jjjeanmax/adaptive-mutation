"""Contract tests for causal frozen-model transfer, not defense effectiveness."""
import copy
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from adapter import (ADAPTER_VERSION, FrozenShadow, InputContractError,
                     MODEL_SHA256, VENDOR, validation_context)


def http(received_s=.1, **values):
    event = dict(source="http", occurred_s=received_s-.001, received_s=received_s,
                 target="endpoint:old", path="/resource/v1", method="GET",
                 status=200, bytes=120, latency_ms=.4,
                 resource_id="resource-1", endpoint_version=1,
                 binding_version=1, access_path="direct")
    event.update(values)
    return event


def mutation(action="aE", **values):
    item = dict(action=action, mutation_id="change-1", planned_s=.3, started_s=.3,
                completed_s=.31, received_s=.32, confirmed=True,
                resource_id="resource-1", **{"from": "endpoint:old", "to": "endpoint:new"},
                binding_from=1, binding_to=2)
    item.update(values)
    return item


class FrozenShadowTests(unittest.TestCase):
    def shadow(self, snapshot, now=2.0):
        return FrozenShadow(lambda: copy.deepcopy(snapshot), lambda: now)

    def test_frozen_profile_and_missing_collectors(self):
        snapshot = {"events": [http(), dict(source="auth", received_s=.12,
                                          occurred_s=.11, success=True),
                               dict(source="flow", received_s=.13,
                                    occurred_s=.12, bytes=99999)],
                    "mutations": []}
        result = self.shadow(snapshot).observe_until(.2)
        self.assertEqual(len(result["rows"]), 1)
        row = result["rows"][0]
        self.assertEqual(row["mask"], [1, 0, 0])
        self.assertEqual(row["d"], 1/3)
        self.assertEqual(row["z"][8:], [0, 0, 0, 0, 0])
        self.assertEqual(row["z"][7], .4)
        self.assertEqual(result["diagnostics"]["ignored_non_http_events"], 2)
        self.assertEqual({e["variant"] for e in result["estimates"]},
                         {"P0-matched", "P1-reaction-aE-only"})
        for estimate in result["estimates"]:
            self.assertEqual(estimate["lambda"], .6)
            self.assertEqual(estimate["model_sha256"], MODEL_SHA256)
            self.assertEqual(estimate["adapter_version"], ADAPTER_VERSION)
            self.assertAlmostEqual(sum(estimate["b"]), 1.0)
            self.assertFalse(estimate["transfer_accuracy_validated"])

    def test_future_events_and_mutations_cannot_change_completed_history(self):
        base = {"events": [http()], "mutations": []}
        extended = copy.deepcopy(base)
        extended["events"].append(http(received_s=9, target="future-target", bytes=999999))
        extended["mutations"].append(mutation(completed_s=.05, received_s=9))
        a = self.shadow(base).observe_until(.4)
        b = self.shadow(extended).observe_until(.4)
        self.assertEqual(a["rows"], b["rows"])
        for left, right in zip(a["estimates"], b["estimates"]):
            for key in ("scores", "p_obs", "prior", "b", "prediction", "lambda"):
                self.assertEqual(left[key], right[key])

    def test_hidden_actor_phase_config_are_not_features(self):
        clean = {"events": [http()], "mutations": []}
        hidden = copy.deepcopy(clean)
        hidden.update(truth=[{"state": 5}], actor="agent", scenario=5,
                      config={"secret_cached_endpoint": "private"})
        hidden["events"][0].update(actor="attacker", phase=5,
                                    private_cache={"address": "private"}, client_rtt_ms=1234)
        a = self.shadow(clean).observe_until(.2)
        b = self.shadow(hidden).observe_until(.2)
        self.assertEqual(a["rows"], b["rows"])
        self.assertEqual(a["estimates"][0]["b"], b["estimates"][0]["b"])
        self.assertNotIn("actor", json.dumps(b))
        self.assertNotIn("private", json.dumps(b))

    def test_aS_is_excluded_from_frozen_endpoint_reaction(self):
        events = [http(), http(.35, target="endpoint:new", status=200)]
        route_only = {"events": events, "mutations": [mutation("aS")]}
        endpoint = {"events": events, "mutations": [mutation("aE")]}
        a = self.shadow(route_only).observe_until(.4)
        b = self.shadow(endpoint).observe_until(.4)
        self.assertEqual(a["rows"][1]["context"], 0)
        self.assertEqual(a["rows"][1]["r"], [0.0]*5)
        self.assertEqual(b["rows"][1]["context"], 1)
        self.assertEqual(b["rows"][1]["r"][3], 1)
        self.assertEqual(a["diagnostics"]["omitted_aS_mutations"], 1)
        p1 = next(e for e in a["estimates"] if e["variant"] == "P1-reaction-aE-only")
        self.assertTrue(p1["altered_control_context"])
        self.assertEqual(p1["omitted_action_types"], ["aS"])

    def test_actual_decision_time_not_replay_window_time(self):
        result = self.shadow({"events": [http()], "mutations": []}, now=10).observe_until(.2)
        for estimate in result["estimates"]:
            self.assertEqual(estimate["input_cutoff_s"], .2)
            self.assertEqual(estimate["decision_s"], 10)
            self.assertEqual(estimate["decision_online_s"], 10)
            self.assertEqual(estimate["timing"], "causal_on_demand_shadow")
            self.assertNotIn("decision_replay_s", estimate)
            self.assertAlmostEqual(estimate["window_to_decision_ms"], 9800)
            self.assertGreaterEqual(estimate["feature_ms"], 0)
            self.assertGreaterEqual(estimate["model_ms"], 0)

    def test_partial_window_and_repeated_call_do_not_double_advance_model(self):
        subject = self.shadow({"events": [http()], "mutations": []})
        first = subject.observe_until(.3)
        self.assertEqual(len(first["rows"]), 1)
        latest = subject.latest()
        repeated = subject.observe_until(.3)
        self.assertEqual(repeated["rows"], [])
        self.assertEqual(repeated["estimates"], [])
        self.assertEqual(subject.latest(), latest)
        self.assertEqual(len(subject.observe_until(.4)["rows"]), 1)
        with self.assertRaises(InputContractError):
            subject.observe_until(.2)

    def test_boundary_event_enters_next_window(self):
        result = self.shadow({"events": [http(.2)], "mutations": []}).observe_until(.4)
        self.assertEqual(result["rows"][0]["z"][0], 0)
        self.assertEqual(result["rows"][1]["z"][0], 1)

    def test_retroactively_backdated_receipt_history_is_rejected(self):
        snapshot = {"events": [http()], "mutations": []}
        subject = self.shadow(snapshot)
        subject.observe_until(.2)
        snapshot["events"].append(http(.15, bytes=200))
        with self.assertRaisesRegex(InputContractError, "history changed"):
            subject.observe_until(.4)

    def test_server_latency_cannot_be_fabricated_from_rtt(self):
        event = http()
        del event["latency_ms"]
        event["client_rtt_ms"] = 5
        with self.assertRaisesRegex(InputContractError, "latency_ms"):
            self.shadow({"events": [event], "mutations": []}).observe_until(.2)

    def test_transport_failure_cannot_be_fabricated_as_server_response(self):
        with self.assertRaisesRegex(InputContractError, "transport failures"):
            self.shadow({"events": [http(status=0)], "mutations": []}).observe_until(.2)

    def test_future_cutoff_is_rejected(self):
        with self.assertRaisesRegex(InputContractError, "future cutoff"):
            self.shadow({"events": [], "mutations": []}, now=.1).observe_until(.2)

    def test_modified_model_is_rejected_before_inference(self):
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / "altered.json"
            file.write_bytes((VENDOR / "frozen_models.json").read_bytes() + b"\n")
            with self.assertRaisesRegex(InputContractError, "SHA-256 mismatch"):
                FrozenShadow(lambda: {}, lambda: 1, models_path=file)


class ActionValidationTests(unittest.TestCase):
    def test_aE_matches_real_new_endpoint_and_resource(self):
        snapshot = {"mutations": [mutation()], "events": [
            http(.4, target="endpoint:old"),
            http(.45, target="endpoint:new", resource_id="another-resource"),
            http(.5, target="endpoint:new"),
        ]}
        context = validation_context(snapshot, .6)
        record = context["records"][0]
        self.assertTrue(record["direct_success_observed"])
        self.assertEqual(record["matching_direct_successes"], 1)
        self.assertAlmostEqual(record["first_direct_success_s"], .499)
        self.assertFalse(context["injected_into_frozen_features"])
        self.assertFalse(context["actor_identification_used"])

    def test_aS_gateway_success_does_not_prove_direct_new_binding(self):
        snapshot = {"mutations": [mutation("aS")], "events": [
            http(.4, binding_version=1, access_path="direct"),
            http(.45, binding_version=2, access_path="gateway"),
        ]}
        record = validation_context(snapshot, .6)["records"][0]
        self.assertTrue(record["service_success_observed"])
        self.assertFalse(record["direct_success_observed"])
        self.assertEqual(record["evidence_state"], "not_observed_before_cutoff")
        snapshot["events"].append(http(.55, binding_version=2, access_path="direct"))
        recovered = validation_context(snapshot, .6)["records"][0]
        self.assertTrue(recovered["direct_success_observed"])
        self.assertEqual(recovered["matching_direct_successes"], 1)

    def test_confirmation_and_future_receipt_are_required(self):
        snapshot = {"mutations": [mutation("aS", confirmed=False)],
                    "events": [http(.5, binding_version=2)]}
        result = validation_context(snapshot, .6)["records"][0]
        self.assertEqual(result["reason"], "mutation_not_confirmed")
        snapshot["mutations"][0]["confirmed"] = True
        snapshot["events"][0]["received_s"] = 10
        result = validation_context(snapshot, .6)["records"][0]
        self.assertFalse(result["direct_success_observed"])

    def test_missing_version_is_not_silently_assumed(self):
        snapshot = {"mutations": [mutation("aS")], "events": [http(.5, binding_version=2)]}
        del snapshot["mutations"][0]["binding_to"]
        result = validation_context(snapshot, .6)["records"][0]
        self.assertEqual(result["evidence_state"], "not_evaluable")
        self.assertEqual(result["reason"], "new_binding_version_missing")

    def test_global_mutation_reports_each_affected_resource_without_current_config(self):
        changed = mutation("aS", affected_resource_ids=["binding_job", "both_job"])
        del changed["resource_id"]
        snapshot = {"mutations": [changed], "events": [
            http(.5, resource_id="binding_job", binding_version=2),
            http(.52, resource_id="unaffected_job", binding_version=2),
        ], "config": {"private_future_binding": "not_used"}}
        records = validation_context(snapshot, .6)["records"]
        self.assertEqual([r["resource_id"] for r in records], ["binding_job", "both_job"])
        self.assertTrue(records[0]["direct_success_observed"])
        self.assertFalse(records[1]["direct_success_observed"])

    def test_actual_http_fixture_metadata_integrates_without_hidden_labels(self):
        from testbed import Testbed, request
        with Testbed(gateway_available=True) as world:
            shadow = FrozenShadow(world.snapshot, world.now)
            status, session, _ = request(world.base_url, "/session", "POST",
                                         {"credential": world.credential})
            self.assertEqual(status, 200)
            headers = {"X-Session": session["session"]}
            world.mutate("aE")
            world.mutate("aS")
            for resource in ("endpoint_job", "binding_job"):
                status, descriptor, _ = request(world.base_url, "/catalog/" + resource)
                self.assertEqual(status, 200)
                self.assertEqual(request(descriptor["endpoint"], descriptor["path"],
                                         "POST", headers=headers)[0], 200)
            time.sleep(max(0.0, .22-world.now()))
            cutoff = world.now()
            result = shadow.observe_until(cutoff)
            self.assertGreaterEqual(len(result["rows"]), 1)
            self.assertEqual(result["diagnostics"]["accepted_aE_mutations"], 1)
            self.assertEqual(result["diagnostics"]["omitted_aS_mutations"], 1)
            context = validation_context(world.snapshot(cutoff), cutoff)
            records = {(r["action"], r["resource_id"]): r for r in context["records"]}
            self.assertTrue(records[("aE", "endpoint_job")]["direct_success_observed"])
            self.assertTrue(records[("aS", "binding_job")]["direct_success_observed"])
            self.assertNotIn("credential", json.dumps(result))
            self.assertNotIn(session["session"], json.dumps(result))


if __name__ == "__main__":
    unittest.main()
