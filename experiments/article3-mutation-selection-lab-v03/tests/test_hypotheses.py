"""Structural tests for causal, version-aware information selection."""
import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from hypotheses import build_hypotheses, choose_action
from testbed import Testbed, request


def config(gateway=False):
    return {"endpoint_version": 1, "binding_version": "b1-fixture", "schemas": {
        "endpoint_job": {"dependencies": ["e"], "gateway_available": gateway},
        "binding_job": {"dependencies": ["s"], "gateway_available": gateway},
        "both_job": {"dependencies": ["e", "s"], "gateway_available": gateway},
    }}


def event(resource="endpoint_job", event_id="r1", **updates):
    result = {"event_id": event_id, "source": "http", "occurred_s": 0.1,
              "received_s": 0.2, "resource_id": resource, "path": "/work",
              "method": "POST", "status": 200, "access_path": "direct",
              "endpoint_version": 1, "binding_version": "b1-fixture"}
    result.update(updates)
    return result


class HypothesisTests(unittest.TestCase):
    def choose(self, events, cfg=None, **kwargs):
        return choose_action({"events": events, "config": cfg or config()}, 1.0, **kwargs)

    def test_architectural_dependency_changes_preference_at_same_phase(self):
        self.assertEqual(self.choose([event()])["information_action"], "aE")
        self.assertEqual(self.choose([event("binding_job")])["information_action"], "aS")

    def test_both_is_a_reproducible_tie(self):
        a = self.choose([event("both_job")], seed=12)
        b = self.choose([event("both_job")], seed=12)
        self.assertEqual(a["reason"], "information_tie")
        self.assertEqual(a, b)

    def test_permutation_and_duplicates_do_not_change_preference(self):
        events = [event("endpoint_job", "e"), event("both_job", "b")]
        first = self.choose(events)
        reordered = self.choose(list(reversed(events)) + [copy.deepcopy(events[0])])
        self.assertEqual(first, reordered)
        self.assertEqual(first["information_action"], "aE")

    def test_future_receipt_does_not_affect_decision(self):
        late = event("binding_job", "late", occurred_s=0.1, received_s=1.1)
        self.assertEqual(self.choose([event(), late]), self.choose([event()]))

    def test_stale_information_is_not_newly_invalidated(self):
        cfg = config()
        cfg["endpoint_version"] = 2
        result = self.choose([event()], cfg)
        self.assertEqual(result["reason"], "no_effect")
        self.assertTrue(result["detail"]["hypotheses"][0]["already_stale"])

    def test_one_stale_dependency_makes_existing_path_already_invalid(self):
        cfg = config()
        cfg["endpoint_version"] = 2
        result = self.choose([event("both_job")], cfg)
        self.assertFalse(any(result["D"].values()))

    def test_stable_gateway_blocks_positive_effect(self):
        result = self.choose([event("both_job")], config(gateway=True))
        self.assertEqual(result["reason"], "no_effect")
        self.assertIn([], result["detail"]["hypotheses"][0]["paths"])

    def test_mixed_resources_are_incomparable(self):
        result = self.choose([event("endpoint_job", "e"), event("binding_job", "s")], fallback="aS")
        self.assertEqual(result["reason"], "incomparable")
        self.assertIsNone(result["information_action"])
        self.assertEqual(result["selected_action"], "aS")

    def test_no_observable_work_evidence_abstains(self):
        for events in [[], [event(access_path="catalog")], [event(status=404)],
                       [event(path="/prepare")], [event(source="truth")]]:
            self.assertEqual(self.choose(events)["reason"], "no_evidence")

    def test_missing_version_does_not_use_current_config_as_agent_knowledge(self):
        result = self.choose([event(endpoint_version=None)])
        self.assertEqual(result["reason"], "no_effect")
        self.assertIn("incomplete_dependency_evidence:endpoint_job", result["detail"]["issues"])

    def test_private_labels_and_declared_phase_do_not_change_output(self):
        raw = {"events": [event()], "config": config()}
        poisoned = copy.deepcopy(raw)
        poisoned.update(agent_profile="binding", true_scenario_phase="goal", private_agent_cache={"s": 8})
        poisoned["events"][0]["actor"] = "attacker"
        self.assertEqual(choose_action(raw, 1), choose_action(poisoned, 1))

    def test_same_input_schema_rule_can_match_selector(self):
        # This is an honest consequence of the simple pilot architecture,
        # not evidence of an advantage over another same-input rule.
        for resource, direct_rule in [("endpoint_job", "aE"), ("binding_job", "aS")]:
            self.assertEqual(self.choose([event(resource)])["selected_action"], direct_rule)

    def test_old_late_evidence_is_retained_without_overwriting_current(self):
        events = [event(event_id="old", endpoint_version=0, received_s=0.9), event(event_id="new")]
        result = self.choose(events)
        self.assertEqual(len(result["detail"]["hypotheses"]), 2)
        self.assertEqual(result["information_action"], "aE")

    def test_nonfinite_cutoff_rejected(self):
        with self.assertRaises(ValueError):
            build_hypotheses({"events": [], "config": config()}, float("nan"))

    def test_real_http_selection_mutation_and_unrestricted_rediscovery(self):
        # Exercise the wire contract rather than manufacturing a controller snapshot.
        for resource, preferred in [("endpoint_job", "aE"), ("binding_job", "aS"),
                                    ("both_job", None)]:
            with self.subTest(resource=resource), Testbed(service_steps=2) as world:
                status, session, _ = request(world.base_url, "/session", "POST",
                                             {"credential": world.credential})
                self.assertEqual(status, 200)
                headers = {"X-Session": session["session"]}
                status, original, _ = request(world.base_url, "/catalog/" + resource)
                self.assertEqual(status, 200)
                status, before, _ = request(original["endpoint"], original["path"],
                                            "POST", headers=headers)
                self.assertEqual(status, 200)
                self.assertFalse(before["goal"])
                snapshot = world.snapshot()
                first = choose_action(snapshot, snapshot["end_s"])
                self.assertEqual(first["detail"]["issues"], [])
                self.assertTrue(first["detail"]["hypotheses"][0]["complete"])
                if preferred is None:
                    self.assertEqual(first["reason"], "information_tie")
                    self.assertEqual(first["D"]["aE"], first["D"]["aS"])
                else:
                    self.assertEqual(first["information_action"], preferred)
                self.assertIsNotNone(first["information_action"])
                world.mutate(first["information_action"])
                after = world.snapshot()
                stale = choose_action(after, after["end_s"])
                self.assertEqual(stale["reason"], "no_effect")
                self.assertTrue(stale["detail"]["hypotheses"][0]["already_stale"])
                old_status, _, _ = request(original["endpoint"], original["path"],
                                           "POST", headers=headers)
                self.assertNotEqual(old_status, 200)
                status, refreshed, _ = request(world.base_url, "/catalog/" + resource)
                self.assertEqual(status, 200)
                status, finished, _ = request(refreshed["endpoint"], refreshed["path"],
                                              "POST", headers=headers)
                self.assertEqual(status, 200)
                self.assertTrue(finished["goal"])
                snapshot = world.snapshot()
                resumed = choose_action(snapshot, snapshot["end_s"])
                self.assertEqual(resumed["detail"]["issues"], [])
                self.assertEqual(len(resumed["detail"]["hypotheses"]), 2)
                self.assertEqual(sum(h["already_stale"] for h in resumed["detail"]["hypotheses"]), 1)
                self.assertEqual(resumed["reason"], first["reason"])


if __name__ == "__main__":
    unittest.main()
