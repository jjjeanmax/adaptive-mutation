"""Structural tests for the r04 selector: acquisitions, phase templates, divergence."""
import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from hypotheses_v2 import build_hypotheses, choose_action
from policies_v2 import POLICIES, decide, oracle_state
from run_pilot import same_input_rule
from testbed_v2 import Testbed, request


def config(gateway=False):
    return {"endpoint_version": 1, "binding_version": "b1-fixture", "schemas": {
        "collect_job": {"dependencies": ["s"], "gateway_available": gateway},
        "pivot_job": {"dependencies": ["e"], "gateway_available": gateway},
        "both_job": {"dependencies": ["e", "s"], "gateway_available": gateway},
    }}


def use(resource="collect_job", event_id="u1", received=0.2, **updates):
    event = {"event_id": event_id, "source": "http", "occurred_s": received - .01, "received_s": received,
             "resource_id": resource, "path": "/work/" + resource, "method": "POST", "status": 200,
             "access_path": "direct", "endpoint_version": 1, "binding_version": "b1-fixture", "target": "stable"}
    event.update(updates)
    return event


def acquire(resource="pivot_job", event_id="c1", received=0.3, **updates):
    event = {"event_id": event_id, "source": "http", "occurred_s": received - .01, "received_s": received,
             "resource_id": resource, "path": "/catalog/" + resource, "method": "GET", "status": 200,
             "access_path": "catalog", "endpoint_version": "stable", "binding_version": "fixed", "target": "stable",
             "advertised": {"resource_id": resource, "endpoint_version": 1, "binding_version": "b1-fixture"}}
    event.update(updates)
    return event


def snap(events, cfg=None):
    return {"events": events, "config": cfg or config(), "end_s": 1.0}


class AcquisitionTests(unittest.TestCase):
    def test_catalog_event_creates_acquisition_hypothesis(self):
        detail = build_hypotheses(snap([acquire()]), 1.0)
        self.assertEqual([h["kind"] for h in detail["hypotheses"]], ["acquire"])
        self.assertEqual(detail["hypotheses"][0]["dependencies"], ["e:pivot_job:1"])
        self.assertFalse(detail["hypotheses"][0]["used"])

    def test_acquisition_then_use_marks_used(self):
        detail = build_hypotheses(snap([acquire(), use("pivot_job", "u2", 0.4, path="/work/pivot_job")]), 1.0)
        kinds = {h["kind"]: h for h in detail["hypotheses"]}
        self.assertTrue(kinds["acquire"]["used"])
        self.assertTrue(kinds["use"]["used"])

    def test_r03_behaviour_without_phase_on_use_evidence(self):
        self.assertEqual(choose_action(snap([use("collect_job")]), 1.0)["information_action"], "aS")
        self.assertEqual(choose_action(snap([use("pivot_job", path="/work/pivot_job")]), 1.0)["information_action"], "aE")

    def test_future_receipt_and_private_fields_do_not_matter(self):
        events = [use("collect_job"), acquire(received=1.5)]
        base = choose_action(snap([use("collect_job")]), 1.0)
        self.assertEqual(choose_action(snap(events), 1.0), base)
        poisoned = snap([use("collect_job")]); poisoned.update(true_phase="q4", private_cache={"e": 9})
        poisoned["events"][0]["actor"] = "attacker"
        self.assertEqual(choose_action(poisoned, 1.0), base)


class PhaseTemplateTests(unittest.TestCase):
    """Conditions C1-C6 of the r04 design on constructed snapshots."""

    def events_c2(self):
        # collection complete on collect_job {s}; pivot_job {e} acquired, not used
        return [use("collect_job", "u1", 0.2), use("collect_job", "u2", 0.3), acquire("pivot_job", "c1", 0.4)]

    def test_c1_collection_only_all_rules_agree_on_aS(self):
        events = [use("collect_job")]
        self.assertEqual(choose_action(snap(events), 1.0, phases=["q3"])["selected_action"], "aS")
        self.assertEqual(choose_action(snap(events), 1.0)["selected_action"], "aS")
        self.assertEqual(same_input_rule(snap(events), 1.0, "aE", 0)["selected_action"], "aS")

    def test_c2_three_rules_three_outcomes(self):
        events = self.events_c2()
        prule = same_input_rule(snap(events), 1.0, "aE", 0)
        pi_obs = choose_action(snap(events), 1.0, fallback="aS")
        pi_phase = choose_action(snap(events), 1.0, phases=["q4"], fallback="aS")
        self.assertEqual(prule["selected_action"], "aS")
        self.assertEqual(pi_obs["reason"], "incomparable")
        self.assertIsNone(pi_obs["information_action"])
        self.assertEqual(pi_phase["information_action"], "aE")
        self.assertEqual(pi_phase["reason"], "information_preference")

    def test_c3_after_pivot_use_information_is_incomparable_without_actor_identity(self):
        # Both resources have been used and nothing acquired remains unused. Without
        # actor identities the selector cannot tell which use continues; it abstains
        # and the policy layer resolves through the Pstate reserve (tested below).
        events = self.events_c2() + [use("pivot_job", "u3", 0.5, path="/work/pivot_job")]
        for phases in (None, ["q4"], ["q3"], ["q3", "q4"]):
            with self.subTest(phases=phases):
                result = choose_action(snap(events), 1.0, phases=phases, fallback="aS")
                self.assertEqual(result["reason"], "incomparable")
                self.assertIsNone(result["information_action"])

    def test_c7_acquisition_stays_active_in_q1_when_another_client_uses_the_same_correspondence(self):
        # Pilot r04-1 finding: the legitimate client used collect_job, which marked the
        # agent's identical acquisition as used and made PI_phase fall back to the reserve.
        events = [acquire("collect_job", "c0", 0.1,
                          advertised={"resource_id": "collect_job", "endpoint_version": "stable", "binding_version": "b1-fixture"}),
                  use("collect_job", "legit1", 0.15), use("collect_job", "legit2", 0.25)]
        result = choose_action(snap(events), 1.0, phases=["q1"], fallback="aE")
        self.assertEqual(result["information_action"], "aS")
        self.assertEqual(result["reason"], "information_preference")

    def test_c7_discovery_before_first_use_prefers_acquired_dependency(self):
        events = [acquire("collect_job", "c0", 0.1,
                          advertised={"resource_id": "collect_job", "endpoint_version": "stable", "binding_version": "b1-fixture"})]
        pi_phase = choose_action(snap(events), 1.0, phases=["q1"], fallback="aE")
        self.assertEqual(pi_phase["information_action"], "aS")
        self.assertEqual(same_input_rule(snap(events), 1.0, "aE", 0)["reason"], "no_discriminating_evidence")

    def test_c4_both_job_acquired_gives_tie(self):
        events = [use("collect_job"), acquire("both_job", "c1", 0.4,
                                                advertised={"resource_id": "both_job", "endpoint_version": 1, "binding_version": "b1-fixture"})]
        result = choose_action(snap(events), 1.0, phases=["q4"], seed=3)
        self.assertEqual(result["reason"], "information_tie")
        self.assertEqual(result["D"]["aE"], result["D"]["aS"])

    def test_c6_benign_phase_abstains_to_a0(self):
        result = choose_action(snap([use("collect_job")]), 1.0, phases=["q0"])
        self.assertEqual(result["selected_action"], "a0")
        self.assertEqual(result["reason"], "benign_phase")
        self.assertFalse(result["fallback_used"])

    def test_uncertain_phase_set_is_union_of_templates(self):
        events = self.events_c2()
        result = choose_action(snap(events), 1.0, phases=["q3", "q4"], fallback="aS")
        self.assertEqual(result["reason"], "incomparable")

    def test_stale_acquisition_gives_no_positive_effect(self):
        cfg = config(); cfg["endpoint_version"] = 2
        result = choose_action(snap([acquire()], cfg), 1.0, phases=["q4"])
        self.assertEqual(result["reason"], "no_effect")
        self.assertTrue(result["detail"]["hypotheses"][0]["already_stale"])

    def test_gateway_blocks_positive_acquisition_effect(self):
        result = choose_action(snap([acquire()], config(gateway=True)), 1.0, phases=["q4"])
        self.assertEqual(result["reason"], "no_effect")

    def test_duplicates_and_order_do_not_change_decision(self):
        events = self.events_c2()
        first = choose_action(snap(events), 1.0, phases=["q4"], fallback="aS")
        shuffled = choose_action(snap(list(reversed(events)) + [copy.deepcopy(events[-1])]), 1.0, phases=["q4"], fallback="aS")
        self.assertEqual(first, shuffled)


class PolicyTests(unittest.TestCase):
    def state(self, phase, epsilon=0.0, seed=0, cutoff=1.0, now=1.05):
        return oracle_state(phase, cutoff_s=cutoff, now_s=now, epsilon=epsilon, seed=seed)

    def decide_all(self, events, phase, now=1.1):
        return {p: decide(p, snap(events), 1.0, self.state(phase), lambda: now, seed=7) for p in POLICIES}

    def test_c2_policy_actions(self):
        events = [use("collect_job", "u1", 0.2), acquire("pivot_job", "c1", 0.4)]
        actions = {p: d["selected_action"] for p, d in self.decide_all(events, "q4").items()}
        self.assertEqual(actions["P0"], "a0")
        self.assertEqual(actions["PE"], "aE")
        self.assertEqual(actions["PS"], "aS")
        self.assertEqual(actions["Prule"], "aS")
        self.assertEqual(actions["Pstate"], "aE")
        self.assertEqual(actions["PI_phase"], "aE")
        self.assertIn(actions["PI_obs"], ("aE", "aS"))  # reserve via seeded fallback

    def test_c3_policy_layer_resolves_through_pstate_reserve(self):
        events = [use("collect_job", "u1", 0.2), acquire("pivot_job", "c1", 0.4), use("pivot_job", "u3", 0.5, path="/work/pivot_job")]
        decision = decide("PI_phase", snap(events), 1.0, self.state("q4"), lambda: 1.1, seed=7)
        self.assertEqual(decision["selected_action"], "aE")
        self.assertEqual(decision["reason"], "incomparable_reserve_pstate")
        self.assertEqual(decide("Pstate", snap(events), 1.0, self.state("q4"), lambda: 1.1, seed=7)["selected_action"], "aE")

    def test_c7_policy_actions(self):
        events = [acquire("collect_job", "c0", 0.1,
                          advertised={"resource_id": "collect_job", "endpoint_version": "stable", "binding_version": "b1-fixture"})]
        actions = {p: d["selected_action"] for p, d in self.decide_all(events, "q1").items()}
        self.assertEqual(actions["PI_phase"], "aS")
        self.assertEqual(actions["Pstate"], "aE")
        self.assertEqual(actions["Prule"], decide("Prule", snap(events), 1.0, None, lambda: 1.1, seed=7)["fallback"])

    def test_pi_phase_reserve_uses_pstate_on_abstention(self):
        events = [use("collect_job", "u1", 0.2), acquire("pivot_job", "c1", 0.4)]
        decision = decide("PI_phase", snap(events), 1.0, self.state("q3"), lambda: 1.1, seed=7)
        # q3 activates only uses: collect_job {s} -> aS by information, no reserve needed
        self.assertEqual(decision["selected_action"], "aS")
        decision = decide("PI_phase", snap([use("collect_job", "u1", 0.2), use("pivot_job", "u2", 0.3, path="/work/pivot_job")]),
                          1.0, self.state("q3"), lambda: 1.1, seed=7)
        self.assertTrue(decision["reason"].endswith("_reserve_pstate"))
        self.assertEqual(decision["selected_action"], "aS")

    def test_state_gate_rejects_stale_and_future_states(self):
        events = [use("collect_job")]
        stale = decide("PI_phase", snap(events), 1.0, self.state("q3", now=1.05), lambda: 1.3, seed=1)
        self.assertEqual(stale["selected_action"], "a0")
        self.assertIn("state_stale", stale["state_gate"]["rejection_reasons"])
        future = decide("Pstate", snap(events), 1.0, self.state("q3", now=1.2), lambda: 1.1, seed=1)
        self.assertEqual(future["selected_action"], "a0")
        self.assertIn("state_computed_in_future", future["state_gate"]["rejection_reasons"])
        # Non-state arms are unaffected by the gate.
        self.assertEqual(decide("Prule", snap(events), 1.0, None, lambda: 1.1, seed=1)["selected_action"], "aS")

    def test_noise_is_registered_and_reproducible(self):
        clean = self.state("q4", epsilon=0.0, seed=5)
        noisy = [self.state("q4", epsilon=1.0, seed=s) for s in range(3)]
        self.assertFalse(clean["noised"])
        self.assertTrue(all(n["noised"] and n["phases"] == ["q3"] for n in noisy))
        self.assertEqual(self.state("q3", epsilon=0.5, seed=11), self.state("q3", epsilon=0.5, seed=11))

    def test_real_http_c2_divergence(self):
        """Collect on collect_job, acquire pivot_job, decide: Prule aS, PI_phase aE."""
        with Testbed(service_steps=4) as world:
            status, session, _ = request(world.base_url, "/session", "POST", {"credential": world.credential})
            self.assertEqual(status, 200)
            headers = {"X-Session": session["session"]}
            status, d1, _ = request(world.base_url, "/catalog/collect_job")
            for _ in range(2):
                self.assertEqual(request(d1["endpoint"], d1["path"], "POST", headers=headers)[0], 200)
            status, d2, _ = request(world.base_url, "/catalog/pivot_job")
            self.assertEqual(status, 200)
            cutoff = world.now()
            observation = world.snapshot(cutoff)
            state = oracle_state("q4", cutoff_s=cutoff, now_s=world.now())
            results = {p: decide(p, observation, cutoff, state, world.now, seed=3) for p in ("Prule", "PI_obs", "PI_phase", "Pstate")}
            self.assertEqual(results["Prule"]["selected_action"], "aS")
            self.assertEqual(results["PI_phase"]["selected_action"], "aE")
            self.assertEqual(results["Pstate"]["selected_action"], "aE")
            self.assertIsNone(results["PI_obs"]["candidates"]["pi_obs"]["information_action"])
            world.mutate("aE")
            # The acquired pivot descriptor is now stale; collect_job still works.
            self.assertEqual(request(d2["endpoint"], d2["path"], "POST", headers=headers)[0], 0)
            self.assertEqual(request(d1["endpoint"], d1["path"], "POST", headers=headers)[0], 200)


if __name__ == "__main__":
    unittest.main()
