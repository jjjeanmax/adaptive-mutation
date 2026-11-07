"""Phase-set selector v2: contract rules lab02-lab03-phase-set-rules-v1 (main 63de9ce).

Required regressions of the contract:
- several phases with q0 and otherwise actionable evidence still execute a0 (veto),
  with separate veto and information diagnostics, under benign and active truth;
- several phases without evidence and a unanimous Pstate table execute a0 in the
  primary profile; the separately registered PI_set_reserve keeps the reserve;
- C2/C3 ambiguity without an information basis executes a0, never a random action;
- a nonempty greatest-set tie uses the frozen tiebreaker and is not a unique preference;
- a single non-q0 phase keeps the declared PI_phase behaviour;
- stale or invalid input cannot be admitted by phase-set construction;
- exclusion of the true phase is a set error established by independent evaluation
  (true_phase_included is experiment diagnostics, not a refusal the working
  controller can recognise) and is never described as repaired by union.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import policies_v2 as pol  # noqa: E402
import run_r04_pilot as pilot  # noqa: E402
from tests.test_hypotheses_v2 import acquire, snap, use  # noqa: E402

CUTOFF, NOW = 1.0, 1.05


def state(phases):
    s = pol.oracle_state("q4", cutoff_s=CUTOFF, now_s=NOW)
    s["phases"] = list(phases)
    s["q_hat"] = pol.PHASE_CODES[phases[0]] if len(phases) == 1 else None
    return s


def c2_events():  # collection on R1 {s} done; R2 {e} acquired, not used
    return [use("collect_job", "u1", 0.2), use("collect_job", "u2", 0.3), acquire("pivot_job", "c1", 0.4)]


def c3_events():  # ... and R2 then used: two uses, no unused acquisition
    return c2_events() + [use("pivot_job", "u3", 0.5, path="/work/pivot_job")]


def c4_events():  # both_job {e, s} acquired, not used: D(aE) = D(aS)
    return [use("collect_job", "u1", 0.2), use("collect_job", "u2", 0.3), acquire("both_job", "c1", 0.4)]


def benign_events():  # legitimate client only: R1 acquired once and used
    return [acquire("collect_job", "c0", 0.1), use("collect_job", "u1", 0.2), use("collect_job", "u2", 0.3)]


def decide(policy, events, st, seed=0):
    return pol.decide(policy, snap(events), CUTOFF, st, lambda: NOW, seed)


class Q0VetoTests(unittest.TestCase):
    def test_q0_with_actionable_evidence_under_active_truth_withholds_aE(self):
        out = decide("PI_set", c2_events(), state(["q0", "q4"]))
        self.assertEqual((out["selected_action"], out["reason"]), ("a0", "benign_phase_possible"))
        rule = out["phase_set_rule"]
        self.assertTrue(rule["q0_veto"] and rule["information_basis_present"] and rule["unique_information_preference"])
        self.assertEqual(rule["information_rule_action"], "aE")  # the withheld action: cost of the veto
        self.assertEqual(rule["rules_id"], "lab02-lab03-phase-set-rules-v1")
        # the veto has priority over the reserve control too, and the historical PI_phase is unchanged
        self.assertEqual(decide("PI_set_reserve", c2_events(), state(["q0", "q4"]))["selected_action"], "a0")
        self.assertEqual(decide("PI_phase", c2_events(), state(["q0", "q4"]))["selected_action"], "aE")

    def test_q0_under_benign_truth_withholds_too(self):
        out = decide("PI_set", benign_events(), state(["q0", "q1"]))
        self.assertEqual((out["selected_action"], out["reason"]), ("a0", "benign_phase_possible"))
        self.assertEqual(decide("PI_set", benign_events(), state(["q0"]))["reason"], "benign_phase")

    def test_veto_is_by_membership_not_by_a_tail(self):
        out = decide("PI_set", c2_events(), state(["q4"]))  # a tail p(q0) > 0 is never delivered as a member
        self.assertEqual(out["selected_action"], "aE")
        self.assertFalse(out["phase_set_rule"]["q0_veto"])


class MultiphaseRuleTests(unittest.TestCase):
    def test_no_evidence_and_unanimous_table_is_a0_in_the_primary_profile(self):
        out = decide("PI_set", c3_events(), state(["q1", "q4"]))
        self.assertEqual((out["selected_action"], out["reason"]), ("a0", "no_justified_choice_multiphase"))
        self.assertFalse(out["phase_set_rule"]["information_basis_present"])
        ctl = decide("PI_set_reserve", c3_events(), state(["q1", "q4"]))
        self.assertEqual(ctl["selected_action"], "aE")
        self.assertTrue(ctl["reason"].endswith("_reserve_pstate_unanimous"))
        self.assertEqual(ctl["phase_set_rule"]["selector_version"], "lab03-r04-phase-set-selector-v2-unanimous-reserve")

    def test_c2_and_c3_ambiguity_without_basis_is_a0_not_random(self):
        for events in (c2_events(), c3_events()):
            for seed in range(6):
                out = decide("PI_set", events, state(["q3", "q4"]), seed)
                self.assertEqual((out["selected_action"], out["reason"]), ("a0", "no_justified_choice_multiphase"), seed)
        old = {decide("PI_phase", c3_events(), state(["q3", "q4"]), seed)["selected_action"] for seed in range(12)}
        self.assertTrue(old and old <= {"aE", "aS"})  # historical behaviour, retained and documented

    def test_greatest_set_tie_uses_the_frozen_tiebreaker(self):
        for phases in (["q4"], ["q1", "q4"]):
            seen = set()
            for seed in range(8):
                out = decide("PI_set", c4_events(), state(phases), seed)
                self.assertIn(out["selected_action"], ("aE", "aS"))
                self.assertEqual(out["reason"], "information_tie")
                rule = out["phase_set_rule"]
                self.assertTrue(rule["information_basis_present"])
                self.assertFalse(rule["unique_information_preference"])
                seen.add(out["selected_action"])
                # the frozen tiebreaker is reproducible: same seed, same action
                self.assertEqual(decide("PI_set", c4_events(), state(phases), seed)["selected_action"], out["selected_action"])
            self.assertEqual(seen, {"aE", "aS"}, phases)

    def test_single_non_q0_phase_matches_pi_phase(self):
        for phases, events in ((["q4"], c2_events()), (["q3"], c3_events()), (["q1"], c2_events()), (["q4"], c4_events())):
            a, b = decide("PI_set", events, state(phases)), decide("PI_phase", events, state(phases))
            self.assertEqual((a["selected_action"], a["reason"]), (b["selected_action"], b["reason"]), phases)
            c = decide("PI_set_reserve", events, state(phases))
            self.assertEqual(c["selected_action"], b["selected_action"], phases)

    def test_stale_or_invalid_input_is_not_admitted_by_set_construction(self):
        st = state(["q3", "q4"])
        out = pol.decide("PI_set", snap(c2_events()), CUTOFF, st, lambda: NOW + 5.0, 0)  # stale
        self.assertEqual(out["selected_action"], "a0")
        self.assertIn("state_stale", out["state_gate"]["rejection_reasons"])
        st["phases"] = ["q4", "q9"]  # unsupported class in the set
        out = decide("PI_set", c2_events(), st)
        self.assertEqual(out["selected_action"], "a0")
        self.assertIn("unknown_or_invalid_class", out["state_gate"]["rejection_reasons"])


class OracleArmsTests(unittest.TestCase):
    def test_q0_doubt_adds_q0_and_keeps_truth(self):
        s = pol.oracle_state("q4", cutoff_s=CUTOFF, now_s=NOW, q0_doubt=1.0, seed=3)
        self.assertEqual(s["phases"], ["q0", "q4"])
        self.assertTrue(s["q0_doubted"] and s["true_phase_included"])
        self.assertIsNone(s["q_hat"])
        self.assertTrue(pol.check_state(s, NOW, CUTOFF)["admissible"])
        both = pol.oracle_state("q3", cutoff_s=CUTOFF, now_s=NOW, ambiguity=1.0, q0_doubt=1.0, seed=3)
        self.assertEqual(both["phases"], ["q0", "q3", "q4"])

    def test_true_phase_exclusion_is_an_explicit_set_failure(self):
        s = pol.oracle_state("q4", cutoff_s=CUTOFF, now_s=NOW, epsilon=1.0, seed=1)
        self.assertEqual(s["phases"], ["q3"])
        self.assertFalse(s["true_phase_included"])
        self.assertFalse(s["ambiguous"])  # union never repairs a wrong singleton

    def test_arms_use_independent_seed_streams(self):
        for seed in range(20):
            a = pol.oracle_state("q4", cutoff_s=CUTOFF, now_s=NOW, epsilon=0.25, seed=seed)
            b = pol.oracle_state("q4", cutoff_s=CUTOFF, now_s=NOW, epsilon=0.25, ambiguity=0.5, q0_doubt=0.5, seed=seed)
            self.assertEqual(a["noised"], b["noised"], seed)

    def test_protocol_records_rules_and_policies(self):
        p = pilot.protocol(ambiguity=0.3, q0_doubt=0.2)
        self.assertEqual((p["ambiguity"], p["q0_doubt"]), (0.3, 0.2))
        self.assertEqual(p["phase_set_rules_id"], "lab02-lab03-phase-set-rules-v1")
        self.assertEqual(p["phase_set_selector_version"], "lab03-r04-phase-set-selector-v2")
        self.assertIn("PI_set", pol.POLICIES)
        self.assertIn("PI_set_reserve", pol.POLICIES)


if __name__ == "__main__":
    unittest.main()
