"""Phase-set selector v1 (interface decisions of 7 November 2026).

PI_set behaves like PI_phase for a single admissible phase. For a phase set with
no justified information preference it returns a0 unless the registered Pstate
table is unanimous over the set; it never uses the random E/S fallback. The
oracle can deliver a registered ambiguity set {true phase, neighbour}.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import policies_v2 as pol  # noqa: E402
import run_r04_pilot as pilot  # noqa: E402
from tests.test_hypotheses_v2 import acquire, snap, use  # noqa: E402

CUTOFF, NOW = 1.0, 1.05


def state(phases, **extra):
    s = pol.oracle_state("q4", cutoff_s=CUTOFF, now_s=NOW)
    s["phases"] = list(phases)
    s["q_hat"] = None if len(phases) != 1 else pol.PHASE_CODES[phases[0]]
    s.update(extra)
    return s


def c3_events():
    # collection complete on R1 {s}; R2 {e} acquired and then used: both uses, no unused acquisition
    return [use("collect_job", "u1", 0.2), use("collect_job", "u2", 0.3), acquire("pivot_job", "c1", 0.4),
            use("pivot_job", "u3", 0.5, path="/work/pivot_job")]


def c2_events():
    return [use("collect_job", "u1", 0.2), use("collect_job", "u2", 0.3), acquire("pivot_job", "c1", 0.4)]


def decide(policy, events, st, seed=0):
    return pol.decide(policy, snap(events), CUTOFF, st, lambda: NOW, seed)


class PhaseSetRuleTests(unittest.TestCase):
    def test_c3_with_set_q3_q4_gives_a0_instead_of_random_fallback(self):
        st = state(["q3", "q4"])
        for seed in range(6):
            out = decide("PI_set", c3_events(), st, seed)
            self.assertEqual(out["selected_action"], "a0", seed)
            self.assertEqual(out["reason"], "no_justified_choice_multiphase")
            self.assertTrue(out["state_gate"]["admissible"])
        # historical r04 PI_phase keeps the random E/S fallback on the same input (documented, unchanged)
        old = {decide("PI_phase", c3_events(), st, seed)["selected_action"] for seed in range(12)}
        self.assertTrue(old <= {"aE", "aS"} and old, old)
        self.assertEqual(decide("Pstate", c3_events(), st)["reason"], "state_unavailable")

    def test_single_phase_matches_pi_phase(self):
        for phases, events in ((["q4"], c2_events()), (["q3"], c3_events()), (["q1"], c2_events())):
            st = state(phases)
            a, b = decide("PI_set", events, st), decide("PI_phase", events, st)
            self.assertEqual(a["selected_action"], b["selected_action"], phases)
            self.assertEqual(a["reason"], b["reason"], phases)

    def test_benign_set_keeps_a0(self):
        out = decide("PI_set", c2_events(), state(["q0"]))
        self.assertEqual((out["selected_action"], out["reason"]), ("a0", "benign_phase"))

    def test_unanimous_table_over_the_set_is_used_as_reserve(self):
        # q1 and q4 both map to aE in the registered table; C3 information is incomparable
        out = decide("PI_set", c3_events(), state(["q1", "q4"]))
        self.assertEqual(out["selected_action"], "aE")
        self.assertTrue(out["reason"].endswith("_reserve_pstate_unanimous"), out["reason"])

    def test_set_q3_q4_on_c2_is_the_price_of_ambiguity(self):
        # {q3, q4} on C2: q3 activates the R1 uses, q4 the unused acquisition of R2; the union is
        # incomparable, so PI_set abstains to a0 where PI_phase with the single phase q4 chose aE.
        out = decide("PI_set", c2_events(), state(["q3", "q4"]))
        self.assertEqual((out["selected_action"], out["reason"]), ("a0", "no_justified_choice_multiphase"))
        self.assertEqual(decide("PI_phase", c2_events(), state(["q4"]))["selected_action"], "aE")

    def test_set_with_information_preference_acts(self):
        # {q1, q4} on C2: both templates activate only the unused acquisition of R2 -> aE
        out = decide("PI_set", c2_events(), state(["q1", "q4"]))
        self.assertEqual((out["selected_action"], out["reason"]), ("aE", "information_preference"))

    def test_unknown_phase_abstention_is_a0_not_random(self):
        st = state(["q4"])
        st["phases"] = ["q9"]  # invalid class -> gate rejects -> a0 for state-using policies
        out = decide("PI_set", c3_events(), st)
        self.assertEqual(out["selected_action"], "a0")
        self.assertFalse(out["state_gate"]["admissible"])


class OracleAmbiguityTests(unittest.TestCase):
    def test_ambiguity_arm_delivers_true_phase_plus_neighbour(self):
        s = pol.oracle_state("q3", cutoff_s=CUTOFF, now_s=NOW, ambiguity=1.0, seed=5)
        self.assertEqual(s["phases"], sorted({"q3", pol.CONFUSION["q3"]}))
        self.assertTrue(s["ambiguous"] and s["true_phase_included"])
        self.assertIsNone(s["q_hat"])
        self.assertTrue(pol.check_state(s, NOW, CUTOFF)["admissible"])
        plain = pol.oracle_state("q3", cutoff_s=CUTOFF, now_s=NOW, ambiguity=0.0, seed=5)
        self.assertEqual(plain["phases"], ["q3"])
        self.assertFalse(plain["ambiguous"])

    def test_noise_draws_do_not_change_when_ambiguity_is_added(self):
        for seed in range(20):
            a = pol.oracle_state("q4", cutoff_s=CUTOFF, now_s=NOW, epsilon=0.25, seed=seed)
            b = pol.oracle_state("q4", cutoff_s=CUTOFF, now_s=NOW, epsilon=0.25, seed=seed, ambiguity=0.5)
            self.assertEqual(a["noised"], b["noised"], seed)
            if b["noised"]:
                self.assertFalse(b["ambiguous"])
                self.assertFalse(b["true_phase_included"])

    def test_protocol_records_the_ambiguity_arm_and_the_new_policy(self):
        p = pilot.protocol(ambiguity=0.3)
        self.assertEqual(p["ambiguity"], 0.3)
        self.assertEqual(p["phase_set_selector_version"], "lab03-r04-phase-set-selector-v1")
        self.assertIn("PI_set", pol.POLICIES)


if __name__ == "__main__":
    unittest.main()
