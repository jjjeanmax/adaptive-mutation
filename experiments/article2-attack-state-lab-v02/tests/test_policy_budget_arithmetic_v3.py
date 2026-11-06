"""Synthetic arithmetic regressions, not POLICY observations or model fits."""
import copy
from dataclasses import FrozenInstanceError
import math
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"deployment/corporate-services-v3"))
import decision_contract_v3 as decisions
import policy_budget_arithmetic_v3 as budget


def thresholds(c=.6, margin=0.):
    return {"schema_version": 3, "mode": decisions.PRIMARY_MODE,
            "min_confidence": c, "min_margin": margin, "attack_threshold": .5}


def key(sid="s1", **changes):
    return {"run_id": "run", "reference_clock_id": "clock", "run_origin_epoch": 100.,
        "source_family": "api", "source_asset_id": "INTERNAL", "source_boot_id": "boot",
        "source_producer_id": "producer", "public_entity_id": "opaque-entity",
        "server_session_id": sid, "target_scope_id": "DMZ.API", **changes}


def session(sid="s1", role=budget.BENIGN, **changes):
    return {"session_key": key(sid), "observation_start_epoch": 100., "observation_end_epoch": 10000.,
        "declared_role": role, "declared_component_id": "component-"+sid, "source_status_codes": [], **changes}


def supplied(p, t, gates):
    if p is None:return {"accepted": False, "predicted_state": None, "attack_detected": False}
    ordered = sorted(p)
    accepted = bool(gates and ordered[-1] >= t["min_confidence"] and ordered[-1]-ordered[-2] >= t["min_margin"])
    return {"accepted": accepted, "predicted_state": max(range(6), key=p.__getitem__) if accepted else None,
            "attack_detected": bool(accepted and 1.-p[0] >= .5)}


def item(index=0, sid="s1", truth=0, p=None, *, missing=False, gates=True, t=None, **changes):
    t = thresholds() if t is None else t
    p = None if missing else [1., 0., 0., 0., 0., 0.] if p is None else p
    return {"item_id": "item-"+str(index), "session_key": key(sid), "decision_epoch": 102.+2*index,
        "ground_truth": truth, "declared_component_id": "component-"+sid,
        "probabilities": p, "applicability_gates_satisfied": gates,
        "completed_decision": supplied(p, t, gates), "reason_codes": [], **changes}


class PolicyBudgetArithmeticV3Tests(unittest.TestCase):
    def audit(self, items, roster, *, complete=True, t=None, **changes):
        return budget.assess_completed_policy_candidate(items, roster, thresholds() if t is None else t,
            partition="policy", declared_roster_complete=complete, **changes).to_dict()

    def test_same_two_percent_window_FPR_can_be_twenty_or_two_percent_sessions(self):
        roster = [session("s"+str(s)) for s in range(100)]
        results = []
        for spread in (True, False):
            rows = []
            for s in range(100):
                for w in range(10):
                    alert = s < 20 and w == 0 if spread else s < 2
                    rows.append(item(10*s+w, "s"+str(s), p=[.1,.9,0.,0.,0.,0.] if alert else None))
            result = self.audit(rows, roster);results.append(result)
            self.assertEqual(result["window_cap"]["numerator"], 20)
            self.assertEqual(result["window_cap"]["denominator"], 1000)
            self.assertEqual(result["window_cap"]["empirical_fraction"], .02)
            self.assertTrue(result["window_cap"]["satisfied"])
        self.assertEqual(results[0]["full_benign_session_cap"]["empirical_fraction"], .20)
        self.assertFalse(results[0]["both_empirical_caps_satisfied"])
        self.assertEqual(results[1]["full_benign_session_cap"]["empirical_fraction"], .02)
        self.assertTrue(results[1]["both_empirical_caps_satisfied"])

    def test_exact_session_cap_boundary_no_rounded_ratio_or_epsilon(self):
        row = item(p=[.1,.9,0.,0.,0.,0.])
        for n, expected in ((19, False), (20, True), (21, True)):
            roster = [session()]+[session("extra"+str(s)) for s in range(n-1)]
            with self.subTest(sessions=n):
                result = self.audit([row], roster)
                self.assertEqual(result["full_benign_session_cap"]["satisfied"], expected)
                self.assertEqual(result["full_benign_session_cap"]["denominator"], n)
                self.assertEqual(result["summary"]["zero_observation_benign_sessions"], n-1)
                self.assertFalse(result["window_cap"]["satisfied"])

    def test_exact_window_cap_boundary_is_separate_from_session_cap(self):
        for n, expected in ((19, False), (20, True), (21, True)):
            rows = [item(i, p=[.1,.9,0.,0.,0.,0.] if i == 0 else None) for i in range(n)]
            with self.subTest(windows=n):
                r = self.audit(rows, [session()])
                self.assertEqual(r["window_cap"]["satisfied"], expected)
                self.assertFalse(r["full_benign_session_cap"]["satisfied"])

    def test_known_state_support_and_selective_risk_include_refusal_as_lost_coverage(self):
        rows, roster = [], []
        for q in range(6):
            p = [0.]*6;p[q] = 1.
            rows.append(item(q, "q"+str(q), truth=q, p=p))
            roster.append(session("q"+str(q), role=budget.BENIGN if q == 0 else "not_confirmed_full_benign"))
        rows.append(item(6, "q3", truth=3, p=[0.,0.,0.,0.,1.,0.]))
        rows.append(item(7, "q5", truth=5, missing=True))
        r = self.audit(rows, roster)
        self.assertEqual(r["summary"]["known_GT_windows"], 8)
        self.assertEqual(r["summary"]["accepted_known_GT_windows"], 7)
        self.assertEqual(r["summary"]["accepted_known_GT_errors"], 1)
        self.assertEqual(r["summary"]["known_window_coverage"], 7/8)
        self.assertEqual(r["summary"]["empirical_selective_risk"], 1/7)
        self.assertEqual(r["summary"]["declared_known_GT_component_count"], 6)
        self.assertEqual(r["per_state_window_support"]["3"],
            {"known_windows": 2, "accepted": 2, "correct": 1, "declared_component_count": 1})
        self.assertEqual(r["per_state_window_support"]["5"],
            {"known_windows": 2, "accepted": 1, "correct": 1, "declared_component_count": 1})

    def test_refusals_missing_distributions_and_unknown_GT_keep_correct_denominators(self):
        rows = [item(0, missing=True, reason_codes=["distribution_unavailable"]),
            item(1, "s2", truth=2, gates=False, p=[0.,0.,1.,0.,0.,0.], reason_codes=["ood"]),
            item(2, "s3", truth=None, p=[.1,.9,0.,0.,0.,0.])]
        roster = [session(), session("s2", role="not_confirmed_full_benign"), session("s3"),
                  session("empty", source_status_codes=["source_failed"])]
        r = self.audit(rows, roster)
        self.assertEqual(r["summary"]["known_GT_windows"], 2)
        self.assertEqual(r["summary"]["accepted_known_GT_windows"], 0)
        self.assertEqual(r["summary"]["known_window_coverage"], 0.)
        self.assertIsNone(r["summary"]["empirical_selective_risk"])
        self.assertEqual(r["window_cap"]["denominator"], 1)
        self.assertEqual(r["full_benign_session_cap"]["denominator"], 3)
        self.assertEqual(r["full_benign_session_cap"]["numerator"], 1)
        self.assertEqual(r["summary"]["all_refusal_observed_benign_sessions"], 1)
        self.assertEqual(r["summary"]["zero_observation_benign_sessions"], 1)
        self.assertEqual(r["reason_code_item_counts"], {"distribution_unavailable": 1, "ood": 1})
        self.assertEqual(r["session_accounting"][-1]["source_status_codes"], ["source_failed"])
        self.assertEqual(r["per_state_window_support"]["2"]["correct"], 0)

    def test_empty_sessions_do_not_establish_healthy_observation_or_whole_policy(self):
        r = self.audit([], [session()])
        self.assertTrue(r["full_benign_session_cap"]["satisfied"])
        self.assertEqual(r["full_benign_session_cap"]["empirical_fraction"], 0.)
        self.assertIsNone(r["window_cap"]["satisfied"])
        self.assertIsNone(r["both_empirical_caps_satisfied"])
        self.assertEqual(r["summary"]["benign_session_acceptance_coverage"], 0.)
        self.assertFalse(r["limits"]["healthy_observation_inferred_from_empty_or_refused_session"])
        self.assertFalse(r["limits"]["caps_alone_establish_eligible_policy"])

    def test_no_benign_denominator_is_unavailable_not_zero_risk(self):
        r = self.audit([item()], [session(role="unknown")])
        self.assertEqual(r["window_cap"]["denominator"], 1)
        self.assertEqual(r["full_benign_session_cap"]["denominator"], 0)
        self.assertIsNone(r["full_benign_session_cap"]["empirical_fraction"])
        self.assertIsNone(r["full_benign_session_cap"]["satisfied"])
        self.assertIsNone(r["both_empirical_caps_satisfied"])
        self.assertEqual(r["summary"]["unknown_role_sessions"], 1)

    def test_incomplete_external_roster_keeps_descriptive_fraction_but_no_cap_claim(self):
        r = self.audit([item()], [session()], complete=False)
        self.assertEqual(r["full_benign_session_cap"]["empirical_fraction"], 0.)
        self.assertFalse(r["full_benign_session_cap"]["arithmetically_available"])
        self.assertIsNone(r["full_benign_session_cap"]["satisfied"])
        self.assertIsNone(r["both_empirical_caps_satisfied"])

    def test_all_ten_key_fields_distinguish_sessions_with_equal_SID(self):
        # Each mutation changes the registered key, even with the same SID.
        for name in budget.SESSION_FIELDS:
            with self.subTest(field=name):
                changed = key();changed[name] = 99. if name == "run_origin_epoch" else "native" if name == "source_family" else "another"
                roster = [session(), session(session_key=changed)]
                row = item(1, session_key=changed)
                r = self.audit([item(), row], roster)
                self.assertEqual(r["summary"]["roster_sessions"], 2)
                self.assertEqual(r["full_benign_session_cap"]["denominator"], 2)

    def test_unresolved_SID_refusal_remains_a_known_window_without_minting_a_session(self):
        row = item(gates=False, session_key=None, truth=4)
        r = self.audit([row], [session()])
        self.assertEqual(r["summary"]["known_GT_windows"], 1)
        self.assertEqual(r["summary"]["unresolved_session_items"], 1)
        self.assertEqual(r["summary"]["accepted_known_GT_windows"], 0)
        self.assertEqual(r["summary"]["zero_observation_roster_sessions"], 1)
        row["applicability_gates_satisfied"] = True
        with self.assertRaisesRegex(budget.BudgetArithmeticError, "unresolved_public_session"):
            self.audit([row], [session()])

    def test_missing_probabilities_cannot_hide_an_accepted_state_or_alert(self):
        for completed in ({"accepted": True, "predicted_state": 0, "attack_detected": False},
                          {"accepted": False, "predicted_state": None, "attack_detected": True},
                          {"accepted": 0, "predicted_state": None, "attack_detected": False}):
            with self.subTest(completed=completed), self.assertRaises(budget.BudgetArithmeticError):
                self.audit([item(missing=True, completed_decision=completed)], [session()])

    def test_existing_primary_math_checks_every_available_supplied_decision(self):
        cases = [item(p=[.4,.6,0.,0.,0.,0.], completed_decision={"accepted": True,"predicted_state":1,"attack_detected":False}),
            item(p=[float("nan"),0.,0.,0.,0.,0.]),
            item(p=[.2]*6), item(p=[True,0.,0.,0.,0.,0.]),
            item(applicability_gates_satisfied=1)]
        for row in cases:
            with self.subTest(row=row), self.assertRaises(ValueError):self.audit([row], [session()])
        # Exact threshold comparison, not an epsilon-acceptance adjustment.
        p = [0.,.6,.4,0.,0.,0.];t = thresholds(c=math.nextafter(.6, 1.))
        r = self.audit([item(p=p, t=t)], [session()], t=t)
        self.assertEqual(r["summary"]["accepted_items"], 0)

    def test_diagnostic_free_thresholds_or_non_POLICY_aliases_cannot_promote(self):
        for mode in ("train", "calibration", "test", "POLICY", True):
            with self.subTest(partition=mode), self.assertRaises(budget.BudgetArithmeticError):
                budget.assess_completed_policy_candidate([], [], thresholds(), partition=mode, declared_roster_complete=True)
        t = thresholds();t["attack_threshold"] = .4
        with self.assertRaises(decisions.DecisionContractError):self.audit([], [], t=t)
        for complete in (1, "true", None):
            with self.assertRaises(budget.BudgetArithmeticError):self.audit([], [], complete=complete)

    def test_full_benign_role_cannot_coexist_with_hard_active_GT(self):
        with self.assertRaisesRegex(budget.BudgetArithmeticError, "hard_active_window_GT"):
            self.audit([item(truth=3)], [session()])

    def test_half_open_observation_scope_uses_anchor_not_preceding_window_overlap(self):
        roster = [session(observation_start_epoch=104., observation_end_epoch=106.)]
        self.audit([item(decision_epoch=104.)], roster)
        for anchor in (102., math.nextafter(104.,0.), 106., math.nextafter(106.,math.inf)):
            with self.subTest(anchor=anchor), self.assertRaisesRegex(budget.BudgetArithmeticError, "decision_anchor_outside"):
                self.audit([item(decision_epoch=anchor)], roster)

    def test_duplicates_renamed_ticks_missing_keys_component_aliases_and_extra_fields_refuse(self):
        cases = [([item(), item()], [session()]),
            ([item(), item(item_id="renamed")], [session()]),
            ([item()], [session(), session()]), ([item()], []),
            ([item(declared_component_id="other")], [session()]),
            ([item(extra=True)], [session()]), ([item()], [session(extra=True)])]
        for rows, roster in cases:
            with self.subTest(rows=rows,roster=roster), self.assertRaises(budget.BudgetArithmeticError):
                self.audit(rows, roster)
        for bad in (True, -1, float("inf"), float("nan"), 10**1000):
            with self.subTest(epoch=repr(bad)[:30]), self.assertRaises(budget.BudgetArithmeticError):
                self.audit([item(decision_epoch=bad)], [session()])
        bad_key = key();bad_key.pop("source_boot_id")
        with self.assertRaises(budget.BudgetArithmeticError):self.audit([], [session(session_key=bad_key)])
        for bad_truth in (True, "0", -1, 6, .0):
            with self.assertRaises(budget.BudgetArithmeticError):self.audit([item(truth=bad_truth)], [session()])

    def test_reports_inputs_digests_and_external_assertions_remain_detached(self):
        rows, roster, t = [item()], [session()], thresholds()
        saved = copy.deepcopy((rows,roster,t))
        report = budget.assess_completed_policy_candidate(rows,roster,t,partition="policy",declared_roster_complete=True)
        self.assertEqual((rows,roster,t), saved)
        original = report.to_dict();rows[0]["ground_truth"] = 5;roster[0]["source_status_codes"].append("changed")
        t["min_confidence"] = 1.;detached = report.to_dict();detached["summary"]["generated_items"] = 999
        self.assertEqual(report.to_dict(),original)
        with self.assertRaises(FrozenInstanceError):report._encoded = b"{}"
        self.assertFalse(hasattr(report,"authorized_record"))
        self.assertTrue(all(value is False for value in original["limits"].values()))
        r = self.audit([item(1)], [session()])
        self.assertNotEqual(r["input_digests"]["items_canonical_sha256"],original["input_digests"]["items_canonical_sha256"])


if __name__ == "__main__":unittest.main()
