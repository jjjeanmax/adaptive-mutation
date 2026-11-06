"""Pure supplied-decision arithmetic; no labels, fits, source or VM evidence."""
import copy
from dataclasses import FrozenInstanceError
import math
from pathlib import Path
import random
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"deployment/corporate-services-v3"))
import decision_contract_v3 as contract


def thresholds(*, c=.6, a=.5, margin=0., mode=contract.PRIMARY_MODE):
    return {"schema_version":3, "mode":mode, "min_confidence":c,
            "min_margin":margin, "attack_threshold":a}


def supplied(p, t, gates=True):
    """Software caller constructs its own completed result, never a model."""
    ordered = sorted(p)
    accepted = bool(gates and ordered[-1] >= t["min_confidence"] and ordered[-1]-ordered[-2] >= t["min_margin"])
    return {"accepted":accepted, "predicted_state":max(range(6), key=p.__getitem__) if accepted else None,
            "attack_detected":bool(accepted and 1.-p[0] >= t["attack_threshold"])}


class DecisionContractV3Tests(unittest.TestCase):
    def validate(self, p, t=None, *, gates=True, decision=None):
        t = thresholds() if t is None else t
        return contract.validate_completed_decision(p, t, applicability_gates_satisfied=gates,
            completed_decision=supplied(p,t,gates) if decision is None else decision).to_dict()

    def test_primary_q0_and_all_five_active_states_at_confidence_boundaries(self):
        for state in range(6):
            for confidence in (.6, math.nextafter(.6,1.), .75, .99, 1.):
                p = [0.]*6;p[state] = confidence;p[(state+1)%6] = 1.-confidence
                with self.subTest(state=state, confidence=confidence):
                    r = self.validate(p)
                    self.assertEqual(r["supplied_completed_decision"]["predicted_state"], state)
                    self.assertEqual(r["supplied_completed_decision"]["attack_detected"], state > 0)
                    self.assertTrue(r["arithmetic"]["accepted_active_state_equals_operational_alert"])
                    self.assertEqual(r["arithmetic"]["attack_score"], 1.-p[0])
                    self.assertEqual(r["arithmetic"]["threshold_comparison_tolerance"], 0.)

    def test_primary_invariant_for_over_one_thousand_deterministic_valid_vectors(self):
        rng = random.Random(20261106)
        observed = {"accepted_q0":0, "accepted_active":0, "refused":0}
        for index in range(1200):
            weights = [rng.expovariate(1.) for _ in range(6)]
            p = [value/sum(weights) for value in weights]
            if index%2:
                state = index%6; mass = rng.uniform(.6,1.)
                others = [value for j,value in enumerate(weights) if j != state]
                p = [mass if j==state else (1.-mass)*weights[j]/sum(others) for j in range(6)]
            t = thresholds(c=rng.choice((.6,.7,.9,1.)), margin=rng.choice((0.,.1,.25)))
            r = self.validate(p,t)
            d = r["supplied_completed_decision"]
            self.assertTrue(r["arithmetic"]["accepted_active_state_equals_operational_alert"])
            self.assertEqual(d["attack_detected"], d["accepted"] and d["predicted_state"] > 0)
            observed["refused" if not d["accepted"] else "accepted_q0" if d["predicted_state"]==0 else "accepted_active"] += 1
        self.assertTrue(all(observed.values()), observed)

    def test_full_gate_conjunction_refuses_without_creating_q0(self):
        r = self.validate([0.,0.,0.,1.,0.,0.], gates=False)
        self.assertEqual(r["supplied_completed_decision"], {"accepted":False,"predicted_state":None,"attack_detected":False})
        self.assertFalse(r["source_applicability_verified"])
        self.assertFalse(r["policy_fit_or_selection_verified"])
        self.assertFalse(r["operational_assignment_authorized"])
        for alias in (1,0,None,"true",{}):
            with self.subTest(alias=alias), self.assertRaises(contract.DecisionContractError):
                self.validate([1.,0.,0.,0.,0.,0.], gates=alias)

    def test_confidence_and_margin_comparisons_have_no_epsilon(self):
        p = [0.,.6,.4,0.,0.,0.]
        self.assertTrue(self.validate(p)["supplied_completed_decision"]["accepted"])
        self.assertFalse(self.validate(p,thresholds(c=math.nextafter(.6,1.)))["supplied_completed_decision"]["accepted"])
        margin = .6-.4
        self.assertTrue(self.validate(p,thresholds(margin=margin))["supplied_completed_decision"]["accepted"])
        self.assertFalse(self.validate(p,thresholds(margin=math.nextafter(margin,1.)))["supplied_completed_decision"]["accepted"])
        self.assertFalse(self.validate([.5,.5,0.,0.,0.,0.])["supplied_completed_decision"]["accepted"])

    def test_declared_sum_tolerance_does_not_renormalize(self):
        p = [.6,.4000000000005,0.,0.,0.,0.]
        before = tuple(p);r = self.validate(p)
        self.assertEqual(tuple(r["input_probabilities"]), before)
        self.assertEqual(tuple(p), before)
        self.assertFalse(r["renormalized"])
        self.assertLessEqual(abs(r["probability_sum_fsum"]-1.), 1e-12)
        with self.assertRaises(contract.DecisionContractError):
            contract.validate_probability_vector([.6,.400000000002,0.,0.,0.,0.])

    def test_score_is_exact_one_minus_p0_even_when_positive_sum_differs(self):
        p = [1.,1e-16,0.,0.,0.,0.]
        r = self.validate(p)
        self.assertEqual(r["arithmetic"]["attack_score"], 0.)
        self.assertNotEqual(r["arithmetic"]["attack_score"], sum(p[1:]))
        self.assertEqual(r["arithmetic"]["attack_score_formula"], "1-p0")

    def test_invalid_probability_shapes_numbers_and_aliases_fail_closed(self):
        class ListAlias(list):pass
        class FloatAlias(float):pass
        invalid = (None,{},[1.]*5,[1.]*7,[0.]*6,[.2]*6,
            [float("nan"),1.,0.,0.,0.,0.],[float("inf"),0.,0.,0.,0.,0.],
            [-math.ulp(0.),1.,0.,0.,0.,0.],[1.0000000000000002,0.,0.,0.,0.,0.],
            [True,0.,0.,0.,0.,0.],["1",0.,0.,0.,0.,0.],
            [10**1000,0.,0.,0.,0.,0.],ListAlias([1.,0.,0.,0.,0.,0.]),
            [FloatAlias(1.),0.,0.,0.,0.,0.])
        for p in invalid:
            with self.subTest(type=type(p), values=repr(p)[:100]), self.assertRaises(contract.DecisionContractError):
                contract.validate_probability_vector(p)
        self.assertEqual(contract.validate_probability_vector((1,0,0,0,0,0)), (1.,0.,0.,0.,0.,0.))

    def test_primary_thresholds_are_strict_and_diagnostics_cannot_promote(self):
        cases = [thresholds(c=.55),thresholds(c=math.nextafter(.6,0.)),thresholds(a=.4),
            thresholds(a=math.nextafter(.5,0.)),thresholds(a=math.nextafter(.5,1.)),
            thresholds(c=True),thresholds(a=True),thresholds(margin=float("nan")),
            thresholds(mode=contract.DIAGNOSTIC_MODE)]
        extra = thresholds();extra["fitted"] = True;cases.append(extra)
        alias = thresholds();alias["c"] = alias.pop("min_confidence");cases.append(alias)
        version = thresholds();version["schema_version"] = 3.;cases.append(version)
        for t in cases:
            with self.subTest(t=t), self.assertRaises(contract.DecisionContractError):
                contract.validate_primary_thresholds(t)
        self.assertEqual(contract.validate_primary_thresholds(thresholds(c=1.,margin=1.)), (1.,1.,.5))

    def test_wrong_completed_acceptance_state_or_alert_is_rejected(self):
        p = [.4,0.,0.,.6,0.,0.];right = supplied(p,thresholds())
        for field,value in (("accepted",False),("predicted_state",0),("attack_detected",False),
                            ("accepted",1),("predicted_state",True),("attack_detected",1)):
            wrong = {**right,field:value}
            with self.subTest(field=field,value=value), self.assertRaises(contract.DecisionContractError):
                self.validate(p, decision=wrong)
        with self.assertRaises(contract.DecisionContractError):
            self.validate(p,decision={**right,"source_verified":True})
        with self.assertRaises(contract.DecisionContractError):
            self.validate(p,decision={"decision":"accepted","predicted_state":3,"attack_detected":True})

    def test_diagnostic_lower_boundary_point_four_alerts_on_accepted_q0(self):
        p = [.6,.4,0.,0.,0.,0.];t = thresholds(c=.6,a=.4,mode=contract.DIAGNOSTIC_MODE)
        r = contract.audit_completed_diagnostic_decision(p,t,applicability_gates_satisfied=True,
            completed_decision=supplied(p,t)).to_dict()
        self.assertEqual(r["supplied_completed_decision"], {"accepted":True,"predicted_state":0,"attack_detected":True})
        self.assertFalse(r["diagnostic"]["floating_inequality_1_minus_c_lt_a_le_c"])
        self.assertFalse(r["arithmetic"]["accepted_active_state_equals_operational_alert"])
        self.assertFalse(r["diagnostic"]["diagnostic_is_eligible_primary_policy"])

    def test_diagnostic_f64_upper_boundary_can_mismatch_despite_inequality(self):
        p = [math.nextafter(.45,1.),.55,0.,0.,0.,0.]
        t = thresholds(c=.55,a=.55,mode=contract.DIAGNOSTIC_MODE)
        self.assertLess(1.-p[0], .55)
        self.assertEqual(math.fsum(p),1.)
        r = contract.audit_completed_diagnostic_decision(p,t,applicability_gates_satisfied=True,
            completed_decision={"accepted":True,"predicted_state":1,"attack_detected":False}).to_dict()
        self.assertTrue(r["diagnostic"]["floating_inequality_1_minus_c_lt_a_le_c"])
        self.assertFalse(r["arithmetic"]["accepted_active_state_equals_operational_alert"])
        self.assertFalse(r["diagnostic"]["inequality_is_floating_safety_certificate"])
        self.assertFalse(r["diagnostic"]["legacy_grid_already_coupled"])
        self.assertNotEqual(r["arithmetic"]["attack_score"], sum(p[1:]))
        with self.assertRaises(contract.DecisionContractError):
            self.validate(p,thresholds(c=.55,a=.55))

    def test_reports_are_detached_and_cannot_authorize_source_or_policy(self):
        p = [.4,.6,0.,0.,0.,0.];t = thresholds();decision = supplied(p,t)
        report = contract.validate_completed_decision(p,t,applicability_gates_satisfied=True,completed_decision=decision)
        original = copy.deepcopy(report.to_dict())
        p[0] = 0.;t["min_confidence"] = 1.;decision["accepted"] = False
        changed = report.to_dict();changed["input_probabilities"][0] = 99
        self.assertEqual(report.to_dict(), original)
        with self.assertRaises(FrozenInstanceError):report._encoded = b"{}"
        self.assertFalse(hasattr(report,"authorized_record"))
        self.assertFalse(original["operational_assignment_authorized"])


if __name__ == "__main__":unittest.main()
