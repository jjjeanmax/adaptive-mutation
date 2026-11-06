"""Pure arithmetic validation of caller-completed six-state decisions.

No source evidence, applicability, model fit, calibration, policy selection or
operational assignment is established here. In particular, a caller's gate
boolean is an assertion to check arithmetically, not a source-authority token.
The primary prospective mode fixes a=.5 and requires c>=.6; thresholds must
still be selected independently on POLICY under the separate future contract.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import math

SCHEMA_VERSION = 3
PRIMARY_MODE = "primary_operational_arithmetic_v3"
DIAGNOSTIC_MODE = "diagnostic_arithmetic_only_v3"
REPORT_KIND = "completed_decision_arithmetic_validation_v3"
SUM_TOLERANCE = 1e-12
_THRESHOLD_FIELDS = frozenset({"schema_version", "mode", "min_confidence", "min_margin", "attack_threshold"})
_DECISION_FIELDS = frozenset({"accepted", "predicted_state", "attack_detected"})


class DecisionContractError(ValueError):
    def __init__(self, reason):
        self.reason = reason
        super().__init__(reason)


def _need(condition, reason):
    if not condition:
        raise DecisionContractError(reason)


def _closed(value, fields, reason):
    _need(type(value) is dict and all(type(key) is str for key in value) and set(value) == fields, reason)


def _unit_number(value):
    _need(type(value) in (int, float), "builtin_probability_or_threshold_number_required")
    # Range first also rejects arbitrary-size integers without float overflow.
    _need(0 <= value <= 1, "finite_unit_interval_number_required")
    result = float(value)
    _need(math.isfinite(result), "finite_unit_interval_number_required")
    return result


def validate_probability_vector(probabilities):
    """Copy six finite builtin numbers; never clip, normalize or change mass."""
    _need(type(probabilities) in (list, tuple) and len(probabilities) == 6,
          "exact_six_probability_values_required")
    values = tuple(_unit_number(value) for value in probabilities)
    _need(abs(math.fsum(values)-1.0) <= SUM_TOLERANCE, "probability_sum_outside_declared_tolerance")
    return values


def _thresholds(value, mode):
    _closed(value, _THRESHOLD_FIELDS, "closed_declared_arithmetic_thresholds_required")
    _need(type(value["schema_version"]) is int and value["schema_version"] == SCHEMA_VERSION
          and type(value["mode"]) is str and value["mode"] == mode, "explicit_arithmetic_mode_required")
    c, m, a = (_unit_number(value[name]) for name in ("min_confidence", "min_margin", "attack_threshold"))
    if mode == PRIMARY_MODE:
        _need(c >= .6, "primary_confidence_at_least_point_six_required")
        _need(a == .5, "primary_attack_threshold_exact_point_five_required")
    return c, m, a


def validate_primary_thresholds(thresholds):
    """Validate declared math parameters; this does not mint a fitted policy."""
    return _thresholds(thresholds, PRIMARY_MODE)


@dataclass(frozen=True)
class DecisionArithmeticValidationV3:
    """Detached arithmetic report; publicly constructible, never authority."""
    _encoded: bytes

    def to_dict(self):
        return json.loads(self._encoded)


def _validate_completed(probabilities, thresholds, *, mode, applicability_gates_satisfied, completed_decision):
    values = validate_probability_vector(probabilities)
    c, m, a = _thresholds(thresholds, mode)
    _need(type(applicability_gates_satisfied) is bool, "explicit_unverified_gate_boolean_required")
    _closed(completed_decision, _DECISION_FIELDS, "closed_caller_completed_decision_required")
    _need(type(completed_decision["accepted"]) is bool and type(completed_decision["attack_detected"]) is bool,
          "strict_completed_decision_booleans_required")
    state = completed_decision["predicted_state"]
    _need(state is None or type(state) is int and 0 <= state < 6, "integer_state_or_unknown_required")
    ordered = sorted(values)
    confidence, margin = ordered[-1], ordered[-1]-ordered[-2]
    # The formula is intentionally EXACTLY the parent 1-p0 expression.
    # In floating point it need not equal sum(values[1:]); do not substitute.
    attack_score = 1.0-values[0]
    candidate = max(range(6), key=values.__getitem__)
    accepted = applicability_gates_satisfied and confidence >= c and margin >= m
    expected_state = candidate if accepted else None
    alert = bool(accepted and attack_score >= a)
    _need(completed_decision["accepted"] == accepted, "completed_acceptance_inconsistent")
    _need(state == expected_state, "completed_state_inconsistent")
    _need(completed_decision["attack_detected"] == alert, "completed_alert_inconsistent")
    coherent = alert == bool(accepted and candidate > 0)
    if mode == PRIMARY_MODE:
        _need(coherent, "primary_active_state_alert_invariant_failed")
    record = {
        "schema_version": SCHEMA_VERSION, "kind": REPORT_KIND, "mode": mode,
        "validation_scope": "caller_completed_decision_arithmetic_only",
        "source_applicability_verified": False, "policy_fit_or_selection_verified": False,
        "operational_assignment_authorized": False,
        "input_probabilities": list(values), "probability_sum_fsum": math.fsum(values),
        "sum_tolerance": SUM_TOLERANCE, "renormalized": False,
        "declared_applicability_gates_satisfied": applicability_gates_satisfied,
        "declared_thresholds": {"min_confidence": c, "min_margin": m, "attack_threshold": a},
        "supplied_completed_decision": dict(completed_decision),
        "arithmetic": {"confidence": confidence, "margin": margin,
                       "attack_score": attack_score, "attack_score_formula": "1-p0",
                       "threshold_comparison_tolerance": 0.0,
                       "accepted_active_state_equals_operational_alert": coherent},
        "diagnostic": {
            "floating_inequality_1_minus_c_lt_a_le_c": bool(1.0-c < a <= c),
            "inequality_is_floating_safety_certificate": False,
            "diagnostic_is_eligible_primary_policy": False,
            "legacy_grid_already_coupled": False,
        },
    }
    return DecisionArithmeticValidationV3(json.dumps(record, sort_keys=True, separators=(",", ":"),
                                                    allow_nan=False).encode("utf-8"))


def validate_completed_decision(probabilities, thresholds, *, applicability_gates_satisfied, completed_decision):
    """Validate the supplied PRIMARY result, including the unchanged gates.

    The boolean must mean the caller's nonnumeric conjunction, including source,
    domain, freshness, OOD/support and artifact availability as applicable.
    It excludes numerical confidence/margin comparisons, which are checked here.
    This function cannot inspect those prerequisites or prove that assertion.
    """
    return _validate_completed(probabilities, thresholds, mode=PRIMARY_MODE,
                               applicability_gates_satisfied=applicability_gates_satisfied, completed_decision=completed_decision)


def audit_completed_diagnostic_decision(probabilities, thresholds, *, applicability_gates_satisfied, completed_decision):
    """Audit supplied hypothetical math, without primary-policy eligibility.

    The real-arithmetic inequality 1-c<a<=c is not itself an IEEE-754 safety
    certificate at its boundary. The audit reports the actual 1-p0 result and
    any state/alert mismatch; it never promotes diagnostic thresholds.
    """
    return _validate_completed(probabilities, thresholds, mode=DIAGNOSTIC_MODE,
                               applicability_gates_satisfied=applicability_gates_satisfied, completed_decision=completed_decision)
