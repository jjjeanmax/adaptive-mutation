"""Opt-in r08 probability calibration and full-pipeline policy selection.

Inputs are six-state scores and independently verified applicability supplied by
the caller. This module never loads observations, changes source/native gates,
reads TEST, or updates a fitted model. The caller must bind artifacts to the
model/variant, preserve chronological partition isolation and retain unknown
truth outside these known-label calibration/policy arrays.

Temperature fitting is a held-out NLL optimization, not a deployment guarantee
or a correction of class-prior shift. Group minima are eligibility requirements,
not statistical power. Reported policy risks are empirical window risks; groups
are counted explicitly and correlated windows do not produce confidence bounds.
"""
from __future__ import annotations

import hashlib
import json
from numbers import Real
import re

import numpy as np
from scipy.optimize import minimize_scalar
from scipy.special import logsumexp


CLASSES = 6
MAX_SAMPLES = 200_000
REJECT_THRESHOLD = 1.000001
CALIBRATION_REQUIREMENTS = {
    "min_samples": 120,
    "min_groups": 30,
    "min_groups_per_state": 5,
    "temperature_bounds": [0.05, 20.0],
}
POLICY_REQUIREMENTS = {
    "min_samples": 120,
    "min_groups": 30,
    "min_accepted_groups": 30,
    "max_selective_risk": 0.10,
    "min_coverage": 0.70,
    "max_fpr": 0.05,
}
CONFIDENCE_GRID = (0., .5, .55, .6, .65, .7, .75, .8, .85, .9, .95, REJECT_THRESHOLD)
MARGIN_GRID = (0., .05, .1, .15, .2, .25, .3, .4, .5, REJECT_THRESHOLD)
CALIBRATION_KIND = "r08_final_score_temperature_calibration"
POLICY_KIND = "r08_full_applicability_selective_policy"


def _digest(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _protocol(value):
    if not _digest(value):
        raise ValueError("explicit protocol SHA256 required")
    return value


def _real(value):
    return isinstance(value, Real) and not isinstance(value, (bool, np.bool_)) and np.isfinite(value)


def _positive_integer(value):
    return isinstance(value, (int, np.integer)) and not isinstance(value, (bool, np.bool_)) and value > 0


def _matrix(values, *, probabilities=False):
    objects = np.asarray(values, dtype=object)
    if (objects.ndim != 2 or objects.shape[1] != CLASSES or
            not 0 < objects.shape[0] <= MAX_SAMPLES or
            not all(_real(item) for item in objects.flat)):
        raise ValueError("bounded finite numeric six-class matrix required; boolean scores refused")
    matrix = objects.astype(float)
    if not np.isfinite(matrix).all():
        raise ValueError("scores exceed the finite floating-point range")
    if probabilities and (np.any(matrix < 0) or np.any(matrix > 1) or
                          not np.allclose(matrix.sum(axis=1), 1., atol=1e-6, rtol=0)):
        raise ValueError("six-class probability rows must be normalized")
    return matrix


def _labels(values, samples):
    array = np.asarray(values, dtype=object)
    if (array.shape != (samples,) or
            any(not isinstance(item, (int, np.integer)) or isinstance(item, (bool, np.bool_))
                or not 0 <= item < CLASSES for item in array)):
        raise ValueError("exact integer q0-q5 labels required; unknown truth must remain separate")
    return array.astype(int)


def _groups(values, samples):
    if isinstance(values, (str, bytes)):
        raise ValueError("one explicit independent group identifier per sample required")
    array = np.asarray(values, dtype=object)
    if (array.shape != (samples,) or
            any(not isinstance(item, str) or not 0 < len(item) <= 512 or item.strip() != item
                or any(ord(c) < 32 for c in item) for item in array)):
        raise ValueError("bounded nonempty group identifiers required")
    return array.tolist()


def _group_fingerprints(groups):
    return sorted({hashlib.sha256(("r08-independent-group\0" + group).encode("utf-8")).hexdigest()
                   for group in groups})


def _mask(values, samples):
    array = np.asarray(values, dtype=object)
    if array.shape != (samples,) or any(not isinstance(item, (bool, np.bool_)) for item in array):
        raise ValueError("verified applicability must be an exact boolean mask")
    return array.astype(bool)


def _policy_scores(values, applicable):
    """Retain unavailable scores without inventing a posterior or deleting rows."""
    if isinstance(values, (str, bytes)) or len(values) != len(applicable):
        raise ValueError("one policy score vector or explicit unavailable value per row required")
    available = np.asarray([row is not None for row in values], dtype=bool)
    if np.any(applicable & ~available):
        raise ValueError("applicable policy row requires finite state probabilities")
    provided = [row for row in values if row is not None]
    matrix = _matrix(provided, probabilities=True) if provided else np.empty((0, CLASSES), dtype=float)
    return matrix, available


def _requirements(values, *, calibration):
    defaults = CALIBRATION_REQUIREMENTS if calibration else POLICY_REQUIREMENTS
    values = defaults if values is None else values
    if not isinstance(values, dict) or set(values) != set(defaults):
        raise ValueError("complete predeclared requirements required")
    output = {}
    for name, value in values.items():
        if name.startswith("min_") and name not in {"min_coverage"}:
            if not _positive_integer(value):
                raise ValueError("support minima must be positive integers")
            output[name] = int(value)
        elif name == "temperature_bounds":
            if (not isinstance(value, (tuple, list)) or len(value) != 2 or
                    not all(_real(item) for item in value) or not 0 < value[0] < 1 < value[1]):
                raise ValueError("finite temperature bounds surrounding identity required")
            output[name] = [float(value[0]), float(value[1])]
        else:
            if not _real(value) or not (0 < value <= 1 if name == "min_coverage" else 0 <= value < 1):
                raise ValueError("invalid empirical risk/coverage requirement")
            output[name] = float(value)
    return output


def _support(labels, groups):
    return {
        "samples": len(labels),
        "groups": len(set(groups)),
        "samples_per_state": {"q" + str(q): int(np.sum(labels == q)) for q in range(CLASSES)},
        "groups_per_state": {"q" + str(q): len({g for g, y in zip(groups, labels) if y == q})
                             for q in range(CLASSES)},
    }


def _log_probabilities(logits, temperature):
    with np.errstate(over="ignore", invalid="ignore"):
        centered = logits - np.max(logits, axis=1, keepdims=True)
        scaled = centered / temperature
    if not np.isfinite(scaled).all():
        raise ValueError("finite logit range after temperature scaling required")
    return scaled - logsumexp(scaled, axis=1, keepdims=True)


def _metrics(logits, labels, temperature):
    logp = _log_probabilities(logits, temperature)
    p = np.exp(logp)
    nll = float(-np.mean(logp[np.arange(len(labels)), labels]))
    brier = float(np.mean(np.sum((p - np.eye(CLASSES)[labels]) ** 2, axis=1)))
    if not np.isfinite([nll, brier]).all():
        raise ValueError("finite calibration objective required")
    return {"nll": nll, "multiclass_brier": brier}


def _artifact_sha256(artifact):
    raw = json.dumps(artifact, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def fit_temperature(logits, labels, *, group_ids, protocol_sha256, requirements=None):
    """Fit T on CALIBRATION final per-variant scores; never select a policy here.

    For a temporal model, the caller supplies log probabilities AFTER temporal
    filtering. Lower support requirements are permitted for explicit software
    fixtures; the research protocol owner must enforce the declared deployment
    requirements and bind each artifact to its originating model/variant.
    """
    protocol_sha256 = _protocol(protocol_sha256)
    requirements = _requirements(requirements, calibration=True)
    logits = _matrix(logits)
    labels = _labels(labels, len(logits))
    groups = _groups(group_ids, len(logits))
    support = _support(labels, groups)
    before = _metrics(logits, labels, 1.)
    artifact = {
        "schema_version": 1, "kind": CALIBRATION_KIND, "protocol_sha256": protocol_sha256,
        "status": "insufficient_support", "reason": "calibration_support_below_predeclared_minimum",
        "temperature": None, "requirements": requirements, "support": support,
        "group_sha256": _group_fingerprints(groups),
        "metrics": {"before": before, "after": None},
        "optimization": {"converged": False, "nfev": 0, "at_temperature_bound": None},
        "score_stage": "final_per_variant_after_temporal_filter",
        "interpretation": "Held-out NLL temperature fit; no class-prior correction or deployment guarantee.",
    }
    if (support["samples"] < requirements["min_samples"] or support["groups"] < requirements["min_groups"]
            or any(support["groups_per_state"]["q" + str(q)] < requirements["min_groups_per_state"]
                   for q in range(CLASSES))):
        return artifact
    lower, upper = requirements["temperature_bounds"]
    try:
        result = minimize_scalar(lambda log_t: _metrics(logits, labels, float(np.exp(log_t)))["nll"],
                                 method="bounded", bounds=(float(np.log(lower)), float(np.log(upper))),
                                 options={"xatol": 1e-8, "maxiter": 500})
        artifact["optimization"]["nfev"] = int(getattr(result, "nfev", 0))
        if not result.success or not _real(result.x):
            artifact.update(status="optimization_failed", reason="temperature_optimization_not_converged")
            return artifact
        temperature = float(np.exp(result.x))
        if not np.isfinite(temperature) or not lower <= temperature <= upper:
            artifact.update(status="optimization_failed", reason="temperature_optimization_invalid_result")
            return artifact
        after = _metrics(logits, labels, temperature)
    except (ArithmeticError, ValueError, FloatingPointError):
        artifact.update(status="optimization_failed", reason="temperature_optimization_numeric_failure")
        return artifact
    artifact["optimization"]["converged"] = True
    artifact["optimization"]["at_temperature_bound"] = bool(
        np.isclose(temperature, lower, rtol=1e-5) or np.isclose(temperature, upper, rtol=1e-5))
    if after["nll"] > before["nll"] + 1e-10:
        artifact.update(status="objective_not_improved", reason="temperature_nll_worse_than_identity")
        artifact["metrics"]["rejected_candidate"] = after
        return artifact
    artifact.update(status="fitted", reason="held_out_temperature_nll_fit", temperature=temperature)
    artifact["metrics"]["after"] = after
    return artifact


def _temperature_artifact(artifact, protocol_sha256):
    if (not isinstance(artifact, dict) or type(artifact.get("schema_version")) is not int or artifact.get("schema_version") != 1
            or artifact.get("kind") != CALIBRATION_KIND
            or artifact.get("protocol_sha256") != _protocol(protocol_sha256)):
        raise ValueError("matching r08 temperature artifact and protocol required")
    if not isinstance(artifact.get("requirements"), dict):
        raise ValueError("recorded calibration requirements required")
    requirements = _requirements(artifact.get("requirements"), calibration=True)
    fingerprints = artifact.get("group_sha256")
    if (not isinstance(fingerprints, list) or not fingerprints or
            not all(_digest(value) for value in fingerprints) or len(fingerprints) != len(set(fingerprints))):
        raise ValueError("calibration group fingerprint inventory required")
    support = _validate_support(artifact.get("support"), fingerprints)
    if artifact.get("status") not in {"fitted", "insufficient_support", "optimization_failed", "objective_not_improved"}:
        raise ValueError("known calibration status required")
    if artifact.get("status") == "fitted":
        temperature = artifact.get("temperature")
        if (not _real(temperature) or not requirements["temperature_bounds"][0] <= temperature <= requirements["temperature_bounds"][1]
                or artifact.get("optimization", {}).get("converged") is not True
                or support["samples"] < requirements["min_samples"] or support["groups"] < requirements["min_groups"]
                or any(value < requirements["min_groups_per_state"] for value in support["groups_per_state"].values())):
            raise ValueError("inconsistent fitted temperature artifact")
        metrics = artifact.get("metrics", {})
        for stage in ("before", "after"):
            values = metrics.get(stage)
            if (not isinstance(values, dict) or set(values) != {"nll", "multiclass_brier"}
                    or not all(_real(value) and value >= 0 for value in values.values())
                    or values["multiclass_brier"] > 2 + 1e-8):
                raise ValueError("finite fitted calibration metrics required")
        if metrics["after"]["nll"] > metrics["before"]["nll"] + 1e-10:
            raise ValueError("fitted temperature worsens its declared NLL")
    elif artifact.get("temperature") is not None:
        raise ValueError("unsuccessful calibration cannot expose an applicable temperature")
    return artifact


def _validate_support(value, fingerprints):
    if (not isinstance(value, dict) or set(value) != {"samples", "groups", "samples_per_state", "groups_per_state"}
            or not _positive_integer(value["samples"]) or value["samples"] > MAX_SAMPLES
            or not _positive_integer(value["groups"]) or value["groups"] > value["samples"]
            or value["groups"] != len(fingerprints)):
        raise ValueError("consistent sample/group support inventory required")
    states = {"q" + str(q) for q in range(CLASSES)}
    for name in ("samples_per_state", "groups_per_state"):
        if (not isinstance(value[name], dict) or set(value[name]) != states
                or any(not isinstance(count, int) or isinstance(count, bool) or count < 0 for count in value[name].values())):
            raise ValueError("exact six-state support counts required")
    if (sum(value["samples_per_state"].values()) != value["samples"]
            or any(value["groups_per_state"][q] > min(value["samples_per_state"][q], value["groups"])
                   for q in states)):
        raise ValueError("state support exceeds sample/group inventory")
    return value


def apply_temperature(logits, artifact, *, protocol_sha256):
    """Transform a matrix of FINAL scores; unsuccessful calibration is refused."""
    artifact = _temperature_artifact(artifact, protocol_sha256)
    if artifact["status"] != "fitted":
        raise ValueError("temperature calibration is not fitted")
    return np.exp(_log_probabilities(_matrix(logits), float(artifact["temperature"])))


def _attack_threshold(scores, labels, accepted, max_fpr):
    """Optimize empirical recall then FP then threshold, including abstained FN."""
    attack = labels > 0
    positives, negatives = int(np.sum(attack)), int(np.sum(~attack))
    chosen = {"threshold": REJECT_THRESHOLD, "tp": 0, "fp": 0, "fn": positives,
              "tn": negatives, "recall": 0., "fpr": 0.}
    order = np.argsort(-scores[accepted], kind="stable")
    ordered_scores, ordered_attack = scores[accepted][order], attack[accepted][order]
    if not len(order):
        return chosen
    tp = np.cumsum(ordered_attack, dtype=int)
    fp = np.cumsum(~ordered_attack, dtype=int)
    ends = np.r_[np.flatnonzero(ordered_scores[:-1] != ordered_scores[1:]), len(order)-1]
    best = (0, 0, REJECT_THRESHOLD)
    for index in ends:
        if fp[index] / negatives > max_fpr + 1e-12:
            continue
        candidate = (int(tp[index]), -int(fp[index]), float(ordered_scores[index]))
        if candidate > best:
            best = candidate
            chosen = {"threshold": float(ordered_scores[index]), "tp": int(tp[index]),
                      "fp": int(fp[index]), "fn": positives-int(tp[index]), "tn": negatives-int(fp[index]),
                      "recall": float(tp[index]/positives), "fpr": float(fp[index]/negatives)}
    return chosen


def select_policy(probabilities, labels, *, group_ids, applicability_mask, protocol_sha256,
                  calibration_artifact, requirements=None):
    """Select thresholds on POLICY only, AFTER verified applicability gates.

    Every known-truth window remains in coverage and binary denominators.
    Calibration group reuse is refused; complete identity/capture/campaign and
    chronology checks remain the cohort owner's responsibility.
    """
    protocol_sha256 = _protocol(protocol_sha256)
    calibration = _temperature_artifact(calibration_artifact, protocol_sha256)
    requirements = _requirements(requirements, calibration=False)
    try:
        samples = len(probabilities)
    except TypeError:
        raise ValueError("bounded policy score sequence required") from None
    if not 0 < samples <= MAX_SAMPLES:
        raise ValueError("bounded nonempty policy score sequence required")
    labels = _labels(labels, samples)
    groups = _groups(group_ids, samples)
    applicable = _mask(applicability_mask, samples)
    provided_probabilities, probability_available = _policy_scores(probabilities, applicable)
    fingerprints = _group_fingerprints(groups)
    if set(fingerprints) & set(calibration["group_sha256"]):
        raise ValueError("CALIBRATION and POLICY groups overlap")
    support = _support(labels, groups)
    artifact = {
        "schema_version": 1, "kind": POLICY_KIND, "protocol_sha256": protocol_sha256,
        "status": "insufficient_support", "reason": "policy_support_below_predeclared_minimum",
        "requirements": requirements, "support": support, "group_sha256": fingerprints,
        "calibration_artifact_sha256": _artifact_sha256(calibration),
        "rule": None, "metrics": None,
        "applicability": {"eligible_samples": int(np.sum(applicable)),
                          "ineligible_samples": int(np.sum(~applicable)),
                          "unavailable_probability_count": int(np.sum(~probability_available)),
                          "eligible_groups": len({g for g, value in zip(groups, applicable) if value})},
        "selection": {"confidence_grid": list(CONFIDENCE_GRID), "margin_grid": list(MARGIN_GRID),
                      "candidates_evaluated": 0},
        "interpretation": "Empirical full-pipeline POLICY constraints only; no confidence or deployment guarantee.",
    }
    if calibration["status"] != "fitted":
        artifact.update(status="uncalibrated", reason="temperature_calibration_not_fitted")
        return artifact
    if support["samples"] < requirements["min_samples"] or support["groups"] < requirements["min_groups"]:
        return artifact
    if not np.any(labels == 0) or not np.any(labels > 0):
        artifact.update(status="insufficient_support", reason="policy_requires_known_benign_and_attack_samples")
        return artifact
    # NaN/-1 are INTERNAL unavailable sentinels, not fabricated distributions or
    # q0 candidates. Only actually provided finite vectors are evaluated.
    confidence = np.full(samples, np.nan)
    margin = np.full(samples, np.nan)
    predicted = np.full(samples, -1, dtype=int)
    scores = np.full(samples, np.nan)
    if len(provided_probabilities):
        confidence[probability_available] = np.max(provided_probabilities, axis=1)
        ordered = np.sort(provided_probabilities, axis=1)
        margin[probability_available] = ordered[:, -1] - ordered[:, -2]
        predicted[probability_available] = np.argmax(provided_probabilities, axis=1)
        scores[probability_available] = 1. - provided_probabilities[:, 0]
    best, selected = None, None
    for c in CONFIDENCE_GRID:
        for m in MARGIN_GRID:
            artifact["selection"]["candidates_evaluated"] += 1
            accepted = applicable & (confidence >= c) & (margin >= m)
            count = int(np.sum(accepted))
            coverage = count / len(labels)
            accepted_groups = {g for g, value in zip(groups, accepted) if value}
            if not count or coverage < requirements["min_coverage"] or len(accepted_groups) < requirements["min_accepted_groups"]:
                continue
            wrong = accepted & (predicted != labels)
            risk = float(np.sum(wrong)/count)
            if risk > requirements["max_selective_risk"] + 1e-12:
                continue
            binary = _attack_threshold(scores, labels, accepted, requirements["max_fpr"])
            candidate = (coverage, -risk, binary["recall"], -binary["fpr"], -c, -m, -binary["threshold"])
            if best is None or candidate > best:
                best = candidate
                wrong_groups = {g for g, value in zip(groups, wrong) if value}
                metrics = {"known_truth_windows": len(labels), "accepted": count,
                           "abstained": len(labels)-count, "accepted_groups": len(accepted_groups),
                           "accepted_errors": int(np.sum(wrong)),
                           "coverage_known_truth": float(coverage), "empirical_selective_risk": risk,
                           "accepted_accuracy_known_truth": 1.-risk,
                           "correct_fraction_all_known_truth": float(np.sum(accepted & (predicted == labels))/len(labels)),
                           "groups_with_any_accepted_error": len(wrong_groups),
                           "empirical_accepted_group_any_error_fraction": len(wrong_groups)/len(accepted_groups),
                           "binary": binary}
                selected = ({"min_confidence": float(c), "min_margin": float(m),
                             "attack_threshold": binary["threshold"]}, metrics)
    if selected is None:
        artifact.update(status="no_feasible_policy", reason="full_applicability_risk_coverage_constraints_not_met")
        return artifact
    artifact.update(status="selected", reason="empirical_full_pipeline_policy_constraints",
                    rule=selected[0], metrics=selected[1])
    return artifact


def _policy_artifact(artifact, calibration, protocol_sha256):
    if (not isinstance(artifact, dict) or type(artifact.get("schema_version")) is not int or artifact.get("schema_version") != 1
            or artifact.get("kind") != POLICY_KIND or artifact.get("protocol_sha256") != _protocol(protocol_sha256)
            or artifact.get("calibration_artifact_sha256") != _artifact_sha256(calibration)):
        raise ValueError("matching policy, calibration artifact and protocol required")
    if not isinstance(artifact.get("requirements"), dict):
        raise ValueError("recorded policy requirements required")
    requirements = _requirements(artifact["requirements"], calibration=False)
    fingerprints = artifact.get("group_sha256")
    if (not isinstance(fingerprints, list) or not fingerprints or not all(_digest(value) for value in fingerprints)
            or len(fingerprints) != len(set(fingerprints)) or set(fingerprints) & set(calibration["group_sha256"])):
        raise ValueError("independent policy group fingerprint inventory required")
    support = _validate_support(artifact.get("support"), fingerprints)
    applicability = artifact.get("applicability")
    if (not isinstance(applicability, dict)
            or any(not isinstance(applicability.get(key), int) or isinstance(applicability[key], bool)
                   or applicability[key] < 0 for key in ("eligible_samples", "ineligible_samples", "eligible_groups", "unavailable_probability_count"))
            or applicability["eligible_samples"] + applicability["ineligible_samples"] != support["samples"]
            or applicability["unavailable_probability_count"] > applicability["ineligible_samples"]
            or applicability["eligible_groups"] > min(support["groups"], applicability["eligible_samples"])):
        raise ValueError("consistent applicability/probability availability inventory required")
    if artifact.get("status") not in {"selected", "uncalibrated", "insufficient_support", "no_feasible_policy"}:
        raise ValueError("known policy status required")
    if artifact.get("status") == "selected":
        rule = artifact.get("rule")
        if (not isinstance(rule, dict) or set(rule) != {"min_confidence", "min_margin", "attack_threshold"}
                or any(not _real(value) or not 0 <= value <= REJECT_THRESHOLD for value in rule.values())
                or rule["min_confidence"] not in CONFIDENCE_GRID or rule["min_margin"] not in MARGIN_GRID):
            raise ValueError("finite selected policy thresholds required")
        metrics = artifact.get("metrics")
        if not isinstance(metrics, dict) or calibration["status"] != "fitted":
            raise ValueError("selected policy requires fitted calibration and empirical metrics")
        fields = ("known_truth_windows", "accepted", "abstained", "accepted_groups", "accepted_errors", "groups_with_any_accepted_error")
        if any(not isinstance(metrics.get(key), int) or isinstance(metrics[key], bool) or metrics[key] < 0 for key in fields):
            raise ValueError("integer policy metric support required")
        n, accepted, errors = metrics["known_truth_windows"], metrics["accepted"], metrics["accepted_errors"]
        if (n != support["samples"] or n < requirements["min_samples"] or support["groups"] < requirements["min_groups"]
                or not 0 < accepted <= n or errors > accepted or accepted + metrics["abstained"] != n
                or not requirements["min_accepted_groups"] <= metrics["accepted_groups"] <= min(accepted, support["groups"])):
            raise ValueError("selected policy violates sample/group support requirements")
        for key, expected in (("coverage_known_truth", accepted/n), ("empirical_selective_risk", errors/accepted),
                              ("accepted_accuracy_known_truth", 1-errors/accepted),
                              ("correct_fraction_all_known_truth", (accepted-errors)/n)):
            if not _real(metrics.get(key)) or not np.isclose(metrics[key], expected, atol=1e-12, rtol=0):
                raise ValueError("policy metric denominator mismatch")
        if metrics["coverage_known_truth"] < requirements["min_coverage"] or metrics["empirical_selective_risk"] > requirements["max_selective_risk"] + 1e-12:
            raise ValueError("selected policy violates empirical risk/coverage requirements")
        group_errors = metrics["groups_with_any_accepted_error"]
        if (group_errors > min(errors, metrics["accepted_groups"])
                or not _real(metrics.get("empirical_accepted_group_any_error_fraction"))
                or not np.isclose(metrics["empirical_accepted_group_any_error_fraction"], group_errors/metrics["accepted_groups"], atol=1e-12, rtol=0)):
            raise ValueError("policy group metric denominator mismatch")
        binary = metrics.get("binary")
        if (not isinstance(binary, dict) or any(not isinstance(binary.get(key), int) or isinstance(binary[key], bool) or binary[key] < 0
                                               for key in ("tp", "fp", "tn", "fn"))
                or binary["fp"] + binary["tn"] != support["samples_per_state"]["q0"]
                or binary["tp"] + binary["fn"] != n-support["samples_per_state"]["q0"]
                or not _real(binary.get("fpr")) or binary["fpr"] > requirements["max_fpr"] + 1e-12
                or binary.get("threshold") != rule["attack_threshold"]):
            raise ValueError("selected policy violates full-denominator binary constraints")
        negatives, positives = binary["fp"] + binary["tn"], binary["tp"] + binary["fn"]
        if (not negatives or not positives or not np.isclose(binary["fpr"], binary["fp"]/negatives, atol=1e-12, rtol=0)
                or not _real(binary.get("recall")) or not np.isclose(binary["recall"], binary["tp"]/positives, atol=1e-12, rtol=0)):
            raise ValueError("policy binary metric denominator mismatch")
    elif artifact.get("rule") is not None:
        raise ValueError("unselected policy cannot expose an applicable rule")
    return artifact


def assess_prediction(distribution, policy_artifact, *, applicable, calibration_artifact,
                      protocol_sha256, applicability_reasons=()):
    """Assess an already calibrated distribution; source gating cannot be bypassed.

    The caller preserves raw/temporal/calibrated distributions separately and
    supplies applicability from independently verified source/native/domain/time
    prerequisites. Calibration and policy failures always abstain.
    """
    if not isinstance(applicable, (bool, np.bool_)):
        raise ValueError("verified applicability must be boolean")
    if (not isinstance(applicability_reasons, (list, tuple)) or len(applicability_reasons) > 32
            or any(not isinstance(value, str) or not 0 < len(value) <= 512
                   or any(ord(c) < 32 for c in value) for value in applicability_reasons)):
        raise ValueError("bounded applicability reason identifiers required")
    if applicable and applicability_reasons:
        raise ValueError("applicable prediction cannot carry refusal reasons")
    calibration = _temperature_artifact(calibration_artifact, protocol_sha256)
    policy = _policy_artifact(policy_artifact, calibration, protocol_sha256)
    if distribution is None and applicable:
        raise ValueError("applicable prediction requires finite state probabilities")
    p = _matrix([distribution], probabilities=True)[0] if distribution is not None else None
    ordered = np.sort(p) if p is not None else None
    confidence = float(ordered[-1]) if ordered is not None else None
    margin = float(ordered[-1]-ordered[-2]) if ordered is not None else None
    reasons = list(dict.fromkeys(applicability_reasons))
    if not applicable and not reasons:
        reasons.append("inapplicable_observation")
    if p is None:
        reasons.append("state_probabilities_unavailable")
    if calibration["status"] != "fitted":
        reasons.append("temperature_calibration_not_fitted")
    if policy["status"] != "selected":
        reasons.append("selective_policy_not_selected")
    rule = policy["rule"]
    if rule is not None and p is not None:
        if confidence < rule["min_confidence"]:
            reasons.append("low_calibrated_confidence")
        if margin < rule["min_margin"]:
            reasons.append("low_calibrated_margin")
    accepted = not reasons
    attack_score = float(1.-p[0]) if p is not None else None
    return {
        "decision": "accepted" if accepted else "abstain",
        "predicted_state": int(np.argmax(p)) if accepted else None,
        "candidate_state": int(np.argmax(p)) if p is not None else None,
        "confidence": confidence, "margin": margin, "attack_score": attack_score,
        "attack_threshold": rule["attack_threshold"] if rule is not None else None,
        "attack_detected": bool(accepted and attack_score >= rule["attack_threshold"]),
        "reasons": reasons, "calibration_status": calibration["status"],
        "policy_status": policy["status"], "protocol_sha256": protocol_sha256,
    }
