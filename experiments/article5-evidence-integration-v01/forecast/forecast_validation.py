"""Passive, provenance-aware validation of frozen upper prediction bounds.

No network, actions, fitting, attacks or orchestration. Input trust profiles are
external assumptions, not self-authenticating certificates. See README.md.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter, defaultdict
from datetime import datetime
from decimal import Decimal, InvalidOperation
from pathlib import Path

IDENTITY = ("study_id", "run_id", "assignment_id")
BINDING = IDENTITY + ("episode_id", "stage", "context_id", "target_id", "session_id", "policy_id")


def canonical_sha256(value):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                     allow_nan=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def decimal_value(value):
    if value is None or isinstance(value, bool):
        raise ValueError("missing_or_boolean_number")
    try:
        result = Decimal(str(value))
    except (InvalidOperation, ValueError):
        raise ValueError("not_a_number") from None
    if not result.is_finite():
        raise ValueError("non_finite_number")
    return result


def timestamp(value):
    if not isinstance(value, str):
        raise ValueError("missing_timestamp")
    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise ValueError("invalid_timestamp") from None
    if result.tzinfo is None or result.utcoffset() is None:
        raise ValueError("timezone_required")
    return result


def key(record):
    return tuple(record.get(k) for k in IDENTITY)


def observation_pin_id(record):
    return canonical_sha256({field: record.get(field) for field in IDENTITY})


def indexed(records, field):
    groups = defaultdict(list)
    for record in records:
        groups[record.get(field)].append(record)
    return groups


def trusted_object(obj, kind, trust):
    """The caller pins canonical receipts separately from the data bundle."""
    object_id = observation_pin_id(obj) if kind == "observation" else obj.get("context_receipt_id" if kind == "context" else kind + "_id")
    expected = trust.get(kind + "s", {}).get(object_id)
    if expected is None:
        return "missing_metadata_for_new_validator"
    try:
        if canonical_sha256(obj) != expected.get("canonical_sha256"):
            return "invalid_evidence"
    except (ValueError, TypeError):
        return "invalid_evidence"
    if expected.get("evidence_grade") not in {
        "retained_independent_audit", "independently_verified_receipt", "test_fixture"
    }:
        return "missing_metadata_for_new_validator"
    return None


def evaluate_one(assignment, observation, forecasts, receipts, contexts, metrics, trust):
    result = {k: assignment.get(k) for k in BINDING}
    result.update({k: assignment.get(k) for k in (
        "role", "forecast_id", "forecast_version", "forecast_sha256", "history_id"
    )})
    result.update(status="unknown", evidence_status="missing_metadata_for_new_validator",
                  numerical_joint="unknown", eligible_joint="unknown", components={},
                  issues=[], fully_defined=False, action_id=None,
                  after_selection=assignment.get("role") == "policy_evaluation")
    issues = result["issues"]
    if any(not assignment.get(k) for k in BINDING):
        issues.append("missing_assignment_binding")
        return result
    if observation is None:
        issues.append("missing_observation")
        return result
    result["action_id"] = observation.get("action_id")
    if any(assignment.get(k) != observation.get(k) for k in BINDING):
        result["evidence_status"] = "invalid_evidence"
        issues.append("observation_assignment_binding_mismatch")
        return result
    evidence_errors = []
    metadata_missing = []
    observation_verdict = trusted_object(observation, "observation", trust)
    if observation_verdict == "invalid_evidence":
        evidence_errors.append("observation_payload_differs_from_pinned_receipt")
    elif observation_verdict:
        metadata_missing.append("observation_receipt_unverified")
    if observation.get("forecast_status") == "refused":
        result["status"] = "refused"
        result["evidence_status"] = observation_verdict or "verified_against_pinned_receipts"
        issues.extend(evidence_errors + metadata_missing)
        issues.append("forecast_refused")
        return result
    if observation.get("forecast_status") != "issued":
        issues.append("forecast_missing_or_status_undefined")
        return result
    fs = forecasts.get(observation.get("forecast_id"), [])
    if len(fs) != 1:
        issues.append("missing_or_ambiguous_forecast_registry_entry")
        if len(fs) > 1:
            result["evidence_status"] = "invalid_evidence"
        return result
    forecast = fs[0]
    for field in ("forecast_id", "forecast_version", "forecast_sha256"):
        if not assignment.get(field) or not forecast.get(field) or not observation.get(field):
            metadata_missing.append("missing_" + field)
        elif not (assignment[field] == forecast[field] == observation[field]):
            evidence_errors.append("mismatched_" + field)
    for field in ("study_id", "run_id", "context_id"):
        if forecast.get(field) != assignment[field]:
            evidence_errors.append("forecast_scope_mismatch_" + field)
    if assignment["stage"] not in forecast.get("allowed_stages", []):
        evidence_errors.append("forecast_stage_outside_scope")
    if assignment["target_id"] not in forecast.get("allowed_target_ids", []):
        evidence_errors.append("forecast_target_outside_scope")
    verdict = trusted_object(forecast, "forecast", trust)
    if verdict == "invalid_evidence":
        evidence_errors.append("forecast_payload_differs_from_pinned_receipt")
    elif verdict:
        metadata_missing.append("forecast_receipt_unverified")
    action = observation.get("action_id")
    bounds = forecast.get("bounds", {}).get(action)
    if bounds is None:
        evidence_errors.append("selected_action_absent_from_frozen_table")
        bounds = {}
    if assignment.get("assigned_action_id") not in (None, action):
        evidence_errors.append("assigned_action_not_executed")

    # A frozen whole-table receipt may precede the entire stage. It need not
    # be reissued at each decision. Otherwise a per-decision receipt is needed.
    receipt_list = receipts.get(observation.get("receipt_id"), [])
    if len(receipt_list) != 1:
        metadata_missing.append("missing_or_ambiguous_temporal_receipt")
        if len(receipt_list) > 1:
            evidence_errors.append("duplicate_temporal_receipt_id")
    else:
        receipt = receipt_list[0]
        verdict = trusted_object(receipt, "receipt", trust)
        if verdict == "invalid_evidence":
            evidence_errors.append("temporal_receipt_not_pinned")
        elif verdict:
            metadata_missing.append("temporal_receipt_unverified")
        for field in ("study_id", "run_id", "stage", "context_id", "forecast_id", "forecast_sha256"):
            if receipt.get(field) != assignment.get(field):
                evidence_errors.append("temporal_receipt_binding_mismatch_" + field)
        if assignment["assignment_id"] not in receipt.get("assignment_ids", []):
            evidence_errors.append("assignment_outside_temporal_receipt")
        kind = receipt.get("kind")
        cutoff = receipt.get("stage_started_at") if kind == "frozen_before_stage" else observation.get("decision_at")
        if kind == "frozen_before_stage" and receipt.get("stage_precedes_all_decisions") is not True:
            metadata_missing.append("stage_decision_order_not_attested")
        if kind not in {"frozen_before_stage", "per_decision"}:
            metadata_missing.append("unknown_temporal_receipt_kind")
        if kind == "per_decision" and receipt.get("decision_at") != observation.get("decision_at"):
            evidence_errors.append("decision_time_mismatch")
        try:
            available = timestamp(forecast.get("available_at"))
            if timestamp(receipt.get("forecast_available_at")) != available:
                evidence_errors.append("availability_time_mismatch")
            if available >= timestamp(cutoff):
                evidence_errors.append("forecast_not_available_strictly_before_decision_or_stage")
            actual_decision = timestamp(observation["decision_at"]) if observation.get("decision_at") is not None else None
            if actual_decision is not None:
                if available >= actual_decision:
                    evidence_errors.append("forecast_not_available_before_explicit_decision")
                if kind == "frozen_before_stage" and timestamp(cutoff) > actual_decision:
                    evidence_errors.append("explicit_decision_precedes_attested_stage")
            if forecast.get("training_ended_at") is not None and timestamp(forecast["training_ended_at"]) > available:
                evidence_errors.append("future_training_data_leakage")
            if observation.get("observation_started_at") is not None:
                observed_start = timestamp(observation["observation_started_at"])
                if timestamp(cutoff) > observed_start:
                    evidence_errors.append("decision_or_stage_after_observation_start")
                if actual_decision is not None and actual_decision > observed_start:
                    evidence_errors.append("explicit_decision_after_observation_start")
                if observation.get("observation_ended_at") is not None and timestamp(observation["observation_ended_at"]) < observed_start:
                    evidence_errors.append("observation_end_precedes_start")
        except ValueError as exc:
            metadata_missing.append(str(exc))

    context_state = None
    context_list = contexts.get(observation.get("context_receipt_id"), [])
    if len(context_list) != 1:
        metadata_missing.append("missing_or_ambiguous_context_receipt")
        if len(context_list) > 1:
            evidence_errors.append("duplicate_context_receipt_id")
    else:
        context = context_list[0]
        verdict = trusted_object(context, "context", trust)
        if verdict == "invalid_evidence":
            evidence_errors.append("context_receipt_not_pinned")
        elif verdict:
            metadata_missing.append("context_receipt_unverified")
        for field in ("study_id", "run_id", "stage", "context_id", "target_id", "forecast_id", "forecast_sha256"):
            if context.get(field) != assignment.get(field):
                evidence_errors.append("context_receipt_binding_mismatch_" + field)
        context_state = context.get("verdicts", {}).get(assignment["assignment_id"])
        if context_state is not True and context_state is not False:
            metadata_missing.append("context_verdict_unknown")
        if observation.get("context_match") is not context_state:
            evidence_errors.append("context_observation_receipt_disagree")

    for metric, definition in metrics.items():
        measurement = observation.get("metrics", {}).get(metric, {})
        component = {"status": "unknown", "unit": definition.get("unit"), "issue": None}
        result["components"][metric] = component
        try:
            if measurement.get("final") is not True:
                raise ValueError("metric_not_final")
            if measurement.get("unit") != definition.get("unit"):
                raise ValueError("metric_unit_mismatch")
            if forecast.get("units", {}).get(metric) != definition.get("unit"):
                raise ValueError("forecast_unit_mismatch")
            x = decimal_value(measurement.get("value"))
            upper = decimal_value(bounds.get(metric))
            lower = decimal_value(definition.get("minimum", 0))
            if x < lower or upper < lower:
                raise ValueError("below_metric_domain")
            maximum = definition.get("maximum")
            if maximum is not None and x > decimal_value(maximum):
                raise ValueError("above_metric_domain")
            if definition.get("integer") and x != x.to_integral_value():
                raise ValueError("non_integer_count")
            component.update(status="covered" if x <= upper else "exceeded",
                             x=str(x), upper=str(upper), slack=str(upper-x),
                             excess=str(max(Decimal(0), x-upper)),
                             width_from_domain_minimum=str(upper-lower),
                             domain_saturating=maximum is not None and upper >= decimal_value(maximum))
        except (ValueError, TypeError) as exc:
            component["issue"] = str(exc)
    statuses = [c["status"] for c in result["components"].values()]
    result["fully_defined"] = bool(statuses) and all(s != "unknown" for s in statuses)
    if "exceeded" in statuses:
        result["numerical_joint"] = "exceeded"
    elif result["fully_defined"]:
        result["numerical_joint"] = "covered"
    if evidence_errors:
        result["evidence_status"] = "invalid_evidence"
    elif metadata_missing:
        result["evidence_status"] = "missing_metadata_for_new_validator"
    else:
        result["evidence_status"] = "verified_against_pinned_receipts"
    issues.extend(evidence_errors + metadata_missing)
    if context_state is False:
        result["status"] = "context_mismatch"
    elif result["evidence_status"] == "verified_against_pinned_receipts":
        result["eligible_joint"] = result["numerical_joint"]
        result["status"] = result["eligible_joint"]
    if result["numerical_joint"] == "exceeded" and not result["fully_defined"]:
        result["partial_observation_proves_exceedance"] = True
    return result


def aggregate(records, metrics):
    n = len(records)
    counts = Counter(r["status"] for r in records)
    comparable = counts["covered"] + counts["exceeded"]
    result = {
        "assigned": n, "covered": counts["covered"], "exceeded": counts["exceeded"],
        "unknown": counts["unknown"], "context_mismatch": counts["context_mismatch"],
        "refused": counts["refused"], "fully_defined": sum(r["fully_defined"] for r in records),
        "verified_evidence": sum(r["evidence_status"] == "verified_against_pinned_receipts" for r in records),
        "invalid_evidence": sum(r["evidence_status"] == "invalid_evidence" for r in records),
        "missing_metadata_for_new_validator": sum(r["evidence_status"] == "missing_metadata_for_new_validator" for r in records),
        "coverage_denominator": comparable,
        "descriptive_coverage_among_known_comparable": counts["covered"]/comparable if comparable else None,
        "documented_covered_fraction_of_all_assigned": counts["covered"]/n if n else None,
        "probability_guarantee": None,
        "components": {},
    }
    for metric in metrics:
        values = [r["components"].get(metric, {}) for r in records
                  if r["evidence_status"] == "verified_against_pinned_receipts"
                  and r["status"] != "context_mismatch"]
        known = [c for c in values if c.get("status") in {"covered", "exceeded"}]
        covered = sum(c["status"] == "covered" for c in known)
        def stat(field, fn):
            return str(fn([Decimal(c[field]) for c in known])) if known else None
        result["components"][metric] = {
            "comparable_known": len(known), "covered": covered,
            "exceeded": len(known)-covered, "unverified_or_undefined_of_assigned": n-len(known),
            "descriptive_coverage": covered/len(known) if known else None,
            "minimum_slack": stat("slack", min), "maximum_excess": stat("excess", max),
            "mean_upper_width": stat("width_from_domain_minimum", lambda x: sum(x)/len(x)),
            "domain_saturating_count": sum(c.get("domain_saturating", False) for c in known),
        }
    return result


def validate(bundle, trust):
    """Return all-assigned descriptive results without learning any bounds.

    Trust must be supplied separately. A valid digest proves consistency with a
    pinned receipt, not the truth or organizational independence of its author.
    """
    metrics = bundle.get("metrics", {})
    if not metrics:
        raise ValueError("at_least_one_predeclared_metric_required")
    forecasts = indexed(bundle.get("forecasts", []), "forecast_id")
    receipts = indexed(bundle.get("receipts", []), "receipt_id")
    # Keep one explicit context_id for domain and a different ID for receipt.
    contexts = indexed(bundle.get("contexts", []), "context_receipt_id")
    observations = defaultdict(list)
    assignments = defaultdict(list)
    for o in bundle.get("observations", []):
        observations[key(o)].append(o)
    authoritative_assignments = trust.get("expected_assignments", bundle.get("assignments", []))
    for a in authoritative_assignments:
        assignments[key(a)].append(a)
    manifest_issues = []
    if "expected_assignments" in trust and canonical_sha256(trust["expected_assignments"]) != trust.get("assignments_canonical_sha256"):
        manifest_issues.append(("invalid_evidence", "internally_inconsistent_external_assignment_manifest"))
    for field in ("assignments", "metrics"):
        expected = trust.get(field + "_canonical_sha256")
        if expected is None:
            manifest_issues.append(("missing_metadata_for_new_validator", "unverified_" + field + "_manifest"))
        elif canonical_sha256(bundle.get(field)) != expected:
            manifest_issues.append(("invalid_evidence", "altered_" + field + "_manifest"))
    results = []
    for k, entries in assignments.items():
        if len(entries) != 1 or len(observations.get(k, [])) > 1:
            r = evaluate_one(entries[0], None, forecasts, receipts, contexts, metrics, trust)
            r["evidence_status"] = "invalid_evidence"
            r["issues"] = ["duplicate_assignment_or_observation_identity"]
        else:
            observed = observations.get(k, [])
            r = evaluate_one(entries[0], observed[0] if observed else None,
                             forecasts, receipts, contexts, metrics, trust)
        if manifest_issues:
            r["evidence_status"] = "invalid_evidence" if any(x[0] == "invalid_evidence" for x in manifest_issues) else "missing_metadata_for_new_validator"
            r["issues"].extend(x[1] for x in manifest_issues)
            r["eligible_joint"] = "unknown"
            if r["status"] in {"covered", "exceeded"}:
                r["status"] = "unknown"
        results.append(r)
    groupings = {}
    for name, fields in {
        "by_stage_version": ("study_id", "run_id", "stage", "forecast_id", "forecast_version", "forecast_sha256", "context_id", "role"),
        "after_selection_by_policy": ("study_id", "run_id", "stage", "forecast_id", "forecast_version", "forecast_sha256", "context_id", "policy_id"),
    }.items():
        groups = defaultdict(list)
        for r in results:
            if name.startswith("after_selection") and not r["after_selection"]:
                continue
            groups[tuple(r.get(f) for f in fields)].append(r)
        groupings[name] = [dict(zip(fields, k), **aggregate(rows, metrics)) for k, rows in groups.items()]
    return {
        "schema": "article5-passive-forecast-validation-v1",
        "interpretation": "Descriptive checks conditional on externally pinned receipts; no probability or causal guarantee.",
        "assigned_rows_declared": len(bundle.get("assignments", [])),
        "assigned_rows_in_authoritative_manifest": len(authoritative_assignments),
        "manifest_issues": [issue for _, issue in manifest_issues],
        "unique_assignment_identities": len(assignments),
        "duplicate_assignment_rows": sum(max(0, len(v)-1) for v in assignments.values()),
        "unexpected_observation_identities": [list(k) for k in observations if k not in assignments],
        "summary": aggregate(results, metrics), "groups": groupings, "records": results,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("trust", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    result = validate(json.loads(args.bundle.read_text()), json.loads(args.trust.read_text()))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, ensure_ascii=False, allow_nan=False) + "\n")
    print(json.dumps({"output": str(args.output), "summary": result["summary"]}, ensure_ascii=False))


if __name__ == "__main__":
    main()
