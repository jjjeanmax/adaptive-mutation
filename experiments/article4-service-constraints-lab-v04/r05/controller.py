"""Pure historical forecast-mask controller for the fixed r05 profile.

A true historical bit means only that the declared qualification observations
passed and no eligible own-window revocation has been recorded.  It is not a
guarantee about the next outcome.  Context exclusion is separate and temporary.
No service, network, clock, file, or random operation occurs in this module.
"""
from __future__ import annotations

import math
from collections.abc import Mapping

from selector import FAMILIES, select_action

ACTIONS = ("a0", "aE", "aS")
POLICIES = ("monitor", "frozen", "keep", "fixed")


def empty_mask():
    return {action: False for action in ACTIONS}


def checked_mask(mask):
    if not isinstance(mask, Mapping) or set(mask) != set(ACTIONS):
        raise ValueError("historical mask must contain exactly a0, aE, aS")
    if any(type(mask[action]) is not bool for action in ACTIONS):
        raise ValueError("historical mask entries must be bool")
    return {action: mask[action] for action in ACTIONS}


def observed_forecast_context(plan, spec, metadata, initial, prefix_evidence, spent):
    """Record actual prefix/service values and the declared execution settings.

    Source identity is checked separately by the runner.  This context has no
    family, dependency, repeat, or QoS-limit label: calibration deliberately
    pools dependencies, while the selector separately receives its limits.
    """
    sealed_meta = prefix_evidence.get("metadata", {})
    affinity = metadata.get("affinity") or []
    return {
        "fixture": metadata.get("fixture"),
        "rate_ops_s": plan["loads"][spec["load"]],
        "operations": plan["operations"],
        "prefix_operations": sealed_meta.get("prefix_operations"),
        "prefix_failure_target": spec["prefix_failure_target"],
        "prescribed_prefix_failure_count": len(sealed_meta.get("prefix_failure_indices", [])),
        "prefix_errors": spent,
        "prefix_sealed": bool(prefix_evidence.get("sealed_ns") is not None
                              and sealed_meta.get("prefix_open") is False
                              and prefix_evidence.get("active_documents") == 0),
        "initial_generation": initial.get("generation"),
        "initial_ready": initial.get("ready"),
        "workers": plan["workers"],
        "cache_ttl_s": plan["cache_ttl_s"],
        "operation_timeout_s": plan["operation_timeout_s"],
        "request_iterations": metadata.get("request_iterations"),
        "binding_iterations": metadata.get("binding_iterations"),
        "service_cpu_affinity_count": len(affinity) if metadata.get("affinity_applied") else 0,
        "cpu_sampling_interval_s": plan["cpu_sampling_interval_s"],
        "readiness_successes": plan["readiness_successes"],
        "readiness_interval_s": plan["readiness_interval_s"],
        "readiness_timeout_s": plan["readiness_timeout_s"],
        "probe_refresh_delay_s": plan["probe_refresh_delay_s"],
        "post_decision_delay_s": plan["post_decision_delay_s"],
        "endpoint_scope": "fixed_loopback_fixture",
        "mutation_delay_hook_version": metadata.get("mutation_delay_hook_version"),
    }


def prefix_error_in_domain(value, domain):
    """The only ranged context field; never coerce or clip an observation."""
    if domain != {"kind": "integer_range", "minimum": 0, "maximum": 20}:
        raise ValueError("r05 requires the prospectively fixed integer prefix-error domain [0,20]")
    return type(value) is int and domain["minimum"] <= value <= domain["maximum"]


def compare_context(expected, observed):
    if not isinstance(expected, Mapping) or not expected or not isinstance(observed, Mapping):
        raise ValueError("expected and observed contexts must be mappings, expected nonempty")
    # Do not silently allow additional observed dimensions or missing fields.
    reasons = []
    for key in sorted(set(expected) | set(observed)):
        if key not in expected or key not in observed:
            reasons.append(key)
        elif key == "prefix_errors":
            if not prefix_error_in_domain(observed[key], expected[key]):
                reasons.append(key)
        elif type(expected[key]) is not type(observed[key]) or expected[key] != observed[key]:
            reasons.append(key)
    return not reasons, reasons


def choose_action(forecasts, bounds, family, scales, *, policy, historical_mask,
                  expected_context, observed_context, fixed_action="a0"):
    if policy not in POLICIES:
        raise ValueError("undeclared r05 policy")
    before = checked_mask(historical_mask)
    context_match, reasons = compare_context(expected_context, observed_context)
    effective = {action: before[action] and context_match for action in ACTIONS}
    if policy in ("monitor", "frozen"):
        if forecasts is None:
            raise ValueError("monitor/frozen require the same frozen calibration forecast")
        decision = select_action(forecasts, bounds, FAMILIES[family], basis=True,
                                 current=effective, scales=scales, numeric_checks=True)
        if decision["reason"] == "invalid_input":
            raise ValueError("selector rejected input: " + "; ".join(decision["input_errors"]))
    else:
        action = "a0" if policy == "keep" else fixed_action
        if action not in ACTIONS:
            raise ValueError("undeclared fixed action")
        decision = {"action": action, "reason": "fixed_action", "baseline": None}
    return {"decision": decision, "V_effective": effective,
            "context_match": context_match, "context_mismatch_reasons": reasons}


def _finite(value):
    return (not isinstance(value, bool) and isinstance(value, (int, float))
            and math.isfinite(value))


def update_mask(historical_mask, *, policy, action, X, upper, context_match):
    """Apply an own-window observation to the NEXT historical mask.

    An out-of-context observation is logged but does not test the table in its
    declared domain.  It therefore cannot revoke a historical bit.  In-domain
    undefined metrics revoke the selected action just like an exceedance.
    """
    before = checked_mask(historical_mask)
    if policy not in POLICIES or action not in ACTIONS or type(context_match) is not bool:
        raise ValueError("invalid policy/action/context flag")
    if not isinstance(X, (list, tuple)) or len(X) != 4:
        raise ValueError("four measured components are required")
    undefined = [not _finite(value) for value in X]
    if upper is None:
        if policy in ("monitor", "frozen"):
            raise ValueError("controlled observation requires a forecast")
        exceeds = [None] * 4
    else:
        if len(upper) != 4 or any(not _finite(value) or value < 0 for value in upper):
            raise ValueError("four finite nonnegative forecast components are required")
        exceeds = [None if missing else value > bound
                   for value, bound, missing in zip(X, upper, undefined)]
    after = dict(before)
    revoked = False
    if policy == "monitor":
        if not context_match:
            reason = "context_mismatch_no_historical_update"
        elif any(undefined) or any(flag is True for flag in exceeds):
            revoked = before[action]
            after[action] = False
            reason = ("selected_metric_undefined" if any(undefined)
                      else "selected_forecast_exceeded")
        else:
            reason = "selected_forecast_not_exceeded"
    elif policy == "frozen":
        reason = "historical_mask_frozen"
    elif policy == "keep":
        reason = "fixed_preservation_no_mask_update"
    else:
        reason = "fixed_action_no_mask_update"
    return {"V_after": after, "reason": reason, "revoked": revoked,
            "exceedance_components": exceeds, "undefined_components": undefined}
