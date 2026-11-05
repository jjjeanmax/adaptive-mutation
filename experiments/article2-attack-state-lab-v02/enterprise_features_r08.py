"""Receipt-causal r08 features and contextual normalization, without labels.

The old feature extractor is invoked on each window independently; its
unbounded P3 history is excluded. New history is separately bounded by the
research protocol. Missing baseline/history produces no numeric substitute.
"""
from __future__ import annotations

import copy
import math

from contextual_baseline import ContextualBaselineModel
from elapsed_history import ElapsedHistory, HISTORY_FEATURE_NAMES, coverage_state
from enterprise_inputs_r08 import (AdmittedEnterpriseBatch, PROTOCOL_SHA256,
                                   contexts_for, load_protocol)
from enterprise_context import NativeOutcomeHistory
from r07_features import CORPORATE_P2_BASE, vectorize_records

CURRENT_FEATURE_NAMES = tuple(CORPORATE_P2_BASE)
RAW_FEATURE_NAMES = CURRENT_FEATURE_NAMES + HISTORY_FEATURE_NAMES
FEATURE_SCHEMA_ID = "enterprise-context-elapsed-r08"
FEATURE_NAMES = RAW_FEATURE_NAMES + tuple("context_deviation__"+name for name in RAW_FEATURE_NAMES) + ("anomaly_score",)
_FRACTIONS = {
    "status_4xx_fraction", "post_fraction", "new_route_fraction", "endpoint_external_target_fraction",
    "source_trust_score_mean", "source_trust_score_min", "source_identity_verified_fraction",
    "source_allowlisted_fraction", "source_corporate_vpn_fraction", "source_managed_device_fraction",
    "source_ticket_active_fraction", "source_scope_match_fraction", "source_window_valid_fraction",
    "source_authorized_test_fraction", "source_known_principal_fraction",
    "source_untrusted_external_fraction", "source_out_of_scope_fraction", "source_context_missing_fraction"}
_ENTROPIES = {"method_entropy_bits", "route_entropy_bits", "status_entropy_bits",
              "operation_entropy", "flow_port_entropy_bits"}
_COUNTS = {
    "event_count", "http_event_count", "auth_attempts", "auth_failures", "target_diversity",
    "route_diversity", "object_diversity", "new_object_count", "session_route_diversity",
    "flow_event_count", "flow_host_diversity", "flow_port_diversity", "flow_ports_per_host",
    "flow_hosts_per_port", "endpoint_event_count", "endpoint_target_diversity", "endpoint_object_diversity",
    "endpoint_execution_context_count", "endpoint_discovery_action_count", "endpoint_remote_connection_count",
    "auth_remote_session_open_count", "endpoint_collection_read_count", *HISTORY_FEATURE_NAMES}
if _FRACTIONS | _ENTROPIES | _COUNTS | {"rate_per_s"} != set(RAW_FEATURE_NAMES):
    raise RuntimeError("r08 feature units require an explicit complete registry")


def baseline_policy(protocol=None):
    protocol = load_protocol() if protocol is None else protocol
    policy = copy.deepcopy(protocol["baseline_policy"])
    units = policy["floors"]
    policy["feature_floor_by_name"] = {
        name: units["fraction"] if name in _FRACTIONS else units["entropy_bits"] if name in _ENTROPIES
        else units["rate_per_s"] if name == "rate_per_s" else units["count"] for name in RAW_FEATURE_NAMES}
    return policy


def prepare_features(batch, *, protocol=None, interval_coverage=None, decision_times=None):
    """No completeness is inferred when an external coverage report is absent.

    Coverage is supplied by the admitted monitor adapter, not by the actor or
    model. Its value concerns the interval since the preceding entity receipt.
    Current events remain observable even when that interval is unobserved.
    """
    if not isinstance(batch, AdmittedEnterpriseBatch):
        raise ValueError("protected-source enterprise batch required")
    protocol = load_protocol() if protocol is None else protocol
    rows = batch.normalized_records()
    contexts, context_diagnostics = contexts_for(batch)
    coverage = (["unobserved"]*len(rows) if interval_coverage is None else list(interval_coverage))
    receipts = [NativeOutcomeHistory.received_cutoff(row) for row in rows]
    times = (list(receipts)
             if decision_times is None else list(decision_times))
    if len(coverage) != len(rows) or len(times) != len(rows):
        raise ValueError("one coverage status and decision time per window required")
    for value in coverage:
        coverage_state(value)
    for row, decision in zip(rows, times):
        if type(decision) not in (int, float) or not math.isfinite(decision) or decision < NativeOutcomeHistory.received_cutoff(row):
            raise ValueError("feature decision cannot precede a first receipt")
    result = [None]*len(rows)
    receipt_keys = [(row["clock_domain"], row["run_start_epoch"], row["family_id"], receipt)
                    for row, receipt in zip(rows, receipts)]
    if len(set(receipt_keys)) != len(receipt_keys):
        raise ValueError("batch same-entity equal-receipt facts at ingress before research scoring")
    # Different recorded runs have independent clock origins and histories.
    clocks = {(row["clock_domain"], row["run_start_epoch"]) for row in rows}
    for clock in sorted(clocks):
        history = ElapsedHistory(protocol)
        order = sorted((i for i, row in enumerate(rows) if (row["clock_domain"], row["run_start_epoch"]) == clock),
                       key=lambda i: (receipts[i], rows[i]["family_id"], rows[i]["window_index"]))
        for i in order:
            row = rows[i]
            _, current = vectorize_records([copy.deepcopy(row)])[0]
            # Replay the original received prefix. A slow downstream decision
            # does not retime history, overwrite receipts or backfill the past.
            observed = history.observe(row, decision_time_s=receipts[i], coverage=coverage[i])
            values = None
            if observed["accepted"]:
                values = {name: float(current[name]) for name in CURRENT_FEATURE_NAMES}
                values.update({name: float(observed["features"][name]) for name in HISTORY_FEATURE_NAMES})
                if not all(math.isfinite(value) for value in values.values()):
                    raise ValueError("nonfinite research feature")
            result[i] = {"family_id": row["family_id"], "window_index": row["window_index"],
                         "clock_domain": clock[0], "run_start_epoch": clock[1],
                         "model_asof_s": receipts[i], "decision_time_s": times[i], "coverage": coverage[i], "features": values,
                         "context": contexts[i], "context_diagnostics": context_diagnostics[i],
                         "history_diagnostics": observed["diagnostics"]}
    return result


def contextualize(prepared, model):
    if not isinstance(model, ContextualBaselineModel) or tuple(model.feature_names) != RAW_FEATURE_NAMES:
        raise ValueError("matching r08 context baseline required")
    if model.protocol_sha256 != PROTOCOL_SHA256:
        raise ValueError("context baseline research protocol mismatch")
    result = []
    for row in prepared:
        values, baseline, vector, reasons = row["features"], None, None, []
        if values is None:
            reasons.append("bounded_history_unavailable")
        else:
            baseline = model.score_one(values, row["context"])
            if baseline["baseline_available"]:
                clip = model.policy["deviation_clip"]
                vector = {**values, **{"context_deviation__"+name: min(float(baseline["feature_deviations"][name]), clip)
                                     for name in RAW_FEATURE_NAMES}, "anomaly_score": float(baseline["anomaly_score"])}
                if not all(math.isfinite(value) for value in vector.values()):
                    raise ValueError("nonfinite contextual feature")
                if not baseline["domain_supported"]:
                    reasons.append("context_domain_support_unestablished")
            else:
                reasons.append("normal_baseline_unavailable")
        result.append({**copy.deepcopy(row), "model_features": vector, "baseline": baseline,
                       "model_applicable": not reasons, "model_reasons": reasons})
    return result
