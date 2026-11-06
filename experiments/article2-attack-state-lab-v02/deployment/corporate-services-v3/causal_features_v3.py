"""New numeric proposals from sealed causal windows, without model fitting.

One API request is one source observation. Its actual nested LDAP attempt is
counted separately without inventing another event. Native observations are
factual proof projections, not a claimed count of distinct commands. Missing
source capability is null with an explicit mask, never an imputed benign zero.

The frozen r08b minimum of three relevant observations applies to entropy and
gap statistics. Density uses the fixed scheduled window width, not burst span.
It measures admitted proof/source observations and depends on acquisition
cadence and batching; it is not a complete traffic, request or command rate.
These features assign no attack phase, intent, current freshness or confidence.
"""
from __future__ import annotations

from collections import Counter
import hashlib
import json
import math
from pathlib import Path
import re

from causal_windows_v3 import CausalWindowV3, KIND as WINDOW_KIND, CONTEXT_KIND

KIND = "causal_observed_feature_proposal_v3"
SCHEMA = "causal-source-observation-numeric-v3"
MIN_DISTRIBUTION_SUPPORT = 3
_TOKEN = object()
_MODULE_SHA = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
NATIVE_OPERATIONS = ("execution_context", "discovery_action", "remote_connection",
                     "remote_authentication", "remote_session_open", "collection_action")
DELEGATED_NATIVE_OPERATIONS = (*NATIVE_OPERATIONS, "session_open")
SOURCE_KINDS = {"api": "api_proof_complete_event_v3", "native": "native_proof_complete_event_v3",
                "native_delegated": "native_delegated_positive_proof_complete_event_v3a"}
CONTEXT_FLAGS = {"identity_verified": "source_identity_verified_fraction",
                 "allowlisted": "source_allowlisted_fraction",
                 "approved_ticket_active": "source_ticket_active_fraction",
                 "scope_match": "source_scope_match_fraction", "window_valid": "source_window_valid_fraction"}
HISTORY_NAMES = tuple(prefix + "_" + field for prefix in ("short", "long") for field in
    ("event_count", "prior_event_count", "route_diversity", "target_diversity", "new_route_count", "new_target_count"))
FEATURE_NAMES = ("event_count", "observed_density_per_s", "observed_target_diversity",
    "observed_route_diversity", "observed_object_diversity", "operation_entropy_bits",
    "method_entropy_bits", "route_entropy_bits", "status_entropy_bits", "inter_event_gap_mean_s", "inter_event_gap_cv",
    "http_request_count", "http_status_2xx_fraction", "http_status_4xx_fraction", "http_status_5xx_fraction",
    "http_latency_mean_ms", "http_computed_body_mean_bytes", "api_auth_attempt_count", "api_auth_success_count",
    "api_auth_failure_count", "api_auth_success_fraction", "native_fact_count", "native_command_count",
    "native_success_fraction", *tuple("native_" + name + "_count" for name in DELEGATED_NATIVE_OPERATIONS),
    "source_context_available_fraction", *CONTEXT_FLAGS.values(),
    "train_new_route_fraction", "train_new_object_fraction", "anomaly_score", *HISTORY_NAMES)


class FeatureProjectionError(ValueError):
    def __init__(self, reason):self.reason = reason;super().__init__(reason)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def sha(value):return hashlib.sha256(canonical(value)).hexdigest()


def need(value, reason):
    if not value:raise FeatureProjectionError(reason)


def number(value):
    need(type(value) in (int, float) and math.isfinite(value) and value >= 0, "finite_nonnegative_public_number_required")
    return float(value)


def text(value):
    need(isinstance(value, str) and 0 < len(value) <= 4096, "bounded_public_identifier_required")
    return value


def entropy(values):
    if len(values) < MIN_DISTRIBUTION_SUPPORT:return None
    count = Counter(values);n = len(values)
    return -sum((value/n) * math.log2(value/n) for value in count.values())


class CausalFeaturesV3:
    """Only this module constructs the immutable proposal; accessors copy JSON."""
    __slots__ = ("_raw", "_sha", "_token")

    def __init__(self, value, *, _authority=None):
        need(_authority is _TOKEN, "sealed_feature_factory_required")
        raw = canonical(value)
        object.__setattr__(self, "_raw", raw);object.__setattr__(self, "_sha", hashlib.sha256(raw).hexdigest())
        object.__setattr__(self, "_token", _TOKEN)

    def __setattr__(self, name, value):raise AttributeError("sealed feature proposal is immutable")

    def authorized_record(self):
        need(self._token is _TOKEN and hashlib.sha256(self._raw).hexdigest() == self._sha,
             "feature_proposal_modified")
        need(hashlib.sha256(Path(__file__).read_bytes()).hexdigest() == _MODULE_SHA, "feature_module_changed_after_import")
        return json.loads(self._raw)


def _identity(row):
    epoch = row.get("session_source_epoch")
    need(isinstance(epoch, dict) and set(epoch) == {"asset_id", "boot_id", "producer_id"}, "full_session_source_epoch_required")
    return (text(row.get("run_id")), text(row.get("reference_clock_id")), number(row.get("run_origin_epoch")),
        text(row.get("source_family")), *(text(epoch[k]) for k in ("asset_id", "boot_id", "producer_id")),
        *(text(row.get(k)) for k in ("public_entity_id", "server_session_id", "target_scope_id")))


def _source_observation(envelope, row):
    admission = envelope["admission"];family = row["source_family"]
    need(admission.get("record_type") == "activity", "only_actual_activity_observations_count")
    expected = SOURCE_KINDS[family]
    need(admission.get("kind") == expected, "source_family_fact_mismatch")
    need(admission.get("source_epoch") == row["session_source_epoch"] and all(admission.get(k) == row[k] for k in
        ("run_id", "reference_clock_id", "run_origin_epoch", "public_entity_id", "server_session_id", "target_scope_id")),
        "activity_identity_or_epoch_differs_from_window")
    payload = admission.get("payload")
    need(isinstance(payload, dict), "actual_source_payload_required")
    fact = payload.get("api_fact" if family == "api" else "native_fact")
    need(isinstance(fact, dict) and fact.get("event_id") == admission["event_id"], "actual_source_fact_identifier_required")
    occurred = number(admission["occurred_epoch"])
    need(fact.get("occurred_epoch") == occurred, "actual_occurrence_cannot_be_retimed")
    lower, upper = number(admission["occurred_interval_lower_epoch"]), number(admission["occurred_interval_upper_epoch"])
    raw, complete, admitted = (number(admission[k]) for k in
        ("raw_receipt_epoch", "proof_complete_epoch", "admitted_at_epoch"))
    observed = number(envelope["pipeline_observed_epoch"])
    need(lower <= occurred <= upper <= complete and occurred <= raw <= complete <= admitted <= observed
         < number(row["scheduled_decision_epoch"]), "source_observation_clock_order_invalid")
    need(fact.get("session_id") == admission["server_session_id"], "actual_session_fact_differs")
    if family == "api":
        need(fact.get("operation") == "http_request" and fact.get("source") == "http"
             and fact.get("asset_id") == row["target_scope_id"]
             and fact.get("status_semantics") == "computed_application_result"
             and fact.get("bytes_semantics") == "computed_application_body_size"
             and fact.get("response_delivery_proved") is False, "explicit_computed_HTTP_result_semantics_required")
        method, route, status = text(fact.get("method")), text(fact.get("route")), fact.get("status")
        need(type(status) is int and 100 <= status <= 599 and route.startswith("/"), "source_supported_HTTP_fields_required")
        need("authentication" in fact, "actual_API_authentication_subfact_inventory_required")
        auth = fact["authentication"]
        if auth is not None:
            need(isinstance(auth, dict) and auth.get("method") == "ldap_bind" and auth.get("result") in {"success", "failure"},
                 "actual_LDAP_subfact_required")
        context = payload.get("api_source_proof", {}).get("assessment", {}).get("http")
        object_match = re.fullmatch(r"/api/items/([1-9][0-9]{0,8})", route)
        normalized = {"operation": "http_request", "route": route, "method": method, "status": status,
            "target": text(fact.get("target")), "object": object_match.group(1) if object_match else None,
            "auth": None if auth is None else auth["result"], "latency": number(fact.get("latency_ms")),
            "bytes": number(fact.get("bytes")), "result": None}
    else:
        operation = fact.get("operation")
        supported = DELEGATED_NATIVE_OPERATIONS if family == "native_delegated" else NATIVE_OPERATIONS
        need(operation in supported and fact.get("result") in {"success", "failure"}
             and fact.get("asset_id") == row["target_scope_id"], "supported_canonical_native_fact_required")
        normalized = {"operation": operation, "route": None, "method": None, "status": None,
            "target": text(fact.get("target_asset_id", fact.get("asset_id"))), "object": None,
            "auth": None, "latency": None, "bytes": None, "result": fact["result"]}
        context = payload.get("transport_assessment")
    # False flags in an unavailable assessment are defaults, not evidence.
    flags = context.get("source_context") if isinstance(context, dict) and context.get("status") == "known" else None
    if flags is not None:
        need(isinstance(flags, dict) and all(type(flags.get(k)) is bool for k in CONTEXT_FLAGS),
             "recomputed_public_authorization_context_required")
        flags = {key: flags[key] for key in CONTEXT_FLAGS}
    return {"event_id": text(admission["event_id"]), "occurred_epoch": occurred, **normalized, "context": flags}, {
        "event_id": admission["event_id"], "occurred_epoch": occurred,
        "occurred_interval_lower_epoch": lower, "occurred_interval_upper_epoch": upper,
        "raw_receipt_epoch": raw, "proof_complete_epoch": complete, "admitted_at_epoch": admitted,
        "pipeline_observed_epoch": observed, "received_s": complete-number(row["run_origin_epoch"])}


def _numeric(observations, family, width):
    n = len(observations);values = {name: None for name in FEATURE_NAMES}
    values.update(event_count=float(n), observed_density_per_s=n/width,
        observed_target_diversity=float(len({v["target"] for v in observations})),
        operation_entropy_bits=entropy([v["operation"] for v in observations]))
    if n >= MIN_DISTRIBUTION_SUPPORT:
        times = sorted(v["occurred_epoch"] for v in observations)
        gaps = [b-a for a, b in zip(times, times[1:])];mean = sum(gaps)/len(gaps)
        values["inter_event_gap_mean_s"] = mean
        values["inter_event_gap_cv"] = math.sqrt(sum((v-mean)**2 for v in gaps)/len(gaps))/mean if mean > 0 else None
    if family == "api":
        values.update(http_request_count=float(n), observed_route_diversity=float(len({v["route"] for v in observations})),
            observed_object_diversity=float(len({v["object"] for v in observations if v["object"] is not None})),
            method_entropy_bits=entropy([v["method"] for v in observations]),
            route_entropy_bits=entropy([v["route"] for v in observations]),
            status_entropy_bits=entropy([v["status"] for v in observations]),
            http_latency_mean_ms=sum(v["latency"] for v in observations)/n,
            http_computed_body_mean_bytes=sum(v["bytes"] for v in observations)/n)
        for digit in (2, 4, 5):values["http_status_"+str(digit)+"xx_fraction"] = sum(v["status"]//100 == digit for v in observations)/n
        auth = [v["auth"] for v in observations if v["auth"] is not None]
        values.update(api_auth_attempt_count=float(len(auth)), api_auth_success_count=float(auth.count("success")),
            api_auth_failure_count=float(auth.count("failure")), api_auth_success_fraction=auth.count("success")/len(auth) if auth else None)
    else:
        values.update(native_fact_count=float(n), native_success_fraction=sum(v["result"] == "success" for v in observations)/n)
        supported = DELEGATED_NATIVE_OPERATIONS if family == "native_delegated" else NATIVE_OPERATIONS
        for operation in supported:values["native_"+operation+"_count"] = float(sum(v["operation"] == operation for v in observations))
    known = [v["context"] for v in observations if v["context"] is not None]
    values["source_context_available_fraction"] = len(known)/n
    for field, name in CONTEXT_FLAGS.items():values[name] = sum(v[field] for v in known)/len(known) if known else None
    return values


class CausalFeatureProjectorV3:
    """Bounded offline positive history, scoped to full source/run identity.

    Prefix checkpoints and event tombstones are retained up to explicit caps;
    overflow refuses the suffix instead of silently erasing replay protection.
    Expired observed facts are not evidence of a healthy or inactive interval.
    """
    def __init__(self, *, window_seconds=2., short_horizon_s=60., long_horizon_s=3600., max_entities=4096,
                 max_events_per_entity=10000, max_total_events=100000):
        self.width = number(window_seconds)
        need(self.width in {.2, 1., 2.}, "fixed_causal_feature_window_width_required")
        self.short, self.long = number(short_horizon_s), number(long_horizon_s)
        need(0 < self.short <= self.long, "ordered_positive_history_horizons_required")
        for value in (max_entities, max_events_per_entity, max_total_events):
            need(type(value) is int and value >= 1, "bounded_positive_history_capacity_required")
        self.max_entities, self.max_per_entity, self.max_events = max_entities, max_events_per_entity, max_total_events
        self._states, self._seen, self._namespace_times = {}, set(), {}
        self._halted = False

    def _fatal(self, reason):self._halted = True;raise FeatureProjectionError(reason)

    def project(self, window):
        need(not self._halted, "feature_projection_halted")
        need(type(window) is CausalWindowV3, "exact_sealed_causal_window_required")
        row = window.as_record()
        need(type(row.get("schema_version")) is int and row["schema_version"] == 3
             and row.get("kind") in {WINDOW_KIND, CONTEXT_KIND}
             and row.get("admission_mode") == "offline_replay", "new_offline_causal_window_schema_required")
        key = _identity(row);namespace = key[:3]
        need(key[3] in SOURCE_KINDS, "explicit_supported_source_family_required")
        index = row.get("window_index");width = number(row.get("window_seconds"))
        need(type(index) is int and index >= 0 and width == self.width, "fixed_causal_window_required")
        decision, emitted = number(row.get("scheduled_decision_epoch")), number(row.get("emitted_at_epoch"))
        need(number(row.get("state_asof_epoch")) == decision <= emitted, "decision_and_emission_times_required")
        prior = self._states.get(key)
        need(prior is None or index > prior["last_index"], "replayed_or_backwards_causal_window")
        need(decision >= self._namespace_times.get(namespace, decision), "namespace_decision_clock_regression")
        if prior is None and len(self._states) >= self.max_entities:self._fatal("positive_history_entity_capacity_exceeded")
        activity = row.get("activity")
        need(isinstance(activity, list) and row.get("activity_count") == len(activity), "exact_activity_inventory_required")
        if not activity:
            need(row["kind"] == CONTEXT_KIND and row.get("state_decision_requested") is False, "context_only_window_cannot_be_a_sample")
            self._states[key] = {"last_index": index, "events": [] if prior is None else prior["events"]}
            self._namespace_times[namespace] = decision
            return None
        need(row["kind"] == WINDOW_KIND and row.get("state_decision_requested") is True, "positive_causal_sample_required")
        observations, times = [], []
        for envelope in activity:
            observed, timing = _source_observation(envelope, row);observations.append(observed);times.append(timing)
        ids = [(key, v["event_id"]) for v in observations]
        need(len(ids) == len(set(ids)) and not any(v in self._seen for v in ids), "source_observation_replayed_in_history")
        if len(self._seen)+len(ids) > self.max_events:self._fatal("positive_history_original_event_capacity_exceeded")
        # Expire by occurrence only inside the same run/reference-clock domain.
        next_states = {identity: {"last_index": state["last_index"], "events": [v for v in state["events"]
            if identity[:3] != namespace or v["occurred_epoch"] > decision-self.long]}
            for identity, state in self._states.items()}
        before = next_states.get(key, {"events": []})["events"]
        current = [v for v in observations if v["occurred_epoch"] > decision-self.long]
        if len(before)+len(current) > self.max_per_entity:self._fatal("positive_history_per_entity_capacity_exceeded")
        values = _numeric(observations, key[3], width)
        for prefix, horizon in (("short", self.short), ("long", self.long)):
            old = [v for v in before if v["occurred_epoch"] > decision-horizon]
            added = [v for v in current if v["occurred_epoch"] > decision-horizon]
            routes = {v["route"] for v in old if v["route"] is not None};new_routes = {v["route"] for v in added if v["route"] is not None}
            targets = {v["target"] for v in old};new_targets = {v["target"] for v in added}
            values.update({prefix+"_event_count": float(len(old)+len(added)), prefix+"_prior_event_count": float(len(old)),
                prefix+"_target_diversity": float(len(targets|new_targets)), prefix+"_new_target_count": float(len(new_targets-targets)),
                prefix+"_route_diversity": float(len(routes|new_routes)) if key[3] == "api" else None,
                prefix+"_new_route_count": float(len(new_routes-routes)) if key[3] == "api" else None})
        need(set(values) == set(FEATURE_NAMES) and all(v is None or type(v) in (int, float) and math.isfinite(v) for v in values.values()),
             "closed_finite_feature_registry_required")
        output = {"schema_version": 3, "kind": KIND, "feature_schema": SCHEMA,
            "feature_module_sha256": _MODULE_SHA, "source_window_id": row["window_id"], "source_window_canonical_sha256": sha(row),
            "source_admission_kind": SOURCE_KINDS[key[3]],
            "identity": {k: row[k] for k in ("run_id", "reference_clock_id", "run_origin_epoch", "source_family",
                "session_source_epoch", "public_entity_id", "server_session_id", "target_scope_id")},
            "numeric_features": values, "availability": {name: float(value is not None) for name, value in values.items()},
            "quality": {"sparse_n1": float(len(observations) == 1), "sparse_n2": float(len(observations) == 2),
                "sparse_n3plus": float(len(observations) >= 3), "whole_behavior_coverage": "unobserved",
                "healthy_idle_proved": False, "positive_history_event_counts_are_lower_bounds": True,
                "history_novelty_semantics": "set difference in the observed positive prefix; not first-ever behavior"},
            "timing": {"event_times": times, **{k: row[k] for k in ("window_start_epoch", "window_seconds", "scheduled_decision_epoch",
                "state_asof_epoch", "emitted_at_epoch", "emission_lag_s")},
                "received_s_semantics": "proof_complete_epoch_minus_run_origin; not occurrence or pipeline callback retiming"},
            "count_domains": {"event_count": "actual source observations; one HTTP transaction or one native factual projection",
                "observed_density_per_s": "admitted proof/source observations per fixed scheduled second; affected by proof/poll batching, not corporate RPS or a complete traffic/command rate",
                "api_auth_counts": "nested actual LDAP attempts; no added observations or history events",
                "native_command_count": "unavailable: canonical native facts lack command correlation IDs",
                "native_session_open_count": "actual local session_open proof in the new delegated source; never remote_session_open; unavailable in old native/API contracts",
                "observed_object_diversity": "distinct explicit numeric /api/items/N identifiers; not full object coverage",
                "http_status_and_bytes": "computed application result/body size; no delivered-response claim"},
            "history_policy": {"window_seconds": self.width, "short_horizon_s": self.short, "long_horizon_s": self.long,
                "max_entities": self.max_entities, "max_events_per_entity": self.max_per_entity,
                "max_total_original_event_ids": self.max_events,
                "full_source_epoch_in_identity": True, "distribution_minimum_support": MIN_DISTRIBUTION_SUPPORT},
            "operational": {"statistical_proposal_only": True, "model_applicable": False,
                "fitted_preprocessing": False, "calibrated": False, "freshness_policy_applied": False,
                "attack_state_assigned": False, "intent_or_physical_agent_proved": False}}
        output["feature_id"] = sha(output)
        sealed = CausalFeaturesV3(output, _authority=_TOKEN)
        next_states[key] = {"last_index": index, "events": before+current}
        self._states = next_states;self._seen.update(ids);self._namespace_times[namespace] = decision
        return sealed

    def diagnostics(self):
        return {"kind": "bounded_positive_feature_history_v3", "entity_checkpoints": len(self._states),
            "retained_original_event_ids": len(self._seen), "retained_positive_events": sum(len(v["events"]) for v in self._states.values()),
            "halted": self._halted, "healthy_idle_proved": False, "statistical_proposal_only": True}
