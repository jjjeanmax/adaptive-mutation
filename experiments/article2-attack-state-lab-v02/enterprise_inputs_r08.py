"""Protected-source inputs for the r08 research candidate; no model or traffic.

Business roles come from operator-enrolled, time-bounded principal bindings.
Neither a request field, an IP address nor a valid test permit supplies a role
or a benign label. The r07 source/authorization/native admission is reused.
"""
from __future__ import annotations

import copy
import hashlib
from itertools import groupby
import json
import math
from pathlib import Path
import re

import numpy as np

from authorization_evidence import (admit_authorization_windows,
                                    assess_state_source_support)
from authz_context import assess_native_authorization
from enterprise_applicability import assess_applicability
from enterprise_context import (NativeOutcomeHistory, admit_native_windows,
                                assess_native_outcomes, validate_native_windows)
from telemetry_adapter import normalize_events

PROTOCOL_SHA256 = "eaf2f7501566ca99eafcd7d04b3fd0f4098d7680746b9a7ef913def49a0d6798"
ENROLLMENT_FIELD = "enterprise_context_enrollment_r08"
_TOKEN = object()
_FORBIDDEN = {"scenario", "state_label", "attack_binary", "behavior_label",
              "behavior_labels", "attack_id", "attack_ids", "ground_truth",
              "q_true", "truth", "campaign", "campaign_id", "split"}
_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_.:-]{0,95}")


def _encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def _finite(value):
    return type(value) in (int, float) and math.isfinite(value) and value >= 0


def _no_truth(value):
    if isinstance(value, dict):
        if _FORBIDDEN.intersection(value):
            raise ValueError("ground truth or split fields in observations")
        for child in value.values():
            _no_truth(child)
    elif isinstance(value, list):
        for child in value:
            _no_truth(child)


def load_protocol(path=None, expected_sha256=PROTOCOL_SHA256):
    path = Path(path) if path is not None else Path(__file__).parent/"config/enterprise_research_r08.json"
    text = path.read_bytes().decode("utf-8").replace("\r\n", "\n")
    if "\r" in text or hashlib.sha256(text.encode()).hexdigest() != expected_sha256:
        raise ValueError("independently pinned UTF8-LF research protocol required")
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate protocol JSON member")
            result[key] = value
        return result
    def invalid(value):
        raise ValueError("nonfinite protocol JSON")
    result = json.loads(text, object_pairs_hook=pairs, parse_constant=invalid)
    if result.get("protocol_id") != "lab02-enterprise-state-r08" or result.get("schema_version") != 1:
        raise ValueError("unsupported research protocol")
    return result


def validate_enrollment(profile):
    value = profile.get(ENROLLMENT_FIELD)
    if not isinstance(value, dict) or set(value) != {
            "schema_version", "service_classes", "interaction_classes", "principal_roles"}:
        raise ValueError("explicit operator-enrolled r08 context mapping required")
    if type(value["schema_version"]) is not int or value["schema_version"] != 1:
        raise ValueError("unsupported context enrollment")
    for field in ("service_classes", "interaction_classes"):
        mapping = value[field]
        if not isinstance(mapping, dict) or not mapping or len(mapping) > 4096:
            raise ValueError("bounded enrolled context mapping required")
        for key, name in mapping.items():
            if (not isinstance(key, str) or not key or len(key) > 256 or not isinstance(name, str)
                    or not _NAME.fullmatch(name) or name in {"mixed", "unknown"}):
                raise ValueError("invalid enrolled context class")
    bindings = value["principal_roles"]
    if not isinstance(bindings, list) or len(bindings) > 16384:
        raise ValueError("bounded principal-role enrollment required")
    intervals = {}
    for binding in bindings:
        if not isinstance(binding, dict) or set(binding) != {
                "principal_id", "role", "valid_from_epoch", "valid_until_epoch"}:
            raise ValueError("time-bounded principal-role binding required")
        principal, role = binding["principal_id"], binding["role"]
        start, end = binding["valid_from_epoch"], binding["valid_until_epoch"]
        if (not isinstance(principal, str) or not principal or len(principal) > 256
                or not isinstance(role, str) or not _NAME.fullmatch(role) or role in {"mixed", "unknown"}
                or not _finite(start) or not _finite(end) or start >= end):
            raise ValueError("invalid principal-role binding")
        prior = intervals.setdefault(principal, [])
        if any(start < previous_end and previous_start < end for previous_start, previous_end in prior):
            raise ValueError("overlapping principal-role bindings")
        prior.append((start, end))
    return value


class AdmittedEnterpriseBatch:
    """Detached original inputs with loader-bound authentication provenance."""
    __slots__ = ("_records", "_profile", "authorization", "native", "_sealed")

    def __init__(self, records, profile, authorization, native, *, _token=None):
        if _token is not _TOKEN:
            raise ValueError("use protected-source admission before r08 features")
        object.__setattr__(self, "_records", _encoded(records))
        object.__setattr__(self, "_profile", _encoded(profile))
        object.__setattr__(self, "authorization", authorization)
        object.__setattr__(self, "native", native)
        object.__setattr__(self, "_sealed", True)

    def __setattr__(self, name, value):
        raise AttributeError("admitted enterprise input is immutable")

    @property
    def records(self):
        return json.loads(self._records)

    @property
    def profile(self):
        return json.loads(self._profile)

    def normalized_records(self):
        rows, profile = self.records, self.profile
        # Recheck the assessment objects too, before touching model features.
        admit_authorization_windows(rows, profile, self.authorization)
        validate_native_windows(rows)
        admit_native_windows(rows, profile, self.native)
        for row in rows:
            normalized = normalize_events(row["events"])
            row["events"] = normalized["events"]
            # The normalizer's mask lists permitted parsers, not monitored
            # source health. No coverage/healthy-idle fact is inferred here.
            row.pop("available_sources", None)
            row["normalization_allowed_sources"] = normalized["available_sources"]
            row["observed_sources"] = sorted({event["source"] for event in normalized["events"]})
            row["source_availability_status"] = "unmeasured"
            row["normalization_counts"] = normalized["counts"]
        return rows


def admit_inputs(records, profile, authorization, native=None):
    _no_truth(records)
    if not isinstance(profile, dict) or "native_authorization_contract" not in profile:
        raise ValueError("r08 requires the protected V2 authorization source loader")
    admitted = admit_authorization_windows(records, profile, authorization)
    if admitted.get("required") is not True:
        raise ValueError("explicit source admission required")
    validate_native_windows(records)
    admit_native_windows(records, profile, native)
    validate_enrollment(profile)
    for row in records:
        if row.get("clock_domain") != "run_relative" or not _finite(row.get("run_start_epoch")):
            raise ValueError("explicit shared run-relative clock required")
        for event in row["events"]:
            if event["occurred_s"] < 0 or event["received_s"] < event["occurred_s"]:
                raise ValueError("invalid event/first-receipt order")
    return AdmittedEnterpriseBatch(records, profile, authorization, native, _token=_TOKEN)


def contexts_for(batch):
    if not isinstance(batch, AdmittedEnterpriseBatch):
        raise ValueError("admitted enterprise inputs required")
    rows = batch.normalized_records()
    mapping = validate_enrollment(batch.profile)
    contexts, diagnostics = [], []
    for row in rows:
        services, interactions, roles, reasons = set(), set(), set(), set()
        for event in row["events"]:
            assessment = batch.authorization.assessments_by_event[event["event_id"]]
            observed = assessment.observation
            service = mapping["service_classes"].get(observed["asset_id"])
            interaction = mapping["interaction_classes"].get(observed["operation"])
            services.add(service);interactions.add(interaction)
            if service is None:
                reasons.add("service_class_not_enrolled")
            if interaction is None:
                reasons.add("interaction_class_not_enrolled")
            principal = assessment.to_dict()["principal_id"] if assessment.available else None
            matched = [binding["role"] for binding in mapping["principal_roles"]
                       if principal is not None and binding["principal_id"] == principal
                       and binding["valid_from_epoch"] <= observed["server_epoch"] < binding["valid_until_epoch"]]
            role = matched[0] if len(matched) == 1 else None
            roles.add(role)
            if role is None:
                reasons.add("authenticated_business_role_unavailable")
        service = next(iter(services)) if len(services) == 1 else None
        role = next(iter(roles)) if len(roles) == 1 else None
        interaction = ("unknown" if None in interactions else
                       next(iter(interactions)) if len(interactions) == 1 else "mixed")
        if len(services) > 1:
            reasons.add("mixed_service_classes")
        if len(roles) > 1:
            reasons.add("mixed_or_partially_unverified_roles")
        contexts.append({"service_class": service, "interaction_class": interaction, "principal_role": role})
        diagnostics.append({"reasons": sorted(reasons), "authorization_snapshot_sha256": batch.authorization.snapshot_sha256,
                            "context_is_benign_label": False})
    return contexts, diagnostics


def evidence_applicability(batch, distributions, *, decision_times=None):
    """Evaluate the existing evidence contracts before r08 policy selection.

    This preserves the current admitted source scope, including IAM-only q2 and
    local-collection q5. New source types require separate enrolled adapters.
    No accepted state, attack alert or transition is manufactured here.
    """
    if not isinstance(batch, AdmittedEnterpriseBatch):
        raise ValueError("admitted enterprise inputs required")
    rows, profile = batch.normalized_records(), batch.profile
    if len(distributions) != len(rows):
        raise ValueError("one final state distribution per observed window required")
    times = ([NativeOutcomeHistory.received_cutoff(row) for row in rows]
             if decision_times is None else list(decision_times))
    if len(times) != len(rows):
        raise ValueError("one explicit decision time per observed window required")
    checked_distributions = []
    for row, distribution, decision in zip(rows, distributions, times):
        if not _finite(decision) or decision < NativeOutcomeHistory.received_cutoff(row):
            raise ValueError("decision cannot precede a first receipt")
        if distribution is not None:
            values = np.asarray(distribution)
            if (values.shape != (6,) or values.dtype.kind not in "fiu" or not np.isfinite(values).all()
                    or np.any(values < 0) or not np.isclose(values.sum(), 1.)):
                raise ValueError("finite six-state normalized distribution required")
            checked_distributions.append(values.astype(float))
        else:
            checked_distributions.append(None)
    histories, consumed_by_clock, result = {}, {}, [None]*len(rows)
    def group_key(i):
        return rows[i]["clock_domain"], rows[i]["run_start_epoch"], NativeOutcomeHistory.received_cutoff(rows[i])
    order = sorted(range(len(rows)), key=group_key)
    for clock_and_receipt, indices in groupby(order, key=group_key):
        indices = list(indices)
        clock = clock_and_receipt[:2]
        if clock not in histories:
            histories[clock] = NativeOutcomeHistory(profile, batch.native)
            consumed_by_clock[clock] = set()
        history, consumed = histories[clock], consumed_by_clock[clock]
        for i in indices:
            history.observe(rows[i])
        for i in indices:
            if checked_distributions[i] is None:
                result[i] = {"applicable": False, "reasons": ["model_distribution_unavailable"],
                             "observed_effects": _effects(rows[i])}
                continue
            row, state = rows[i], int(np.argmax(checked_distributions[i]))
            checks = {
                "deployment": assess_applicability(row, state, profile, decision_time_s=times[i]),
                "native_outcome": assess_native_outcomes(row, state, profile, batch.native,
                                                          consumed, history=history, decision_time_s=times[i]),
                "authorization": assess_native_authorization(row, state, profile, batch.authorization.assessments_by_event),
                "state_source": assess_state_source_support(row, state, profile)}
            reasons = [reason for check in checks.values() if check is not None and not check["applicable"]
                       for reason in check["reasons"]]
            result[i] = {"applicable": not reasons, "reasons": sorted(set(reasons)), "checks": checks,
                         "candidate_state": state, "decision_time_s": times[i], "observed_effects": _effects(row)}
    return result


def _effects(row):
    return [{"event_id": event["event_id"], "source": event["source"],
             "operation": event.get("operation"), "result": event.get("result")}
            for event in row["events"]]
