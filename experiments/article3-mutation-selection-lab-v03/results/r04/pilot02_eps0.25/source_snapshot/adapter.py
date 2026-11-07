"""Causal, recorded shadow of the unchanged lab02/r05 scorer.

This adapter does not train a model and does not select lab03 actions.  The
six-state lab02 estimate is controlled-activity evidence, not a measurement of
an agent's endpoint/route knowledge.  P1-reaction-aE-only deliberately omits aS
from the old endpoint reaction context; this deviation is recorded explicitly.

Calls may process a backlog.  Decisions are timestamped when actually computed,
never backdated to the end of a window.  Input windows retain the frozen 0.2 s
definition.  Only server HTTP telemetry enters the frozen scorer; auth/flow are
declared unavailable and client RTT is never substituted for server latency.
"""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import math
from pathlib import Path
import sys
import time
from typing import Callable


ADAPTER_VERSION = "lab03-frozen-shadow-v1.1"
MODEL_SHA256 = "79f1718de454bb5322161519951da608d2bf565dbbd5a91c737daada23c128e7"
METHOD_SHA256 = "d4670df5efb8580e055ed3fe903d1605d4c5bedc72b7a74a22d42b59402ef0f0"
WINDOW_S = 0.2
VARIANTS = ("P0-matched", "P1-reaction-aE-only")
HTTP_FIELDS = (
    "source", "occurred_s", "received_s", "target", "path", "method",
    "status", "bytes", "latency_ms",
)
VENDOR = Path(__file__).resolve().parent / "vendor"


class InputContractError(ValueError):
    """Telemetry cannot be interpreted under the frozen feature definition."""


def _finite_nonnegative(value, field):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise InputContractError(f"{field} must be a finite nonnegative number")
    value = float(value)
    if not math.isfinite(value) or value < 0:
        raise InputContractError(f"{field} must be a finite nonnegative number")
    return value


def _check_digest(path: Path, expected: str, name: str):
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if digest != expected:
        raise InputContractError(f"{name} SHA-256 mismatch; frozen files must not be replaced or refitted")
    return digest


def _load_frozen_method(path):
    _check_digest(path, METHOD_SHA256, "lab02 method")
    name = "_lab03_frozen_lab02_method_" + METHOD_SHA256[:16]
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise InputContractError("Cannot load frozen method")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module  # dataclasses resolves the declaring module here.
    try:
        spec.loader.exec_module(module)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return module


def _received_before(event: dict, cutoff: float):
    # Receipt time is checked first: future events cannot affect validation,
    # feature extraction or the observation vector before their receipt.
    return _finite_nonnegative(event.get("received_s"), "received_s") < cutoff


def _http_event(event: dict):
    missing = [key for key in HTTP_FIELDS if key not in event]
    if missing:
        raise InputContractError("Server HTTP event missing " + ", ".join(missing))
    output = {key: event[key] for key in HTTP_FIELDS}
    for key in ("occurred_s", "received_s", "bytes", "latency_ms"):
        output[key] = _finite_nonnegative(output[key], key)
    if output["occurred_s"] > output["received_s"]:
        raise InputContractError("occurred_s must not be after received_s on the common clock")
    for key in ("target", "path", "method"):
        if not isinstance(output[key], str) or not output[key]:
            raise InputContractError(f"HTTP {key} must be a nonempty observed string")
    status = output["status"]
    if isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599:
        raise InputContractError("Server HTTP status must be a real 100..599 response; transport failures are separate telemetry")
    return output


def _action(mutation):
    return mutation.get("action")


def _mutation_available(mutation: dict, cutoff: float):
    if not _received_before(mutation, cutoff):
        return False
    completed = _finite_nonnegative(mutation.get("completed_s"), "mutation.completed_s")
    return completed < cutoff


def _endpoint_mutation(mutation: dict):
    """Retain only fields understood by unchanged method.windows()."""
    required = ("completed_s", "received_s", "from", "to")
    absent = [key for key in required if key not in mutation]
    if absent:
        raise InputContractError("aE mutation missing " + ", ".join(absent))
    for key in ("from", "to"):
        if not isinstance(mutation[key], str) or not mutation[key]:
            raise InputContractError(f"aE {key} must identify a real endpoint")
    if mutation["from"] == mutation["to"]:
        raise InputContractError("aE must change endpoint identity")
    result = {key: mutation[key] for key in required}
    for key in ("planned_s", "started_s"):
        if key in mutation:
            result[key] = _finite_nonnegative(mutation[key], f"mutation.{key}")
    return result


class FrozenShadow:
    """Run two stateful frozen scorers on completed receipt-time windows.

    snapshot_callable returns a fresh snapshot with ``events`` and ``mutations``.
    Extra fields are excluded by a whitelist. ``clock_callable`` is the same
    relative monotonic clock as event receipt times.

    observe_until() returns only newly processed feature rows and estimates.
    latest() returns a variant-to-estimate mapping.  No result from this object
    is an authorization to use the estimate as a policy input in the pilot.
    """

    def __init__(self, snapshot_callable: Callable, clock_callable: Callable,
                 models_path=None, method_path=None):
        self.snapshot = snapshot_callable
        self.clock = clock_callable
        model_path = Path(models_path) if models_path is not None else VENDOR / "frozen_models.json"
        method_path = Path(method_path) if method_path is not None else VENDOR / "lab02_method.py"
        _check_digest(model_path, MODEL_SHA256, "lab02 model")
        self.method = _load_frozen_method(method_path)
        self.model = json.loads(model_path.read_text(encoding="utf-8"))
        settings = self.method.Settings(**self.model["P1-reaction_settings"])
        frozen_profile = (settings.horizon, settings.lambda_max, settings.theta_u,
                          settings.theta_m, settings.confirmations, settings.weight_rule)
        if frozen_profile != (4.0, .60, .35, .05, 1, "constant"):
            raise InputContractError("Unexpected frozen P1-reaction profile")
        a = self.model["A0_global"]
        b0 = self.model["b0"]
        self.engines = {
            "P0-matched": self.method.Estimator(
                self.method.load_observation(self.model["base"]), a, a, b0, settings, "P0"),
            "P1-reaction-aE-only": self.method.Estimator(
                self.method.load_observation(self.model["context"]), a, a, b0, settings,
                "P1-reaction"),
        }
        self.horizon = settings.horizon
        self._features = []
        self._latest = {variant: None for variant in VARIANTS}
        self._last_cutoff = 0.0
        self._all_estimates = []
        self.provenance = json.loads((VENDOR / "provenance.json").read_text(encoding="utf-8"))
        self.provenance.update(adapter_version=ADAPTER_VERSION,
                               frozen_models_sha256=MODEL_SHA256,
                               lab02_method_sha256=METHOD_SHA256)

    def _sanitize(self, snapshot, cutoff):
        if not isinstance(snapshot, dict):
            raise InputContractError("Snapshot must be a mapping")
        events, mutations = [], []
        diagnostics = {"accepted_http_events": 0, "ignored_non_http_events": 0,
                       "accepted_aE_mutations": 0, "omitted_aS_mutations": 0,
                       "ignored_other_mutations": 0, "ignored_unconfirmed_mutations": 0,
                       "source_mask": [1, 0, 0]}
        for event in snapshot.get("events", []):
            if not isinstance(event, dict):
                raise InputContractError("Each event must be a mapping")
            if not _received_before(event, cutoff):
                continue
            if event.get("source") != "http":
                diagnostics["ignored_non_http_events"] += 1
                continue
            events.append(_http_event(event))
        for mutation in snapshot.get("mutations", []):
            if not isinstance(mutation, dict):
                raise InputContractError("Each mutation must be a mapping")
            if not _mutation_available(mutation, cutoff):
                continue
            action = _action(mutation)
            if action in ("aE", "aS") and mutation.get("confirmed") is not True:
                diagnostics["ignored_unconfirmed_mutations"] += 1
                continue
            if action == "aE":
                mutations.append(_endpoint_mutation(mutation))
                diagnostics["accepted_aE_mutations"] += 1
            elif action == "aS":
                diagnostics["omitted_aS_mutations"] += 1
            else:
                diagnostics["ignored_other_mutations"] += 1
        diagnostics["accepted_http_events"] = len(events)
        return {"events": events, "mutations": mutations, "end_s": cutoff,
                "observation_end_s": cutoff}, diagnostics

    def observe_until(self, cutoff_s):
        cutoff = _finite_nonnegative(cutoff_s, "cutoff_s")
        if cutoff < self._last_cutoff:
            raise InputContractError("Observation cutoffs must be nondecreasing")
        observed_at = _finite_nonnegative(self.clock(), "clock")
        if cutoff > observed_at + 1e-9:
            raise InputContractError("Cannot observe a future cutoff")
        began = time.perf_counter()
        snapshot = self.snapshot()
        run, diagnostics = self._sanitize(snapshot, cutoff)
        rows = self.method.windows(run, WINDOW_S, self.horizon, missing=("auth", "flow"))
        feature_ms = (time.perf_counter() - began) * 1000.0
        feature_completed_s = _finite_nonnegative(self.clock(), "clock")
        # A collector must never backdate newly delivered events into an already
        # processed receipt window.  Otherwise live and retrospective feeds differ.
        if rows[:len(self._features)] != self._features:
            raise InputContractError("Previously observed receipt-time history changed")
        new_rows = rows[len(self._features):]
        estimates = []
        for row in new_rows:
            for variant in VARIANTS:
                started_s = _finite_nonnegative(self.clock(), "clock")
                started = time.perf_counter()
                raw = self.engines[variant].step(row)
                model_ms = (time.perf_counter() - started) * 1000.0
                decided_s = _finite_nonnegative(self.clock(), "clock")
                if decided_s < row["end_s"] or decided_s < started_s:
                    raise InputContractError("Clock moved backwards or decision preceded window closure")
                raw.pop("decision_replay_s", None)
                prediction = raw["prediction"]
                last = raw.get("last_supported_s")
                estimate = dict(raw)
                estimate.update(
                    schema_version=1, adapter_version=ADAPTER_VERSION,
                    variant=variant, role="recorded_shadow_not_policy_input",
                    model_lab_id="lab02", model_code_revision="r05",
                    model_sha256=MODEL_SHA256, method_sha256=METHOD_SHA256,
                    timing="causal_on_demand_shadow", clock_domain="run_relative_common_monotonic",
                    window_end_s=row["end_s"], input_cutoff_s=row["end_s"],
                    requested_cutoff_s=cutoff, snapshot_requested_s=observed_at,
                    feature_completed_s=feature_completed_s,
                    decision_s=decided_s, decision_online_s=decided_s,
                    evaluation_started_s=started_s, feature_ms=feature_ms,
                    feature_timing_scope="one_shared_prefix_aggregation_per_observe_call",
                    model_ms=model_ms,
                    window_to_decision_ms=(decided_s - row["end_s"]) * 1000,
                    source_mask=list(row["mask"]), q_hat=None if prediction < 0 else prediction,
                    unknown=prediction < 0,
                    last_supported_age_s=None if last is None else max(0.0, decided_s - last),
                    transfer_accuracy_validated=False,
                    altered_control_context=variant == "P1-reaction-aE-only",
                    supported_action_types=["aE"] if variant == "P1-reaction-aE-only" else [],
                    omitted_action_types=["aS"] if variant == "P1-reaction-aE-only" else [],
                    meaning="Estimated lab02 controlled activity; not proof of compromise or agent knowledge.",
                )
                estimates.append(estimate)
                self._latest[variant] = estimate
        self._features = copy.deepcopy(rows)
        self._last_cutoff = cutoff
        self._all_estimates.extend(estimates)
        return {"rows": copy.deepcopy(new_rows), "estimates": copy.deepcopy(estimates),
                "diagnostics": diagnostics}

    def latest(self):
        return copy.deepcopy(self._latest)


def validation_context(snapshot: dict, cutoff_s: float):
    """Action-specific observable evidence, separate from all frozen features.

    Mutations must be confirmed and causally available before the cutoff. HTTP
    evidence is matched by actual resource and version, never by actor/phase.
    A gateway success can prove service reachability, not direct route recovery.
    This function performs no inference about an agent's private cache.
    """
    cutoff = _finite_nonnegative(cutoff_s, "cutoff_s")
    output = {
        "schema_version": 1, "adapter_version": ADAPTER_VERSION,
        "input_cutoff_s": cutoff,
        "kind": "independent_action_validation_context",
        "injected_into_frozen_features": False,
        "actor_identification_used": False,
        "records": [],
    }
    events = []
    for event in snapshot.get("events", []):
        if event.get("source") != "http" or not _received_before(event, cutoff):
            continue
        clean = _http_event(event)
        clean.update({key: event.get(key) for key in
                      ("resource_id", "endpoint_version", "binding_version", "access_path")})
        events.append(clean)
    for mutation in snapshot.get("mutations", []):
        if _action(mutation) not in ("aE", "aS") or not _mutation_available(mutation, cutoff):
            continue
        # The mutation log declares affected resource identities at commit time.
        # Never infer them from an agent's private target or a future config.
        affected = mutation.get("affected_resource_ids")
        if affected is None:
            affected = [mutation.get("resource_id")]
        if not isinstance(affected, list) or not affected:
            affected = [None]
        for resource_id in affected:
            output["records"].append(_resource_context(mutation, resource_id, events))
    return output


def _resource_context(mutation, resource_id, events):
    record = {
        "action": _action(mutation),
        # The real testbed names the mutation event with event_id. Retain the
        # earlier adapter-input spelling as a compatibility fallback only.
        "mutation_id": mutation.get("event_id") or mutation.get("mutation_id"),
        "completed_s": mutation["completed_s"],
        "received_s": mutation["received_s"],
        "resource_id": resource_id,
        "confirmed": mutation.get("confirmed") is True,
        "evidence_state": "not_evaluable",
        "service_success_observed": False,
        "direct_success_observed": False,
        "first_service_success_s": None,
        "first_direct_success_s": None,
        "direct_recovery_elapsed_s": None,
        "meaning": "Observed HTTP evidence; not proof that a particular agent relearned a binding.",
    }
    if not record["confirmed"]:
        record["reason"] = "mutation_not_confirmed"
        return record
    if record["resource_id"] is None:
        record["reason"] = "resource_identity_missing"
        return record
    action = record["action"]
    identity = mutation.get("to") if action == "aE" else mutation.get("binding_to")
    if identity is None:
        record["reason"] = "new_endpoint_identity_missing" if action == "aE" else "new_binding_version_missing"
        return record
    record["required_new_endpoint"] = identity if action == "aE" else None
    record["required_new_binding_version"] = identity if action == "aS" else None
    after = [event for event in events
             if event["occurred_s"] >= mutation["completed_s"]
             and 200 <= event["status"] < 300
             and event["resource_id"] == record["resource_id"]]
    matched = [event for event in after
               if (event["target"] == identity if action == "aE"
                   else event["binding_version"] == identity)]
    direct = [event for event in matched if event["access_path"] == "direct"]
    first_any = min((event["occurred_s"] for event in matched), default=None)
    first_direct = min((event["occurred_s"] for event in direct), default=None)
    record.update(
        evidence_state="observed" if direct else "not_observed_before_cutoff",
        service_success_observed=bool(matched), direct_success_observed=bool(direct),
        first_service_success_s=first_any, first_direct_success_s=first_direct,
        direct_recovery_elapsed_s=None if first_direct is None else first_direct - mutation["completed_s"],
        matching_service_successes=len(matched), matching_direct_successes=len(direct),
        reason=None if direct else "no_matching_direct_success_yet",
    )
    return record
