"""R08 optional elapsed-time CTMC candidate; no evidence/state admission here.

TRAIN input is [{trajectory_id, samples:[{receipt_time_s, state_label, coverage}]}].
An optional episode partition must be train. Labels are independent q0..q5 or
None. Each sample's coverage attests the ENTIRE preceding interval. Coverage and
endpoint labels DO NOT attest the continuous hidden-state path, its dwell time,
or the time/number of transitions between endpoints. This endpoint-only API
therefore cannot fit Q, including when its sample-support screening passes.
Independent TRAIN state-path admission is not implemented. No endpoint delta is
reported as confirmed dwell exposure, even for two equal endpoint labels.

The adapter authenticates coverage, labels, timestamps and entity keys. This
helper's propagated distribution never proves a current q3/q4/q5 outcome.
"""
from __future__ import annotations
import hashlib
import json
import math
import re

import numpy as np
from scipy.linalg import expm
from elapsed_history import coverage_state, finite_time, history_policy

ARTIFACT_KIND = "r08_elapsed_ctmc_train_candidate"


def _canonical(value):return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
def _sha(raw):return hashlib.sha256(raw).hexdigest()


def _strict(raw):
    def pairs(values):
        result = {}
        for key, value in values:
            if key in result:raise ValueError("duplicate protocol field")
            result[key] = value
        return result
    def invalid(_):raise ValueError("nonfinite protocol number")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)


def _pinned_protocol(policy, protocol_sha256):
    if not isinstance(protocol_sha256, str) or not re.fullmatch(r"[a-f0-9]{64}", protocol_sha256):raise ValueError("explicit frozen protocol SHA256 required")
    # The public protocol has a UTF8+LF text pin, portable across a Git CRLF
    # checkout. Only protocol text is normalized; source evidence/timestamps and
    # artifacts are never rewritten. Parsed policies retain file member order.
    raw = policy if isinstance(policy, bytes) else (json.dumps(policy, indent=2, ensure_ascii=False, allow_nan=False)+"\n").encode("utf-8")
    raw = raw.decode("utf-8").replace("\r\n", "\n").encode("utf-8")
    if _sha(raw) != protocol_sha256:raise ValueError("frozen protocol byte pin mismatch")
    value = _strict(raw)
    if not isinstance(value, dict) or "history_policy" not in value or "temporal_policy" not in value:raise ValueError("complete pinned research protocol required")
    return value


def temporal_policy(policy):
    policy = policy.get("temporal_policy", policy) if isinstance(policy, dict) else policy
    fields = {"alpha_off_diagonal", "beta_exposure_s", "min_observed_intervals_per_state", "min_trajectories_per_state"}
    if not isinstance(policy, dict) or not fields <= set(policy):raise ValueError("complete temporal policy required")
    result = {key: policy[key] for key in fields}
    for key in ("alpha_off_diagonal", "beta_exposure_s"):
        if finite_time(result[key], key) <= 0:raise ValueError("positive temporal smoothing required")
    for key in ("min_observed_intervals_per_state", "min_trajectories_per_state"):
        if type(result[key]) is not int or result[key] <= 0:raise ValueError("positive fresh TRAIN support minima required")
    return result


def _distribution(value):
    value = np.asarray(value, dtype=float)
    if value.shape != (6,) or not np.isfinite(value).all() or np.any(value < 0) or not np.isclose(value.sum(), 1., atol=1e-8):
        raise ValueError("finite normalized six-state distribution required")
    return value / value.sum()


def _generator(value):
    value = np.asarray(value, dtype=float)
    if value.shape != (6, 6) or not np.isfinite(value).all():raise ValueError("finite six-state generator required")
    off = value.copy();np.fill_diagonal(off, 0.)
    if np.any(off < 0) or np.any(np.diag(value) > 0) or not np.allclose(value.sum(axis=1), 0., atol=1e-10):
        raise ValueError("generator needs nonnegative off-diagonals and zero row sums")
    return value.copy()


def elapsed_transition_matrix(generator, elapsed_s):
    generator = _generator(generator);elapsed = finite_time(elapsed_s, "elapsed duration")
    matrix = expm(generator * elapsed)
    if not np.isfinite(matrix).all() or np.min(matrix) < -1e-10 or not np.allclose(matrix.sum(axis=1), 1., atol=1e-9):
        raise ValueError("elapsed matrix exponential is not numerically stochastic")
    matrix = np.maximum(matrix, 0.)
    return matrix / matrix.sum(axis=1, keepdims=True)


def fit_elapsed_transition(train_episodes, policy, *, partition="train", protocol_sha256):
    """Validate endpoint inventory and return a conservative Q=None artifact.

    Formal endpoint support is only a screening diagnostic. A source monitor
    proves observation coverage, not a continuous q-state path. Fitting from
    independently confirmed dwell/transition records requires a separately
    reviewed admission API; caller assertions or extra sample fields do not
    supply it. pi is a diagnostic endpoint-start prior, never a fitted model.
    """
    if partition != "train":raise ValueError("elapsed transition fit is TRAIN only")
    protocol = _pinned_protocol(policy, protocol_sha256);temporal = temporal_policy(protocol);history = history_policy(protocol)
    if not isinstance(train_episodes, list) or not 1 <= len(train_episodes) <= 10000:raise ValueError("bounded fresh TRAIN trajectories required")
    endpoint_counts = np.zeros((6, 6), dtype=int);endpoint_delta = np.zeros(6);intervals = np.zeros(6, dtype=int);initial = np.zeros(6, dtype=int)
    trajectories = [set() for _ in range(6)];seen = set();sample_count = 0
    skipped = {"unknown_endpoint": 0, "unobserved_interval": 0}
    for episode in train_episodes:
        if (not isinstance(episode, dict) or not {"trajectory_id", "samples"} <= set(episode)
                or set(episode)-{"trajectory_id", "samples", "partition"} or episode.get("partition", "train") != "train"):
            raise ValueError("closed TRAIN episode required")
        identifier = episode["trajectory_id"]
        if not isinstance(identifier, str) or not 0 < len(identifier) <= 512 or identifier in seen:raise ValueError("unique actual TRAIN trajectory required")
        seen.add(identifier);samples = episode["samples"]
        if not isinstance(samples, list) or not samples:raise ValueError("nonempty labeled TRAIN samples required")
        sample_count += len(samples)
        if sample_count > 1000000:raise ValueError("bounded TRAIN sample inventory exceeded")
        previous = None
        for sample in samples:
            if not isinstance(sample, dict) or set(sample) != {"receipt_time_s", "state_label", "coverage"}:raise ValueError("exact confirmed TRAIN sample fields required")
            instant = finite_time(sample["receipt_time_s"], "TRAIN receipt");coverage = coverage_state(sample["coverage"]);state = sample["state_label"]
            if state is not None and (type(state) is not int or not 0 <= state < 6):raise ValueError("TRAIN state must be q0..q5 or explicit unknown")
            if previous is None:
                if state is not None and coverage != "unobserved":initial[state] += 1
            else:
                old_time, old_state = previous
                if instant <= old_time:raise ValueError("TRAIN receipt clock must strictly advance")
                if state is None or old_state is None:skipped["unknown_endpoint"] += 1
                elif coverage == "unobserved":skipped["unobserved_interval"] += 1
                else:
                    endpoint_delta[old_state] += instant-old_time;intervals[old_state] += 1;trajectories[old_state].add(identifier)
                    if state != old_state:endpoint_counts[old_state, state] += 1
            previous = instant, state
    alpha = float(temporal["alpha_off_diagonal"])
    supported = [bool(intervals[q] >= temporal["min_observed_intervals_per_state"] and len(trajectories[q]) >= temporal["min_trajectories_per_state"]) for q in range(6)]
    status = "refused_state_path_not_independently_confirmed" if all(supported) else "refused_insufficient_train_support"
    pi = (initial+alpha)/(initial.sum()+6*alpha)
    artifact = {"schema_version": 1, "kind": ARTIFACT_KIND, "status": status,
        "partition": "train", "protocol_sha256": protocol_sha256, "temporal_policy": temporal, "history_policy": history,
        "training_inventory_sha256": _sha(_canonical(train_episodes)), "trajectory_count": len(seen), "sample_count": sample_count,
        "support": {"intervals_per_state": [0]*6, "trajectories_per_state": [0]*6,
            "exposure_s_per_state": [0.]*6, "off_diagonal_transition_counts": np.zeros((6, 6), dtype=int).tolist(),
            "initial_counts": initial.tolist(), "state_support_met": [False]*6, "skipped_intervals": skipped},
        "diagnostics": {"independent_train_state_path_admitted": False,
            "endpoint_delta_is_confirmed_dwell": False, "equal_endpoints_prove_no_hidden_transition": False,
            "state_path_admission_implemented": False, "pi_is_diagnostic_endpoint_start_prior": True,
            "endpoint_screening_not_confirmed_dwell": {"intervals_per_left_endpoint_state": intervals.tolist(),
                "trajectories_per_left_endpoint_state": [len(values) for values in trajectories],
                "sum_receipt_delta_s_by_left_endpoint_state": endpoint_delta.tolist(),
                "changed_endpoint_counts": endpoint_counts.tolist(), "formal_sample_support_met": supported}},
        "Q": None, "pi": pi.tolist(), "native_evidence_proved": False,
        "interpretation": "Endpoint-only TRAIN samples cannot identify continuous-state dwell or transition times; elapsed CTMC fit is unavailable."}
    artifact["artifact_sha256"] = _sha(_canonical(artifact))
    return artifact


class ElapsedStateFilter:
    """Only propagate/model-weight distributions; never produce accepted state.

    Coverage and model availability are independent. None emission advances a
    diagnostic prior but returns no current distribution, including for an
    observed source with unavailable context/baseline. It never inserts q0.
    A prolonged UNOBSERVED interval resets; continuous healthy idle does not.
    """
    def __init__(self, Q, pi, policy):
        self.Q, self.pi, self.policy = _generator(Q), _distribution(pi), history_policy(policy)
        self._states = {}

    @classmethod
    def from_artifact(cls, artifact, *, protocol_sha256=None):
        if not isinstance(artifact, dict) or artifact.get("schema_version") != 1 or artifact.get("kind") != ARTIFACT_KIND:raise ValueError("elapsed TRAIN artifact required")
        body = {key: value for key, value in artifact.items() if key != "artifact_sha256"}
        if artifact.get("artifact_sha256") != _sha(_canonical(body)):raise ValueError("elapsed artifact checksum mismatch")
        if not isinstance(artifact.get("protocol_sha256"), str) or not re.fullmatch(r"[a-f0-9]{64}", artifact["protocol_sha256"]):raise ValueError("elapsed artifact protocol pin required")
        if protocol_sha256 is not None and artifact["protocol_sha256"] != protocol_sha256:raise ValueError("elapsed artifact belongs to another frozen protocol")
        if artifact.get("status") != "fitted_train_candidate" or artifact.get("partition") != "train":raise ValueError("fresh TRAIN support not fitted; filter unavailable")
        # No current artifact schema authenticates a continuous TRAIN state
        # path. A checksum/coverage flag cannot promote the historical endpoint
        # exposure approximation into independently confirmed dwell. Numerical
        # software fixtures use the explicit constructor with a declared Q.
        raise ValueError("independently confirmed TRAIN state-path artifact admission is not implemented; filter unavailable")

    def reset(self, entity_key, *, reason="clock_domain_changed"):
        if reason not in {"clock_domain_changed", "verified_session_changed", "explicit_episode_boundary"}:raise ValueError("explicit clock/session/episode reset required")
        self._states.pop(self._key(entity_key), None)
        return {"status": "filter_reset", "reason": reason, "observed_transition": False}

    @staticmethod
    def _key(value):
        if not isinstance(value, str) or not 0 < len(value) <= 512:raise ValueError("admitted bounded entity key required")
        return value

    def update(self, entity_key, model_distribution, *, receipt_time_s, coverage):
        key = self._key(entity_key);instant = finite_time(receipt_time_s, "filter receipt");coverage = coverage_state(coverage)
        emission = None if model_distribution is None else _distribution(model_distribution)
        if emission is not None and coverage == "healthy_idle":raise ValueError("healthy idle cannot manufacture an observation emission")
        old = self._states.get(key)
        if old is not None and instant <= old["time"]:raise ValueError("filter receipt must strictly advance; explicit reset for clock-domain change")
        expired_entities = [entity for entity, state in self._states.items() if entity != key and state["time"] < instant-self.policy["long_horizon_s"]]
        for entity in expired_entities:del self._states[entity]
        if old is None and len(self._states) >= self.policy["max_entities"]:
            return {"status": "refused_capacity", "distribution": None, "accepted_state": None,
                "model_observation_available": False, "coverage": coverage, "reason": "max_entities",
                "observed_transition": False, "native_evidence_proved": False}
        elapsed = None if old is None else instant-old["time"]
        missing_since = ((old["unobserved_since"] if old and old["unobserved_since"] is not None else old["time"] if old else instant)
                         if coverage == "unobserved" else None)
        reset = coverage == "unobserved" and instant-missing_since >= self.policy["unobserved_reset_gap_s"]
        fresh = old is None or reset or old["awaiting_first_observation"]
        prior = self.pi.copy() if fresh else old["distribution"] @ elapsed_transition_matrix(self.Q, elapsed)
        value = prior if emission is None else prior * np.maximum(emission, 1e-12)
        value = _distribution(value/value.sum())
        awaiting = (fresh and emission is None)
        self._states[key] = {"time": instant, "distribution": value.copy(), "unobserved_since": missing_since, "awaiting_first_observation": awaiting}
        return {"status": "no_model_emission" if emission is None else "elapsed_distribution_updated",
            "distribution": None if emission is None else value.tolist(), "prior_distribution": prior.tolist(),
            "coverage": coverage, "receipt_time_s": instant, "elapsed_s": elapsed, "first_observation_prior_used": fresh and emission is not None,
            "expired_entity_count": len(expired_entities),
            "emission_present": emission is not None, "model_observation_available": emission is not None, "unobserved_reset": reset,
            "transition_status": "unobserved_interval" if coverage == "unobserved" else "first_observation" if fresh else "distribution_propagated_only",
            "observed_transition": False, "accepted_state": None, "native_evidence_proved": False}


def describe_observed_transition(previous, current, *, coverage):
    """Describe accepted output changes only with independent interval coverage.

    Inputs are final adapter decisions, NOT this filter's latent distribution:
    {entity_key,receipt_time_s,accepted_state:q0..q5|None,evidence_admitted:bool}.
    This diagnostic never supplies an outcome proof to another evidence gate.
    """
    coverage = coverage_state(coverage)
    result = {"status": "unavailable", "observed_transition": False, "native_evidence_proved": False}
    if previous is None:return result
    for row in (previous, current):
        if not isinstance(row, dict):raise ValueError("final adapter decision required")
        ElapsedStateFilter._key(row.get("entity_key"));finite_time(row.get("receipt_time_s"))
        state = row.get("accepted_state")
        if state is not None and (type(state) is not int or not 0 <= state < 6):raise ValueError("accepted state must be q0..q5 or unknown")
    if current["receipt_time_s"] <= previous["receipt_time_s"]:raise ValueError("transition observation clock must advance")
    if previous["entity_key"] != current["entity_key"]:return {**result, "status": "entity_boundary"}
    if coverage == "unobserved":return {**result, "status": "unobserved_interval"}
    if coverage == "healthy_idle":return {**result, "status": "healthy_idle_no_observed_state_transition"}
    if any(row.get("evidence_admitted") is not True or row.get("accepted_state") is None for row in (previous, current)):return result
    return {**result, "status": "changed" if previous["accepted_state"] != current["accepted_state"] else "unchanged",
        "from_state": previous["accepted_state"], "to_state": current["accepted_state"], "elapsed_s": current["receipt_time_s"]-previous["receipt_time_s"],
        "observed_transition": True, "interpretation": "Change/persistence of admitted estimates at observed endpoints; not verified compromise progression."}
