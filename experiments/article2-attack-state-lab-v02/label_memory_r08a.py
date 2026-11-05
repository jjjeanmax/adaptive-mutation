"""Numerical r08a receipt-label memory candidate; no oracle/source admission.

TRAIN streams contain independently established endpoint labels at original
receipts. This module checks their numerical/binding contract, not their truth.
An external reviewed loader must authenticate oracle, source and dependence
claims. Measured fitting requires an independently reserved provenance byte pin;
a self-hash is not that independent authentication. Software fixtures remain
explicitly ineligible for measured use. No current score means no distribution.
"""
from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path
import re

import numpy as np
from scipy.optimize import brentq, minimize_scalar

AMENDMENT_SHA256 = "18b7bb6865c366f1235010d191b0528ccd60e0cd4d7b555e51bfb5acdb81bb30"
PARENT_SHA256 = "eaf2f7501566ca99eafcd7d04b3fd0f4098d7680746b9a7ef913def49a0d6798"
ARTIFACT_KIND = "r08a_receipt_label_memory_numeric_candidate"
PROVENANCE_KIND = "externally_pinned_r08a_numeric_train_provenance"
CLOCK_CONTRACT = "original_first_receipt_run_relative_no_retiming"
VARIANTS = ("same_classifier_raw", "same_classifier_static_prior", "same_classifier_elapsed_memory")
_SHA = re.compile(r"[a-f0-9]{64}\Z")
_GROUPS = {"capture", "session", "identity", "campaign"}
_STATUSES = {"fitted_label_memory_candidate", "refused_insufficient_train_support",
             "refused_boundary_optimum", "refused_nonunique_optimum",
             "refused_weak_identifiability", "refused_optimization"}
_REASONS = {"fitted_label_memory_candidate": "interior_identified_working_endpoint_likelihood",
    "refused_insufficient_train_support": "preregistered_endpoint_support_not_met",
    "refused_boundary_optimum": "optimum_reaches_preregistered_half_life_boundary",
    "refused_nonunique_optimum": "separated_near_equal_optima",
    "refused_weak_identifiability": "broad_or_disconnected_relative_likelihood_profile",
    "refused_optimization": "nonconverged_or_invalid_profile"}
_TOKEN = object()


def canonical(value):
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True, allow_nan=False).encode("ascii")
    except (TypeError, ValueError):
        raise ValueError("finite canonical numerical JSON required") from None


def sha256(raw):return hashlib.sha256(raw).hexdigest()


def _strict(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:raise ValueError("duplicate JSON field")
            result[key] = value
        return result
    def invalid(_):raise ValueError("nonfinite JSON number")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)


def _fields(value, names):
    if not isinstance(value, dict) or set(value) != set(names):raise ValueError("closed numerical schema required")


def _pin(value):
    if not isinstance(value, str) or not _SHA.fullmatch(value):raise ValueError("explicit SHA256 required")
    return value


def _name(value):
    if not isinstance(value, str) or not 0 < len(value) <= 512 or value.strip() != value:
        raise ValueError("bounded original binding identifier required")
    return value


def _finite(value, *, positive=False):
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0 or (positive and value == 0):
        raise ValueError("finite nonnegative original numeric value required")
    return float(value)


def _real(value):
    if type(value) not in (int, float) or not math.isfinite(value):raise ValueError("finite real profile number required")
    return float(value)


def _distribution(value, *, positive=False):
    if not isinstance(value, (list, tuple, np.ndarray)) or len(value) != 6:
        raise ValueError("six real normalized classifier/reference scores required")
    if any(isinstance(v, (bool, np.bool_)) or not isinstance(v, (int, float, np.integer, np.floating)) for v in value):
        raise ValueError("real scores cannot be booleans or numeric strings")
    result = np.asarray(value, dtype=float)
    if (result.shape != (6,) or not np.isfinite(result).all() or np.any(result < 0)
            or (positive and np.any(result <= 0)) or abs(float(result.sum())-1.) > 1e-8):
        raise ValueError("finite normalized six-state scores required")
    return result / result.sum()


def load_amendment():
    raw = (Path(__file__).parent/"config/enterprise_research_r08a.json").read_bytes()
    raw = raw.decode("utf-8").replace("\r\n", "\n").encode("utf-8")
    if b"\r" in raw or sha256(raw) != AMENDMENT_SHA256:raise ValueError("frozen UTF8-LF r08a amendment pin mismatch")
    value = _strict(raw)
    if value["parent_protocol_sha256"] != PARENT_SHA256:raise ValueError("frozen parent mismatch")
    return value


def label_target_contract_sha256():return sha256(canonical(load_amendment()["label_contract"]))


def _implementation_pin():
    return sha256(Path(__file__).read_bytes().decode("utf-8").replace("\r\n", "\n").encode("utf-8"))


def reference_prior_from_weighted_masses(class_counts, class_weights):
    """Derive the reference from the actual classifier's TRAIN counts/weights."""
    for values in (class_counts, class_weights):
        if not isinstance(values, (list, tuple, np.ndarray)) or len(values) != 6:raise ValueError("six actual class masses/weights required")
        if any(isinstance(v, (bool, np.bool_)) or not isinstance(v, (int, float, np.integer, np.floating))
               or not math.isfinite(v) or v <= 0 for v in values):raise ValueError("positive finite class masses/weights required")
    with np.errstate(over="ignore", invalid="ignore"):
        masses = np.asarray(class_counts, dtype=float)*np.asarray(class_weights, dtype=float)
    if not np.isfinite(masses).all() or not math.isfinite(float(masses.sum())):raise ValueError("weighted reference mass overflow")
    return (masses/masses.sum()).tolist()


def kernel(pi, lambda_per_s, elapsed_s):
    pi = _distribution(pi, positive=True)
    rate = _finite(lambda_per_s, positive=True);elapsed = _finite(elapsed_s)
    rho = math.exp(-rate*elapsed);refresh = -math.expm1(-rate*elapsed)
    return rho*np.eye(6)+refresh*np.tile(pi, (6, 1))


def fuse_scores(raw_scores, predicted_prior, classifier_reference_prior, *, score_stage="raw_classifier"):
    """Discriminative score fusion, not a claim of independent likelihoods."""
    if score_stage != "raw_classifier":raise ValueError("calibrated/fused feedback is not raw classifier evidence")
    prior = _distribution(predicted_prior, positive=True)
    reference = _distribution(classifier_reference_prior, positive=True)
    if raw_scores is None:return None
    raw = _distribution(raw_scores)
    # Log-space fusion retains zeros without overflow on very small priors.
    with np.errstate(divide="ignore"):
        logits = np.log(raw)+np.log(prior)-np.log(reference)
    logits -= np.max(logits)
    result = np.exp(logits);result /= result.sum()
    return result.tolist()


def _streams(values):
    if not isinstance(values, list) or not 1 <= len(values) <= 4096:raise ValueError("bounded nonempty TRAIN streams required")
    result, seen, anchors, count = [], set(), set(), 0
    names = {"stream_id", "entity_id", "scope_id", "episode_id", "clock_id", "dependence_groups", "samples"}
    for value in values:
        _fields(value, names)
        stream = {key: _name(value[key]) for key in names-{"dependence_groups", "samples"}}
        if stream["stream_id"] in seen:raise ValueError("duplicate original stream identity")
        seen.add(stream["stream_id"])
        groups = value["dependence_groups"];_fields(groups, _GROUPS)
        stream["dependence_groups"] = {}
        for kind in sorted(_GROUPS):
            items = groups[kind]
            if not isinstance(items, list) or not 1 <= len(items) <= 4096:raise ValueError("actual bounded dependence groups required")
            checked = [_name(item) for item in items]
            if len(set(checked)) != len(checked):raise ValueError("duplicate dependence token")
            stream["dependence_groups"][kind] = sorted(checked)
        samples = value["samples"]
        if not isinstance(samples, list) or not samples:raise ValueError("nonempty original TRAIN samples required")
        stream["samples"] = [];previous = None
        for item in samples:
            _fields(item, {"original_receipt_s", "state_label", "discontinuity"})
            instant = _finite(item["original_receipt_s"]);label = item["state_label"]
            if label is not None and (type(label) is not int or not 0 <= label < 6):raise ValueError("integer q0-q5 or unknown required")
            if type(item["discontinuity"]) is not bool:raise ValueError("explicit stream discontinuity type required")
            if previous is not None and instant <= previous:raise ValueError("original receipt clock must strictly advance within one clock binding")
            anchor = tuple(stream[key] for key in ("entity_id", "scope_id", "episode_id", "clock_id"))+(instant,)
            if anchor in anchors:raise ValueError("duplicate original endpoint cannot be renamed into another stream")
            anchors.add(anchor)
            previous = instant;count += 1
            if count > 1000000:raise ValueError("TRAIN inventory exceeds numerical bound")
            stream["samples"].append({"original_receipt_s": instant, "state_label": label, "discontinuity": item["discontinuity"]})
        result.append(stream)
    return sorted(result, key=lambda row: row["stream_id"])


def training_inventory_sha256(streams):return sha256(canonical(_streams(streams)))


def dependence_inventory_sha256(streams):
    return sha256(canonical([{key: value for key, value in row.items() if key != "samples"} for row in _streams(streams)]))


def _components(streams):
    parents = list(range(len(streams)));owners = {}
    def find(i):
        while parents[i] != i:parents[i] = parents[parents[i]];i = parents[i]
        return i
    for i, stream in enumerate(streams):
        tokens = [(kind, value) for kind, values in stream["dependence_groups"].items() for value in values]
        # Refragmenting one actual entity/episode never creates new support.
        tokens.extend((kind, stream[kind]) for kind in ("entity_id", "episode_id"))
        for token in tokens:
            if token in owners:parents[find(i)] = find(owners[token])
            else:owners[token] = i
    return [find(i) for i in range(len(streams))]


def _statistics(streams, policy):
    endpoints = np.zeros(6, dtype=int);left_counts = np.zeros(6, dtype=int)
    component_sets = [set() for _ in range(6)];components = _components(streams)
    pairs = [];skipped = {"unknown_endpoint": 0, "explicit_discontinuity": 0, "gap_over_limit": 0}
    for stream, component in zip(streams, components):
        previous = None
        for sample in stream["samples"]:
            label, instant = sample["state_label"], sample["original_receipt_s"]
            if label is not None:endpoints[label] += 1
            if sample["discontinuity"]:
                if previous is not None:skipped["explicit_discontinuity"] += 1
                previous = None
            if label is None:
                skipped["unknown_endpoint"] += 1;previous = None;continue
            if previous is not None:
                old_label, old_time = previous;delta = instant-old_time
                if delta > policy["max_pair_gap_s"]:skipped["gap_over_limit"] += 1
                else:
                    pairs.append((old_label, label, delta));left_counts[old_label] += 1;component_sets[old_label].add(component)
            previous = label, instant
    left = np.asarray([item[0] for item in pairs], dtype=int)
    right = np.asarray([item[1] for item in pairs], dtype=int)
    deltas = np.asarray([item[2] for item in pairs], dtype=float)
    support = {"endpoint_counts": endpoints.tolist(), "known_endpoints": int(endpoints.sum()),
        "stream_count": len(streams), "independent_components": len(set(components)), "pair_count": len(pairs),
        "pairs_per_left_state": left_counts.tolist(), "components_per_left_state": [len(value) for value in component_sets],
        "stay_pairs": int(np.sum(left == right)), "changed_pairs": int(np.sum(left != right)),
        "distinct_deltas": len(set(deltas.tolist())), "min_delta_s": float(np.min(deltas)) if len(deltas) else None,
        "max_delta_s": float(np.max(deltas)) if len(deltas) else None,
        "delta_ratio": float(np.max(deltas)/np.min(deltas)) if len(deltas) else None, "skipped": skipped}
    if support["delta_ratio"] is not None and not math.isfinite(support["delta_ratio"]):raise ValueError("derived actual delta ratio is nonfinite")
    return left, right, deltas, support


def _support_met(support, policy):
    return (all(value >= policy["min_pairs_per_left_state"] for value in support["pairs_per_left_state"])
        and all(value >= policy["min_components_per_left_state"] for value in support["components_per_left_state"])
        and support["stay_pairs"] >= policy["min_stay_pairs"] and support["changed_pairs"] >= policy["min_changed_pairs"]
        and support["distinct_deltas"] >= policy["min_distinct_deltas"]
        and support["delta_ratio"] is not None and support["delta_ratio"] >= policy["min_delta_ratio"])


def _likelihood(theta, left, right, deltas, pi):
    rate = math.log(2.)/math.exp(float(theta));rho = np.exp(-rate*deltas)
    probabilities = -np.expm1(-rate*deltas)*pi[right]
    probabilities = probabilities + (left == right)*rho
    if np.any(probabilities <= 0) or not np.isfinite(probabilities).all():raise ValueError("invalid endpoint likelihood")
    return float(np.log(probabilities).sum())


def _optimize(left, right, deltas, pi, policy):
    settings = policy["optimizer"];lo, hi = map(math.log, policy["half_life_bounds_s"])
    objective = lambda theta: _likelihood(theta, left, right, deltas, pi)
    grid = np.linspace(lo, hi, settings["log_half_life_grid_points"])
    values = np.asarray([objective(theta) for theta in grid])
    candidates = [(lo, float(values[0])), (hi, float(values[-1]))]
    profile_minima = []
    failed = False
    for i in range(1, len(grid)-1):
        if values[i] >= values[i-1] and values[i] >= values[i+1]:
            result = minimize_scalar(lambda theta: -objective(theta), bounds=(grid[i-1], grid[i+1]),
                method="bounded", options={"xatol": settings["optimizer_xatol_log_s"]})
            if not result.success or not math.isfinite(result.fun):failed = True
            else:candidates.append((float(result.x), float(-result.fun)))
        # The frozen all-maxima search locates candidate fits. Relative-profile
        # topology ALSO needs local minima: a narrow level-set gap can sit
        # between grid knots despite both neighbouring grid values being above
        # the level. This adds no fitted parameter or new numerical threshold.
        if values[i] <= values[i-1] and values[i] <= values[i+1]:
            minimum = minimize_scalar(objective, bounds=(grid[i-1], grid[i+1]),
                method="bounded", options={"xatol": settings["optimizer_xatol_log_s"]})
            if not minimum.success or not math.isfinite(minimum.fun):failed = True
            else:profile_minima.append(float(minimum.x))
    candidates.sort()
    # Optimizer plateaus can produce duplicate roots in neighbouring cells.
    unique = []
    for theta, value in candidates:
        if unique and abs(theta-unique[-1][0]) <= 10*settings["optimizer_xatol_log_s"]:
            if value > unique[-1][1]:unique[-1] = theta, value
        else:unique.append((theta, value))
    best_theta, best_ll = max(unique, key=lambda value: value[1])
    tie = settings["likelihood_tie_tolerance"]
    near = [theta for theta, value in unique if best_ll-value <= tie]
    knots = sorted(set(grid.tolist()+[theta for theta, _ in unique]+profile_minima))
    level = best_ll-settings["relative_log_likelihood_drop"]
    crossings = []
    for a, b in zip(knots, knots[1:]):
        fa, fb = objective(a)-level, objective(b)-level
        if fa == 0:crossings.append(a)
        if fa*fb < 0:crossings.append(float(brentq(lambda theta: objective(theta)-level, a, b, xtol=settings["optimizer_xatol_log_s"])))
    if objective(hi) == level:crossings.append(hi)
    bounds = sorted(set([lo, hi, *crossings]));intervals = []
    for a, b in zip(bounds, bounds[1:]):
        if objective((a+b)/2) >= level:
            if intervals and abs(a-intervals[-1][1]) < 1e-8:intervals[-1][1] = b
            else:intervals.append([a, b])
    if not intervals:failed = True
    ratio = math.exp(max(b for _, b in intervals)-min(a for a, _ in intervals)) if intervals else None
    status = "fitted_label_memory_candidate"
    reason = "interior_identified_working_endpoint_likelihood"
    if failed:status, reason = "refused_optimization", "nonconverged_or_invalid_profile"
    elif min(best_theta-lo, hi-best_theta) <= settings["boundary_margin_log_s"]:
        status, reason = "refused_boundary_optimum", "optimum_reaches_preregistered_half_life_boundary"
    elif len(near) > 1:
        status, reason = "refused_nonunique_optimum", "separated_near_equal_optima"
    elif len(intervals) != 1 or ratio > settings["max_profile_half_life_ratio"]:
        status, reason = "refused_weak_identifiability", "broad_or_disconnected_relative_likelihood_profile"
    diagnostic = {"best_half_life_s": math.exp(best_theta), "best_log_likelihood": best_ll,
        "grid_log_half_life_s": grid.tolist(), "grid_log_likelihood": values.tolist(),
        "refined_candidates": [{"half_life_s": math.exp(theta), "log_likelihood": value} for theta, value in unique],
        "near_optimum_count": len(near), "relative_profile_half_life_intervals_s": [[math.exp(a), math.exp(b)] for a, b in intervals],
        "relative_profile_ratio": ratio, "relative_profile_is_confidence_interval": False,
        "bounds_log_likelihood": [float(values[0]), float(values[-1])]}
    return status, reason, diagnostic


def _provenance(raw, pin, streams, classifier_sha256, reference, target_pin):
    if not isinstance(raw, bytes) or not 0 < len(raw) <= 1024*1024 or sha256(raw) != _pin(pin):
        raise ValueError("independently pinned numerical TRAIN provenance bytes required")
    value = _strict(raw)
    _fields(value, {"schema_version", "kind", "partition", "parent_protocol_sha256", "amendment_sha256",
        "label_target_contract_sha256", "training_inventory_sha256", "dependence_inventory_sha256",
        "classifier_sha256", "classifier_reference_prior", "cohort_index_sha256", "source_inventory_sha256",
        "oracle_inventory_sha256", "original_clock_contract"})
    if (type(value["schema_version"]) is not int or value["schema_version"] != 1 or value["kind"] != PROVENANCE_KIND
            or value["partition"] != "train" or value["parent_protocol_sha256"] != PARENT_SHA256
            or value["amendment_sha256"] != AMENDMENT_SHA256 or value["label_target_contract_sha256"] != target_pin
            or value["classifier_sha256"] != classifier_sha256 or value["original_clock_contract"] != CLOCK_CONTRACT
            or not np.allclose(_distribution(value["classifier_reference_prior"], positive=True), reference, atol=1e-14, rtol=0)):
        raise ValueError("numerical TRAIN provenance target/model/clock binding mismatch")
    for field in ("training_inventory_sha256", "dependence_inventory_sha256", "cohort_index_sha256", "source_inventory_sha256", "oracle_inventory_sha256"):_pin(value[field])
    if streams is not None and (value["training_inventory_sha256"] != training_inventory_sha256(streams)
            or value["dependence_inventory_sha256"] != dependence_inventory_sha256(streams)):
        raise ValueError("pinned original TRAIN/dependence inventory mismatch")
    return value


def fit_label_memory(streams, *, classifier_sha256, classifier_reference_prior,
                     label_target_contract_sha256, provenance_raw=None,
                     provenance_sha256=None, software_fixture=False):
    """Fit a numerical working model, conditional on EXTERNAL oracle admission.

    Every stream has fixed entity/scope/episode/clock plus actual dependence
    tokens. Samples are closed {original_receipt_s, state_label, discontinuity}.
    Unknown labels break adjacency. Measured inputs additionally need externally
    reserved provenance bytes binding these exact inventories and target.
    The clock binding must include the actual reference domain and run origin.
    Lawful simultaneous receipts must be coalesced upstream into one as-of
    endpoint with a unique oracle target; this helper refuses ties. Inventing
    microdeltas or a source-file order is never an admissible replacement.
    """
    implementation_pin = _implementation_pin()
    amendment = load_amendment();policy = amendment["memory_policy"]
    model_pin = _pin(classifier_sha256);target_pin = _pin(label_target_contract_sha256)
    if target_pin != globals()["label_target_contract_sha256"]():raise ValueError("frozen r08a label-target contract required")
    reference = _distribution(classifier_reference_prior, positive=True)
    if not np.allclose(reference, np.full(6, 1/6), atol=1e-12, rtol=0):raise ValueError("r08a balanced classifier requires its uniform weighted reference prior")
    if type(software_fixture) is not bool:raise ValueError("explicit software-fixture type required")
    checked = _streams(streams)
    if software_fixture:
        if provenance_raw is not None or provenance_sha256 is not None:raise ValueError("software fixtures cannot borrow measured provenance")
        provenance = None
    else:provenance = _provenance(provenance_raw, provenance_sha256, checked, model_pin, reference, target_pin)
    left, right, deltas, support = _statistics(checked, policy)
    counts = np.asarray(support["endpoint_counts"], dtype=float);alpha = policy["dirichlet_alpha"]
    pi = (counts+alpha)/(counts.sum()+6*alpha)
    status, reason, profile = "refused_insufficient_train_support", "preregistered_endpoint_support_not_met", None
    if _support_met(support, policy):
        try:status, reason, profile = _optimize(left, right, deltas, pi, policy)
        except (ValueError, FloatingPointError, OverflowError):
            status, reason, profile = "refused_optimization", _REASONS["refused_optimization"], None
    fitted = status == "fitted_label_memory_candidate"
    half = profile["best_half_life_s"] if fitted else None
    result = {"schema_version": 1, "kind": ARTIFACT_KIND, "partition": "train", "status": status, "reason": reason,
        "parent_protocol_sha256": PARENT_SHA256, "amendment_sha256": AMENDMENT_SHA256,
        "label_target_contract_sha256": target_pin, "implementation_sha256_utf8_lf": implementation_pin,
        "memory_policy": policy, "original_clock_contract": CLOCK_CONTRACT,
        "classifier_sha256": model_pin, "classifier_reference_prior": reference.tolist(),
        "training_inventory_sha256": training_inventory_sha256(checked), "dependence_inventory_sha256": dependence_inventory_sha256(checked),
        "training_provenance_sha256": provenance_sha256, "training_provenance_raw_utf8": None if provenance is None else provenance_raw.decode("utf-8"),
        "software_fixture": software_fixture, "input_assurance": "software_fixture" if software_fixture else "externally_pinned_provenance_conditional_on_external_oracle_admission",
        "support": support, "pi": pi.tolist(), "lambda_per_s": math.log(2)/half if fitted else None,
        "half_life_s": half, "fit_diagnostics": profile,
        "interpretation": "Numerical receipt-label dependence/score fusion; no oracle admission, physical attack rates, confidence guarantee or deployment validation."}
    if _implementation_pin() != implementation_pin:raise ValueError("memory implementation changed during numerical fitting")
    return result


def _validate_profile(profile, policy, status):
    if profile is None:
        if status not in {"refused_optimization", "refused_insufficient_train_support"}:raise ValueError("fit/refusal needs its numerical profile")
        return
    _fields(profile, {"best_half_life_s", "best_log_likelihood", "grid_log_half_life_s", "grid_log_likelihood",
        "refined_candidates", "near_optimum_count", "relative_profile_half_life_intervals_s", "relative_profile_ratio",
        "relative_profile_is_confidence_interval", "bounds_log_likelihood"})
    settings = policy["optimizer"];low, high = policy["half_life_bounds_s"]
    theta = math.log(_finite(profile["best_half_life_s"], positive=True));best = _real(profile["best_log_likelihood"])
    xs, ys = profile["grid_log_half_life_s"], profile["grid_log_likelihood"]
    count = settings["log_half_life_grid_points"]
    if (not isinstance(xs, list) or not isinstance(ys, list) or len(xs) != count or len(ys) != count
            or not np.allclose([_real(x) for x in xs], np.linspace(math.log(low), math.log(high), count), atol=1e-12, rtol=0)
            or any(_real(y) > 1e-10 for y in ys) or best > 1e-10
            or profile["relative_profile_is_confidence_interval"] is not False):raise ValueError("invalid frozen profile grid")
    candidates = profile["refined_candidates"]
    if not isinstance(candidates, list) or not 2 <= len(candidates) <= count+2:raise ValueError("bounded refined profile candidates required")
    previous = -math.inf;near = 0;maximum = -math.inf;best_present = False
    for item in candidates:
        _fields(item, {"half_life_s", "log_likelihood"})
        half, ll = _finite(item["half_life_s"], positive=True), _real(item["log_likelihood"])
        if not low <= half <= high or half <= previous or ll > 1e-10:raise ValueError("invalid refined likelihood candidate")
        previous = half;maximum = max(maximum, ll)
        if best-ll <= settings["likelihood_tie_tolerance"]:near += 1
        if half == profile["best_half_life_s"] and ll == best:best_present = True
    if not best_present or abs(maximum-best) > 1e-10 or type(profile["near_optimum_count"]) is not int or near != profile["near_optimum_count"]:
        raise ValueError("profile optimum/tie accounting mismatch")
    bounds = profile["bounds_log_likelihood"]
    if not isinstance(bounds, list) or len(bounds) != 2 or bounds != [ys[0], ys[-1]]:raise ValueError("profile boundary likelihood mismatch")
    intervals = profile["relative_profile_half_life_intervals_s"]
    if not isinstance(intervals, list) or len(intervals) > count+2:raise ValueError("bounded relative profile required")
    previous = -math.inf
    for item in intervals:
        if not isinstance(item, list) or len(item) != 2:raise ValueError("profile interval endpoints required")
        a, b = (_finite(x, positive=True) for x in item)
        if not low <= a <= b <= high*(1+1e-14) or a <= previous:raise ValueError("invalid/disordered profile intervals")
        previous = b
    expected_ratio = intervals[-1][1]/intervals[0][0] if intervals else None
    if ((expected_ratio is None and profile["relative_profile_ratio"] is not None)
            or (expected_ratio is not None and not math.isclose(_finite(profile["relative_profile_ratio"], positive=True), expected_ratio, rel_tol=1e-12))):
        raise ValueError("relative profile width mismatch")
    if status == "refused_optimization":return
    boundary = min(theta-math.log(low), math.log(high)-theta) <= settings["boundary_margin_log_s"]
    expected_status = ("refused_boundary_optimum" if boundary else "refused_nonunique_optimum" if near > 1 else
        "refused_weak_identifiability" if len(intervals) != 1 or expected_ratio > settings["max_profile_half_life_ratio"] else "fitted_label_memory_candidate")
    if status != expected_status:raise ValueError("fit/refusal status disagrees with numerical profile")


def load_memory_artifact(raw, expected_sha256, *, classifier_sha256, classifier_reference_prior,
                         label_target_contract_sha256, expected_training_provenance_sha256=None,
                         allow_software_fixture=False):
    """Load externally pinned bytes; a fixture/status cannot be promoted by hash."""
    if not isinstance(raw, bytes) or not 0 < len(raw) <= 16*1024*1024 or sha256(raw) != _pin(expected_sha256):
        raise ValueError("independently pinned memory artifact bytes required")
    value = _strict(raw);policy = load_amendment()["memory_policy"]
    fields = {"schema_version", "kind", "partition", "status", "reason", "parent_protocol_sha256", "amendment_sha256",
        "label_target_contract_sha256", "implementation_sha256_utf8_lf", "memory_policy", "original_clock_contract",
        "classifier_sha256", "classifier_reference_prior", "training_inventory_sha256", "dependence_inventory_sha256",
        "training_provenance_sha256", "training_provenance_raw_utf8", "software_fixture", "input_assurance", "support", "pi",
        "lambda_per_s", "half_life_s", "fit_diagnostics", "interpretation"}
    _fields(value, fields)
    if (type(value["schema_version"]) is not int or value["schema_version"] != 1 or value["kind"] != ARTIFACT_KIND
            or value["partition"] != "train" or value["status"] not in _STATUSES or value["reason"] != _REASONS[value["status"]]
            or value["parent_protocol_sha256"] != PARENT_SHA256 or value["amendment_sha256"] != AMENDMENT_SHA256
            or value["label_target_contract_sha256"] != _pin(label_target_contract_sha256)
            or value["label_target_contract_sha256"] != globals()["label_target_contract_sha256"]()
            or value["implementation_sha256_utf8_lf"] != _implementation_pin() or value["memory_policy"] != policy
            or value["original_clock_contract"] != CLOCK_CONTRACT or value["classifier_sha256"] != _pin(classifier_sha256)
            or not np.allclose(_distribution(value["classifier_reference_prior"], positive=True), _distribution(classifier_reference_prior, positive=True), atol=1e-14, rtol=0)):
        raise ValueError("memory artifact policy/source/model/target binding mismatch")
    if not np.allclose(value["classifier_reference_prior"], np.full(6, 1/6), atol=1e-12, rtol=0):raise ValueError("balanced classifier reference mismatch")
    for field in ("training_inventory_sha256", "dependence_inventory_sha256"):_pin(value[field])
    if type(value["software_fixture"]) is not bool or type(allow_software_fixture) is not bool:raise ValueError("explicit fixture types required")
    if value["software_fixture"]:
        if not allow_software_fixture:raise ValueError("software fixture cannot be used as measured memory")
        if value["input_assurance"] != "software_fixture" or value["training_provenance_sha256"] is not None or value["training_provenance_raw_utf8"] is not None:
            raise ValueError("fixture cannot borrow measured provenance")
    else:
        if value["input_assurance"] != "externally_pinned_provenance_conditional_on_external_oracle_admission":raise ValueError("fixture promotion refused")
        if expected_training_provenance_sha256 is None:raise ValueError("independently reserved TRAIN provenance pin required")
        if not isinstance(value["training_provenance_raw_utf8"], str) or value["training_provenance_sha256"] != _pin(expected_training_provenance_sha256):
            raise ValueError("independently reserved TRAIN provenance pin required")
        provenance = _provenance(value["training_provenance_raw_utf8"].encode("utf-8"), expected_training_provenance_sha256,
            None, value["classifier_sha256"], _distribution(value["classifier_reference_prior"], positive=True), value["label_target_contract_sha256"])
        if any(provenance[field] != value[field] for field in ("training_inventory_sha256", "dependence_inventory_sha256")):
            raise ValueError("memory/provenance inventories differ")
    support = value["support"]
    _fields(support, {"endpoint_counts", "known_endpoints", "stream_count", "independent_components", "pair_count",
        "pairs_per_left_state", "components_per_left_state", "stay_pairs", "changed_pairs", "distinct_deltas",
        "min_delta_s", "max_delta_s", "delta_ratio", "skipped"})
    for field in ("endpoint_counts", "pairs_per_left_state", "components_per_left_state"):
        numbers = support[field]
        if not isinstance(numbers, list) or len(numbers) != 6 or any(type(v) is not int or v < 0 for v in numbers):raise ValueError("six integer support counts required")
    for field in ("known_endpoints", "stream_count", "independent_components", "pair_count", "stay_pairs", "changed_pairs", "distinct_deltas"):
        if type(support[field]) is not int or support[field] < 0:raise ValueError("integer support inventory required")
    if (sum(support["endpoint_counts"]) != support["known_endpoints"] or sum(support["pairs_per_left_state"]) != support["pair_count"]
            or support["stay_pairs"]+support["changed_pairs"] != support["pair_count"]
            or not 1 <= support["independent_components"] <= support["stream_count"] <= 4096
            or not support["pair_count"] <= support["known_endpoints"] <= 1000000
            or support["distinct_deltas"] > support["pair_count"]
            or any(v > min(support["independent_components"], support["pairs_per_left_state"][q]) for q, v in enumerate(support["components_per_left_state"]))
            or any(v > support["endpoint_counts"][q] for q, v in enumerate(support["pairs_per_left_state"]))):
        raise ValueError("inconsistent support counts")
    if support["pair_count"]:
        low, high = _finite(support["min_delta_s"], positive=True), _finite(support["max_delta_s"], positive=True)
        if low > high or high > policy["max_pair_gap_s"] or support["delta_ratio"] != high/low:raise ValueError("invalid actual delta inventory")
    elif any(support[field] is not None for field in ("min_delta_s", "max_delta_s", "delta_ratio")):raise ValueError("empty pairs cannot have deltas")
    _fields(support["skipped"], {"unknown_endpoint", "explicit_discontinuity", "gap_over_limit"})
    if any(type(v) is not int or v < 0 for v in support["skipped"].values()):raise ValueError("integer skipped-pair accounting required")
    expected_pi = (np.asarray(support["endpoint_counts"])+policy["dirichlet_alpha"])/(support["known_endpoints"]+6*policy["dirichlet_alpha"])
    if not np.allclose(_distribution(value["pi"], positive=True), expected_pi, atol=1e-14, rtol=0):raise ValueError("pi differs from TRAIN endpoint counts")
    _validate_profile(value["fit_diagnostics"], policy, value["status"])
    fitted = value["status"] == "fitted_label_memory_candidate"
    if fitted:
        half = _finite(value["half_life_s"], positive=True);rate = _finite(value["lambda_per_s"], positive=True)
        lo, hi = policy["half_life_bounds_s"];margin = policy["optimizer"]["boundary_margin_log_s"]
        if not _support_met(support, policy) or not math.log(lo)+margin < math.log(half) < math.log(hi)-margin or not math.isclose(rate*half, math.log(2), rel_tol=1e-12):
            raise ValueError("fitted memory violates frozen support/bounds")
        diagnostic = value["fit_diagnostics"]
        if (not isinstance(diagnostic, dict) or diagnostic.get("relative_profile_is_confidence_interval") is not False
                or diagnostic.get("near_optimum_count") != 1 or len(diagnostic.get("relative_profile_half_life_intervals_s", [])) != 1
                or diagnostic.get("best_half_life_s") != half or not 1 <= diagnostic.get("relative_profile_ratio", 0) <= policy["optimizer"]["max_profile_half_life_ratio"]):
            raise ValueError("fitted memory lacks unique identified profile")
    elif value["lambda_per_s"] is not None or value["half_life_s"] is not None:raise ValueError("refused memory cannot contain a fitted rate")
    if value["status"] == "refused_insufficient_train_support" and _support_met(support, policy):raise ValueError("support refusal disagrees with recorded counts")
    if value["status"] != "refused_insufficient_train_support" and not _support_met(support, policy):raise ValueError("profile status requires actual frozen support")
    return value


class LabelMemoryFilter:
    """Receipt-causal working score memory; never accepts states or proves GT.

    Outputs are detached. Only this object's UNCALIBRATED fused score is saved.
    Stage metadata cannot authenticate a dishonest caller; the future runtime
    must supply actual raw classifier outputs from its pinned model path.
    Equal same-binding receipts require upstream simultaneous-batch admission;
    they are refused here, not sequenced using manufactured elapsed time.
    """
    def __init__(self, artifact, variant, *, _token=None):
        if _token is not _TOKEN:raise ValueError("use independently pinned memory artifact loader")
        self._artifact = canonical(artifact);self._variant = variant
        self._states = {};self._last_clock_receipts = {};self._clock_bindings = {}

    @property
    def variant(self):return self._variant

    @classmethod
    def from_artifact(cls, raw, expected_sha256, *, variant=VARIANTS[2], **bindings):
        if variant not in VARIANTS:raise ValueError("known r08a control required")
        artifact = load_memory_artifact(raw, expected_sha256, **bindings)
        if artifact["status"] != "fitted_label_memory_candidate":raise ValueError("unfitted/refused memory candidate cannot become a filter")
        return cls(artifact, variant, _token=_TOKEN)

    def update(self, entity_id, raw_scores, *, scope_id, episode_id, clock_id,
               original_receipt_s, decision_time_s=None, discontinuity=False,
               score_stage="raw_classifier", classifier_sha256):
        artifact = _strict(self._artifact);pi = np.asarray(artifact["pi"]);reference = artifact["classifier_reference_prior"]
        entity = _name(entity_id);scope, episode, clock = map(_name, (scope_id, episode_id, clock_id))
        receipt = _finite(original_receipt_s);decision = receipt if decision_time_s is None else _finite(decision_time_s)
        if decision < receipt:raise ValueError("decision cannot precede original first receipt")
        if type(discontinuity) is not bool:raise ValueError("explicit discontinuity type required")
        if score_stage != "raw_classifier":raise ValueError("calibrated/fused feedback is not raw classifier evidence")
        if _pin(classifier_sha256) != artifact["classifier_sha256"]:raise ValueError("raw scores belong to another classifier")
        raw = None if raw_scores is None else _distribution(raw_scores).tolist()
        previous_receipt = self._last_clock_receipts.get((entity, clock))
        if previous_receipt is not None and receipt <= previous_receipt:raise ValueError("original receipt must advance; changed clock requires a new binding")
        if entity not in self._clock_bindings and len(self._clock_bindings) >= 4096:raise ValueError("bounded memory entity capacity exceeded")
        clocks = self._clock_bindings.get(entity, set())
        if clock not in clocks and len(clocks) >= 16:raise ValueError("too many clock bindings for one admitted entity")
        old = self._states.get(entity);binding = (scope, episode, clock);reason = None
        if old is not None and old["binding"] != binding:reason = "entity_scope_episode_or_clock_changed";old = None
        if discontinuity:reason = "explicit_stream_discontinuity";old = None
        delta = None if old is None else receipt-old["receipt"]
        if delta is not None and delta > artifact["memory_policy"]["max_pair_gap_s"]:reason = "gap_over_limit";old = None;delta = None
        prior = pi.copy() if old is None else np.asarray(old["score"]) @ kernel(pi.tolist(), artifact["lambda_per_s"], delta)
        if raw is None:
            final = None;self._states.pop(entity, None)
            reason = "current_score_unavailable_breaks_memory"
        else:
            final = (raw if self.variant == VARIANTS[0] else
                     fuse_scores(raw, pi.tolist() if self.variant == VARIANTS[1] else prior.tolist(), reference))
            self._states[entity] = {"binding": binding, "receipt": receipt, "score": list(final)}
        self._last_clock_receipts[(entity, clock)] = receipt
        self._clock_bindings.setdefault(entity, set()).add(clock)
        return {"variant": self.variant, "entity_id": entity, "scope_id": scope, "episode_id": episode,
            "clock_id": clock, "original_receipt_s": receipt, "decision_time_s": decision,
            "elapsed_s": delta, "predicted_prior": prior.tolist(), "raw_distribution": raw,
            "final_uncalibrated_distribution": final, "reset_reason": reason,
            "state_accepted": False, "ground_truth_used": False, "physical_transition_claimed": False}
