"""r08 context-matched normal profiles; independent of the frozen r07 model.

This numeric model does not authenticate context or establish normal truth. Its
caller must supply enrolled context after typed evidence admission and separate,
independently confirmed TRAIN labels. None is unlabeled, never normal. Scoring
has no updates and does not assign an attack state or interpret authorization.
"""
from collections.abc import Mapping
from copy import deepcopy
import json
import math
import re

import numpy as np


DIMENSIONS = ("service_class", "interaction_class", "principal_role")
HIERARCHY = (DIMENSIONS, DIMENSIONS[:2], DIMENSIONS[:1], ())
MODEL_KIND = "contextual_robust_normal_baseline_r08"
SCHEMA_VERSION = 1
_SHA = re.compile(r"^[0-9a-f]{64}$")
_SUPPORT = ("windows", "sessions", "captures")
_POLICY_KEYS = {"min_windows", "min_sessions", "min_captures", "threshold",
                "deviation_clip", "scale_fallback", "floors", "fit",
                "automatic_updates", "support_interpretation", "fixture",
                "feature_floor_by_name"}


def _clone(value):
    try:
        return json.loads(json.dumps(value, allow_nan=False, sort_keys=True))
    except (TypeError, ValueError) as exc:
        raise ValueError("metadata_must_be_finite_json") from exc


def _number(value, *, positive=False):
    if isinstance(value, (bool, np.bool_)) or not isinstance(value, (int, float, np.integer, np.floating)):
        raise ValueError("finite_numeric_value_required")
    value = float(value)
    if not math.isfinite(value) or (positive and value <= 0):
        raise ValueError("finite_positive_value_required" if positive else "finite_numeric_value_required")
    return value


def _text(value):
    return isinstance(value, str) and bool(value.strip()) and len(value) <= 512


def _context(value):
    if not isinstance(value, Mapping) or set(value) != set(DIMENSIONS):
        raise ValueError("context_requires_exact_enrolled_dimensions")
    result = dict(value)
    for name in DIMENSIONS:
        item = result[name]
        if item is None and name != "interaction_class":
            continue
        if not _text(item):
            raise ValueError("invalid_context_value")
    return result


def _known(value):
    return value is not None and value != "unknown"


def _key(dimensions, context):
    return (tuple(dimensions), tuple(context[name] for name in dimensions))


class ContextualBaselineModel:
    """Hierarchical median/robust-scale profiles with explicit support fallback.

    ``policy`` is the frozen baseline_policy plus an exact
    ``feature_floor_by_name`` mapping supplied by the feature-type registry.
    Lower-support unit policies require the explicit ``fixture=True`` tag.
    ``protocol_sha256`` binds the artifact to an externally verified protocol;
    this module neither reads protocol files nor verifies their signatures.
    """

    def __init__(self, feature_names, policy, *, protocol_sha256):
        if isinstance(feature_names, (str, bytes, Mapping)):
            raise ValueError("invalid_feature_names")
        self.feature_names = tuple(feature_names)
        if (not self.feature_names or any(not _text(name) for name in self.feature_names)
                or len(set(self.feature_names)) != len(self.feature_names)):
            raise ValueError("invalid_feature_names")
        if not isinstance(protocol_sha256, str) or not _SHA.fullmatch(protocol_sha256):
            raise ValueError("invalid_protocol_sha256")
        if not isinstance(policy, Mapping) or set(policy) - _POLICY_KEYS:
            raise ValueError("unknown_baseline_policy_fields")
        self._policy = _clone(dict(policy))
        required = {"min_windows", "min_sessions", "min_captures", "threshold",
                    "deviation_clip", "scale_fallback", "feature_floor_by_name"}
        if not required <= set(self._policy):
            raise ValueError("incomplete_baseline_policy")
        fixture = self._policy.get("fixture", False)
        if type(fixture) is not bool or self._policy.get("automatic_updates", False) is not False:
            raise ValueError("automatic_updates_forbidden")
        for name, minimum in (("min_windows", 30), ("min_sessions", 10), ("min_captures", 3)):
            value = self._policy[name]
            if type(value) is not int or value < 1 or (not fixture and value < minimum):
                raise ValueError("insufficient_frozen_support_policy")
        self._threshold = _number(self._policy["threshold"], positive=True)
        self._clip = _number(self._policy["deviation_clip"], positive=True)
        if self._clip != 14:
            raise ValueError("frozen_deviation_clip_must_be_14")
        if self._policy["scale_fallback"] != ["mad", "iqr", "parent", "feature_floor"]:
            raise ValueError("unsupported_scale_fallback")
        floors = self._policy["feature_floor_by_name"]
        if not isinstance(floors, dict) or set(floors) != set(self.feature_names):
            raise ValueError("exact_feature_floors_required")
        self._floors = np.asarray([_number(floors[name], positive=True) for name in self.feature_names])
        type_floors = self._policy.get("floors", {})
        if not isinstance(type_floors, dict):
            raise ValueError("invalid_reference_type_floors")
        for value in type_floors.values():
            _number(value, positive=True)
        self.protocol_sha256 = protocol_sha256
        self._profiles = None
        self._fit_metadata = None

    @property
    def policy(self):
        return deepcopy(self._policy)

    def _vector(self, row):
        if not isinstance(row, Mapping) or not set(self.feature_names) <= set(row):
            raise ValueError("required_feature_missing")
        return np.asarray([_number(row[name]) for name in self.feature_names])

    def _eligible(self, support):
        return all(support[name] >= self._policy["min_" + name] for name in _SUPPORT)

    def fit(self, feature_rows, contexts, labels, independent_groups, *, partition="train", provenance=None):
        if self._profiles is not None:
            raise RuntimeError("already_fitted_create_a_new_model_for_explicit_refit")
        if partition != "train":
            raise ValueError("baseline_fit_requires_train")
        if not isinstance(provenance, Mapping) or not provenance:
            raise ValueError("independent_normal_provenance_required")
        provenance = _clone(dict(provenance))
        rows, ctx, truth, groups = map(list, (feature_rows, contexts, labels, independent_groups))
        if not rows or not (len(rows) == len(ctx) == len(truth) == len(groups)):
            raise ValueError("training_length_mismatch_or_empty")
        vectors = [self._vector(row) for row in rows]
        ctx = [_context(value) for value in ctx]
        samples = set()
        for label, group in zip(truth, groups):
            if label is not None and (type(label) is not int or not 0 <= label <= 5):
                raise ValueError("labels_must_be_integer_q0_q5_or_none")
            if (not isinstance(group, Mapping) or set(group) != {"sample_id", "session_id", "capture_id"}
                    or any(not _text(value) for value in group.values())):
                raise ValueError("exact_independent_group_ids_required")
            if group["sample_id"] in samples:
                raise ValueError("duplicate_sample_id")
            samples.add(group["sample_id"])
        buckets = {_key((), {}): []}
        for index, (context, label) in enumerate(zip(ctx, truth)):
            if label != 0 or label is None:
                continue
            for dimensions in HIERARCHY:
                if all(_known(context[name]) for name in dimensions):
                    buckets.setdefault(_key(dimensions, context), []).append(index)
        profiles = {}
        for key, indices in sorted(buckets.items(), key=lambda item: (len(item[0][0]), item[0])):
            dimensions, values = key
            support = {"windows": len(indices),
                       "sessions": len({groups[index]["session_id"] for index in indices}),
                       "captures": len({groups[index]["capture_id"] for index in indices})}
            profile = {"dimensions": list(dimensions), "values": list(values), "support": support,
                       "eligible": self._eligible(support), "median": None, "scale": None,
                       "scale_sources": None, "floor_applied": None,
                       "constant_features": None}
            if indices:
                matrix = np.asarray([vectors[index] for index in indices])
                with np.errstate(over="ignore", invalid="ignore"):
                    median = np.median(matrix, axis=0)
                    mad = np.median(np.abs(matrix - median), axis=0) * 1.4826
                    iqr = (np.percentile(matrix, 75, axis=0) - np.percentile(matrix, 25, axis=0)) / 1.349
                if not np.isfinite(np.concatenate([median, mad, iqr])).all():
                    raise ValueError("non_finite_robust_statistics")
                parent = None
                for parent_dims in HIERARCHY[HIERARCHY.index(dimensions) + 1:]:
                    parent_key = _key(parent_dims, dict(zip(dimensions, values)))
                    candidate = profiles.get(parent_key)
                    if candidate is not None and candidate["eligible"]:
                        parent = candidate
                        break
                scale, sources, floor_applied = [], [], []
                for column in range(len(self.feature_names)):
                    if mad[column] > 0:
                        candidate, source = mad[column], "mad"
                    elif iqr[column] > 0:
                        candidate, source = iqr[column], "iqr"
                    elif parent is not None:
                        candidate, source = parent["scale"][column], "parent"
                    else:
                        candidate, source = self._floors[column], "feature_floor"
                    scale.append(float(max(candidate, self._floors[column])))
                    sources.append(source)
                    floor_applied.append(bool(candidate < self._floors[column]))
                profile.update(median=median.tolist(), scale=scale, scale_sources=sources,
                               floor_applied=floor_applied,
                               constant_features=np.all(matrix == matrix[0], axis=0).tolist())
            profiles[key] = profile
        self._fit_metadata = {"partition": "train", "input_windows": len(rows),
                              "normal_windows": sum(label == 0 for label in truth),
                              "excluded_labeled_non_normal_windows": sum(label is not None and label != 0 for label in truth),
                              "excluded_unlabeled_windows": sum(label is None for label in truth),
                              "provenance": provenance}
        self._profiles = profiles
        return self

    def score_one(self, feature_row, context):
        if self._profiles is None:
            raise RuntimeError("model_is_not_fitted")
        vector, context = self._vector(feature_row), _context(context)
        missing = [name for name in DIMENSIONS if not _known(context[name])]
        path, selected = [], None
        for dimensions in HIERARCHY:
            entry = {"dimensions": list(dimensions), "values": {name: context[name] for name in dimensions}}
            if any(not _known(context[name]) for name in dimensions):
                entry["status"] = "missing_context"
            else:
                profile = self._profiles.get(_key(dimensions, context))
                if profile is None:
                    entry["status"] = "unseen_context"
                else:
                    entry["support"] = dict(profile["support"])
                    entry["status"] = "selected" if profile["eligible"] else "insufficient_support"
                    if profile["eligible"]:
                        selected = profile
            path.append(entry)
            if selected is not None:
                break
        novelty = any(entry["status"] == "unseen_context" for entry in path)
        reasons = []
        if missing:
            reasons.append("missing_enrolled_context")
        if novelty:
            reasons.append("unseen_context_fallback_does_not_establish_domain_support")
        if any(entry["status"] == "insufficient_support" for entry in path):
            reasons.append("insufficient_context_profile_support")
        if selected is None:
            reasons.append("no_eligible_normal_baseline")
        status = ("missing_context" if missing else "novel_context" if novelty else
                  "insufficient_context_support" if reasons else "supported_context")
        result = {"anomaly_score": None, "anomalous": None, "feature_deviations": {},
                  "selected_profile": None, "fallback_path": path, "fallback_used": len(path) > 1,
                  "context_status": status, "context_novelty": novelty,
                  "missing_context_dimensions": missing, "domain_supported": bool(selected is not None and len(path) == 1),
                  "baseline_available": selected is not None, "reasons": reasons,
                  "support_windows": 0, "support_sessions": 0, "support_captures": 0,
                  "scale_sources": {}, "constant_violations": [],
                  "protocol_sha256": self.protocol_sha256, "fixture_policy": self._policy.get("fixture", False)}
        if selected is None:
            return result
        with np.errstate(over="ignore", invalid="ignore", divide="ignore"):
            deviations = np.abs((vector - selected["median"]) / selected["scale"])
        if not np.isfinite(deviations).all():
            raise ValueError("non_finite_feature_deviation")
        result.update(anomaly_score=float(np.sqrt(np.mean(np.minimum(deviations, self._clip) ** 2))),
                      anomalous=bool(np.max(deviations) >= self._threshold),
                      feature_deviations=dict(zip(self.feature_names, deviations.tolist())),
                      selected_profile={"dimensions": list(selected["dimensions"]), "values": dict(zip(selected["dimensions"], selected["values"]))},
                      scale_sources=dict(zip(self.feature_names, selected["scale_sources"])),
                      constant_violations=[name for i, name in enumerate(self.feature_names)
                                           if selected["constant_features"][i] and vector[i] != selected["median"][i]])
        result.update({"support_" + name: selected["support"][name] for name in _SUPPORT})
        return result

    def to_dict(self):
        if self._profiles is None:
            raise RuntimeError("model_is_not_fitted")
        return _clone({"schema_version": SCHEMA_VERSION, "kind": MODEL_KIND,
                       "feature_names": list(self.feature_names), "policy": self._policy,
                       "protocol_sha256": self.protocol_sha256, "fit_metadata": self._fit_metadata,
                       "profiles": list(self._profiles.values())})

    @classmethod
    def from_dict(cls, artifact):
        required = {"schema_version", "kind", "feature_names", "policy", "protocol_sha256", "fit_metadata", "profiles"}
        if not isinstance(artifact, Mapping) or set(artifact) != required:
            raise ValueError("invalid_baseline_artifact_fields")
        data = _clone(dict(artifact))
        if (type(data["schema_version"]) is not int or data["schema_version"] != SCHEMA_VERSION
                or data["kind"] != MODEL_KIND or not isinstance(data["feature_names"], list)):
            raise ValueError("unsupported_baseline_artifact")
        obj = cls(data["feature_names"], data["policy"], protocol_sha256=data["protocol_sha256"])
        meta = data["fit_metadata"]
        meta_keys = {"partition", "input_windows", "normal_windows", "excluded_labeled_non_normal_windows", "excluded_unlabeled_windows", "provenance"}
        if (not isinstance(meta, dict) or set(meta) != meta_keys or meta["partition"] != "train"
                or not isinstance(meta["provenance"], dict) or not meta["provenance"]):
            raise ValueError("invalid_fit_metadata")
        for name in meta_keys - {"partition", "provenance"}:
            if type(meta[name]) is not int or meta[name] < 0:
                raise ValueError("invalid_fit_counts")
        if meta["input_windows"] < 1 or meta["input_windows"] != sum(meta[name] for name in ("normal_windows", "excluded_labeled_non_normal_windows", "excluded_unlabeled_windows")):
            raise ValueError("inconsistent_fit_counts")
        if not isinstance(data["profiles"], list) or not data["profiles"]:
            raise ValueError("profiles_required")
        profiles = {}
        profile_keys = {"dimensions", "values", "support", "eligible", "median", "scale", "scale_sources", "floor_applied", "constant_features"}
        width = len(obj.feature_names)
        for profile in data["profiles"]:
            if not isinstance(profile, dict) or set(profile) != profile_keys:
                raise ValueError("invalid_profile_fields")
            dims, values, support = profile["dimensions"], profile["values"], profile["support"]
            if (not isinstance(dims, list) or tuple(dims) not in HIERARCHY or not isinstance(values, list)
                    or len(values) != len(dims) or any(not _text(v) or not _known(v) for v in values)
                    or not isinstance(support, dict) or set(support) != set(_SUPPORT)
                    or any(type(n) is not int or n < 0 for n in support.values())):
                raise ValueError("invalid_profile_context_or_support")
            if (support["sessions"] > support["windows"] or support["captures"] > support["windows"]
                    or support["windows"] > meta["normal_windows"]
                    or type(profile["eligible"]) is not bool or profile["eligible"] != obj._eligible(support)):
                raise ValueError("inconsistent_profile_support")
            if support["windows"] == 0:
                if dims or support["sessions"] or support["captures"]:
                    raise ValueError("invalid_empty_profile")
                if any(profile[name] is not None for name in ("median", "scale", "scale_sources", "floor_applied", "constant_features")):
                    raise ValueError("empty_profile_has_statistics")
            else:
                if support["sessions"] < 1 or support["captures"] < 1:
                    raise ValueError("invalid_nonempty_profile_support")
                for name in ("median", "scale", "scale_sources", "floor_applied", "constant_features"):
                    if not isinstance(profile[name], list) or len(profile[name]) != width:
                        raise ValueError("invalid_profile_statistics_width")
                [_number(value) for value in profile["median"]]
                scales = [_number(value, positive=True) for value in profile["scale"]]
                if any(value < floor for value, floor in zip(scales, obj._floors)):
                    raise ValueError("profile_scale_below_feature_floor")
                if any(value not in ("mad", "iqr", "parent", "feature_floor") for value in profile["scale_sources"]):
                    raise ValueError("invalid_scale_source")
                if any(type(value) is not bool for name in ("floor_applied", "constant_features") for value in profile[name]):
                    raise ValueError("invalid_profile_boolean")
            key = (tuple(dims), tuple(values))
            if key in profiles:
                raise ValueError("duplicate_profile")
            profiles[key] = profile
        global_profile = profiles.get(((), ()))
        if global_profile is None or global_profile["support"]["windows"] != meta["normal_windows"]:
            raise ValueError("global_profile_count_mismatch")
        if global_profile["scale_sources"] is not None and "parent" in global_profile["scale_sources"]:
            raise ValueError("global_profile_cannot_inherit_scale")
        for (dimensions, values), profile in profiles.items():
            if not dimensions:
                continue
            parent_dims = HIERARCHY[HIERARCHY.index(dimensions) + 1]
            parent = profiles.get(_key(parent_dims, dict(zip(dimensions, values))))
            if parent is None or any(parent["support"][name] < profile["support"][name] for name in _SUPPORT):
                raise ValueError("inconsistent_parent_profile")
            if "parent" in profile["scale_sources"]:
                available_parent = any(profiles[_key(dims, dict(zip(dimensions, values)))]["eligible"]
                                       for dims in HIERARCHY[HIERARCHY.index(dimensions) + 1:])
                if not available_parent:
                    raise ValueError("inherited_scale_requires_eligible_parent")
        obj._profiles, obj._fit_metadata = profiles, meta
        return obj
