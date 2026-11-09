"""J source-quality eligibility and entity-local memory breaks before fusion.

This is a new observation-policy variant. It preserves the original classifier,
features, TRAIN-only references, numerical kernels and support minima. A public
J gap resets only the matching source-scoped entity; it never asserts q0 and
never resets an unrelated API stream. Import performs no host/source action.
"""
from __future__ import annotations

import ast
from collections import defaultdict
import copy
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
OPERATOR = HERE.parent / "eve-ng-operator"
if str(OPERATOR) not in sys.path:
    sys.path.insert(0, str(OPERATOR))
import source_opportunity_quality_v4j as quality_tools
import entity_runtime_v4 as original
import entity_memory_v4 as original_memory

reference = original.reference
need, sha = original.need, original.sha
MODULE_SHA = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
_TOKEN = object()
AMENDMENT = HERE.parents[1] / "config/source_quality_amendment_v4j.json"


def amendment():
    value = json.loads(AMENDMENT.read_bytes())
    need(value["kind"] == "prospective_J_observation_quality_amendment_v1"
         and value["formal_capture_authorized"] is False,
         "explicit_J_quality_amendment_required")
    return value


def _quality(identity, instant, qualities):
    if identity["source_family"] != "native_delegated":
        return {"applies": False, "eligible": True, "reason": None,
                "source_family": identity["source_family"], "decision_epoch": instant}
    matched = [value for value in qualities if value.matches(identity)]
    need(len(matched) == 1, "one_genuine_J_quality_for_native_source_epoch_required")
    return matched[0].assess(identity, instant)


def _breaks(identity, start, end, qualities):
    if start is None or identity["source_family"] != "native_delegated":
        return []
    matched = [value for value in qualities if value.matches(identity)]
    need(len(matched) == 1, "one_genuine_J_quality_for_native_source_epoch_required")
    return matched[0].breaks_between(identity, start, end)


class ProjectedEntityReplayV4j:
    __slots__ = ("_base", "_qualities", "_raw", "_authority")

    def __init__(self, base, qualities, record, *, _authority=None):
        need(_authority is _TOKEN, "genuine_J_quality_projection_factory_required")
        object.__setattr__(self, "_base", base)
        object.__setattr__(self, "_qualities", tuple(qualities))
        object.__setattr__(self, "_raw", reference.canonical(record))
        object.__setattr__(self, "_authority", _TOKEN)

    def __setattr__(self, key, value):
        raise AttributeError("sealed J entity projection is immutable")

    def record(self):
        need(self._authority is _TOKEN and hashlib.sha256(Path(__file__).read_bytes()).hexdigest() == MODULE_SHA,
             "J_projection_authority_or_implementation_changed")
        self._base.record()
        for value in self._qualities:
            value.record()
        return json.loads(self._raw)

    def observations(self): self.record(); return self._base.observations()
    def windows(self): self.record(); return self._base.windows()
    def effects(self): self.record(); return self._base.effects()
    def qualities(self): self.record(); return self._qualities


def project(replay, *, source_qualities, API_full_source_pairs=()):
    qualities = tuple(source_qualities)
    need(all(type(q) is quality_tools.VerifiedSourceOpportunityQualityV4j for q in qualities),
         "genuine_J_source_quality_capabilities_required")
    base = original.project(replay, API_full_source_pairs=API_full_source_pairs)
    parent = replay.authorized_record()["logical_result"]
    by_roster = {r["roster_id"]: r for r in parent["registered_public_roster"]}
    feature_quality = []
    for observation in base.observations():
        row = observation.record()
        feature_quality.append({"feature_id": row["feature_id"],
            **_quality(row["identity"], row["timing"]["scheduled_decision_epoch"], qualities)})
    ticks = []
    for tick in parent["registered_ticks"]:
        for opportunity in tick["roster_opportunities"]:
            ident = {**by_roster[opportunity["roster_id"]]["identity"],
                     **{k: parent["run"][k] for k in ("run_id", "reference_clock_id", "run_origin_epoch")}}
            quality = _quality(ident, tick["scheduled_decision_epoch"], qualities)
            ticks.append({"roster_id": opportunity["roster_id"], "source_id": opportunity["source_id"],
                "entity_key": original_memory.estimator.observation_key({"identity": ident}),
                "scheduled_decision_epoch": tick["scheduled_decision_epoch"],
                "within_registered_horizon": opportunity["decision_within_observation_horizon"],
                "original_window_status": opportunity["status"],
                "window_ids": opportunity["window_ids"], "source_quality": quality,
                "state": None, "accepted": False, "missing_is_q0": False,
                "synthetic_feature_created": False,
                "record_semantics": "source_quality_accounting_not_fitted_prediction"})
    return ProjectedEntityReplayV4j(base, qualities, {
        **base.record(), "kind": "source_causal_entity_replay_projection_v4j",
        "quality_module_sha256": MODULE_SHA, "quality_amendment_sha256": sha(amendment()),
        "source_quality_sha256": [sha(q.record()) for q in qualities],
        "feature_source_quality": feature_quality, "registered_source_quality_ticks": ticks,
        "quality_applied_before_memory": True, "formal_capture_authorized": False}, _authority=_TOKEN)


def variant_sha256(model, memory, variant):
    return sha({"original_V4_control_sha256": original_memory.variant_sha256(model, memory, variant),
                "J_quality_amendment_sha256": sha(amendment()), "module_sha256": MODULE_SHA})


def training_selection(projecteds, annotations, *, expected_original_TRAIN_digest):
    """Retain the same as-of eligible observations before TRAIN references/fit.

    The selected digest and crossfit recipes must be independently reserved
    before fitting. No replacement observations, new component IDs or labels
    are invented for missing ticks. This helper does not fit a classifier.
    """
    projected = tuple(projecteds)
    need(projected and all(type(p) is ProjectedEntityReplayV4j for p in projected),
         "genuine_J_TRAIN_projections_required")
    observations = [o for p in projected for o in p.observations()]
    annotations = list(annotations)
    need(reference.training_digest(observations, annotations) == expected_original_TRAIN_digest,
         "externally_reserved_original_J_TRAIN_inventory_required")
    eligibility = {r["feature_id"]: r for p in projected for r in p.record()["feature_source_quality"]}
    chosen = [(o, a) for o, a in zip(observations, annotations) if eligibility[o.record()["feature_id"]]["eligible"]]
    need(chosen, "no_asof_eligible_J_TRAIN_observations")
    kept, labels = map(list, zip(*chosen))
    return kept, labels, {"kind": "J_asof_TRAIN_quality_selection_v1",
        "original_TRAIN_inventory_sha256": expected_original_TRAIN_digest,
        "selected_TRAIN_inventory_sha256": reference.training_digest(kept, labels),
        "quality_amendment_sha256": sha(amendment()),
        "excluded_features": [r for r in eligibility.values() if not r["eligible"]],
        "components_or_labels_renamed": False, "TRAIN_only_normalization_or_support_minima_changed": False,
        "formal_capture_authorized": False}


def training_memory_streams(projecteds, annotations, *, expected_original_TRAIN_digest):
    """Original TRAIN streams with public source-gap discontinuities only.

    Discontinuity is consumed by the unchanged endpoint optimizer before it
    counts adjacent pairs. Original components and dependence groups remain;
    segmentation never creates extra independent groups or state support.
    """
    projected = tuple(projecteds)
    observations, labels, report = training_selection(projected, annotations,
        expected_original_TRAIN_digest=expected_original_TRAIN_digest)
    qualities = tuple(q for p in projected for q in p.qualities())
    by_key = {original_memory.estimator.observation_key(o.record()): o.record()["identity"] for o in observations}
    streams = original_memory.streams(observations, labels)
    breaks = 0
    for stream in streams:
        previous = None
        for sample in stream["samples"]:
            instant = sample["original_receipt_s"]
            sample["discontinuity"] = bool(_breaks(by_key[stream["stream_id"]], previous, instant, qualities))
            breaks += sample["discontinuity"]
            previous = instant
    return streams, {**report, "public_source_gap_discontinuities": breaks,
        "optimizer_or_minimum_pair_support_changed": False,
        "state_or_private_oracle_boundaries_used_for_discontinuities": False}


def score(model, memory, projected, *, public_contexts, variant, allow_software_fixture=False):
    """Score unchanged numerical segments, with public breaks before fusion.

    Empty registered ticks remain explicit unknowns. An ineligible observation
    is scored only for a retained pre-gate diagnostic and never feeds memory.
    """
    need(type(projected) is ProjectedEntityReplayV4j, "genuine_J_projection_required")
    observations, contexts = list(projected.observations()), list(public_contexts)
    need(len(observations) == len(contexts), "paired_public_context_required")
    qualities = projected.qualities()
    by_entity = defaultdict(list)
    for index, observation in enumerate(observations):
        row = observation.record()
        by_entity[original_memory.estimator.observation_key(row)].append((index, observation, contexts[index], row))
    rows = [None] * len(observations)
    pin = variant_sha256(model, memory, variant)
    for values in by_entity.values():
        values.sort(key=lambda v: v[3]["timing"]["scheduled_decision_epoch"])
        segment = []
        previous = None
        seen = set()

        def flush():
            if not segment:
                return
            scored = original_memory.score(model, memory, [v[1] for v in segment],
                public_contexts=[v[2] for v in segment], variant=variant,
                allow_software_fixture=allow_software_fixture)["rows"]
            for value, scored_row in zip(segment, scored):
                rows[value[0]] = scored_row
            segment.clear()

        for value in values:
            index, observation, context, row = value
            instant = row["timing"]["scheduled_decision_epoch"]
            need(instant not in seen, "duplicate_public_entity_decision_window")
            seen.add(instant)
            quality = _quality(row["identity"], instant, qualities)
            breaks = _breaks(row["identity"], previous, instant, qualities)
            if breaks or not quality["eligible"]:
                flush()
            if quality["eligible"]:
                segment.append(value)
            else:
                diagnostic = original_memory.score(model, memory, [observation], public_contexts=[context],
                    variant="raw", allow_software_fixture=allow_software_fixture)["rows"][0]
                diagnostic.update(final_uncalibrated_distribution=None, candidate_state=None, applicable=False,
                    reasons=sorted(set(diagnostic["reasons"] + [quality["reason"]])), temporal_control=variant)
                rows[index] = diagnostic
            # The next eligible prefix starts a fresh original numerical segment
            # after a refused feature, even when its ordinary max_gap allows it.
            previous = instant
            row["_J_quality"] = quality
            row["_J_breaks"] = breaks
        flush()
        for index, _, _, source_row in values:
            result = rows[index]
            result.update(model_sha256=pin, J_source_quality=source_row["_J_quality"],
                          J_memory_break_events=source_row["_J_breaks"])
            result["temporal_diagnostics"].update(J_quality_policy_variant=True,
                public_source_gap_reset=bool(source_row["_J_breaks"]),
                no_gap_original_decay_and_max_pair_gap_preserved=True)
    return {"kind": "FINAL_public_entity_control_scores_v4j", "variant": variant,
        "score_source_sha256": pin, "rows": rows, "labels_or_private_components_used": False,
        "registered_source_quality_ticks": projected.record()["registered_source_quality_ticks"],
        "quality_applied_before_memory": True, "live_inference_latency_measured": False,
        "formal_capture_authorized": False}


def predict(projected, model, memory, *, public_contexts, variant, calibration, policy, allow_software_fixture=False):
    """Use the original decision/effect/transition code on quality-gated scores."""
    path = Path(original.__file__).resolve()
    source = path.read_text(encoding="utf-8")
    need(hashlib.sha256(path.read_bytes()).hexdigest() == original.MODULE_SHA,
         "unchanged_original_V4_decision_composition_required")
    node = next(n for n in ast.parse(source).body if isinstance(n, ast.FunctionDef) and n.name == "predict")
    body = ast.get_source_segment(source, node)
    replacements = [
        ("type(projected)is ProjectedEntityReplayV4", "type(projected)is ProjectedEntityReplayV4j"),
        ("memory_tools.score(model,memory,projected.observations(),", "score(model,memory,projected,"),
        ('temporal_diagnostics=row.get("temporal_diagnostics"),transition=None)',
         'temporal_diagnostics=row.get("temporal_diagnostics"),J_source_quality=row["J_source_quality"],J_memory_break_events=row["J_memory_break_events"],transition=None)'),
        ('"intermediate_states_unobserved":key in unknown_since,',
         '"intermediate_states_unobserved":key in unknown_since or bool(row["J_memory_break_events"]),'),
        ('"frozen_entity_state_and_effect_predictions_v4"', '"frozen_entity_state_and_effect_predictions_v4j"')]
    for before, after in replacements:
        need(body.count(before) == 1, "exact_original_J_decision_composition_boundary_required")
        body = body.replace(before, after)
    scope = {**original.__dict__, "ProjectedEntityReplayV4j": ProjectedEntityReplayV4j, "score": score}
    exec(compile(body, "<same_original_decisions_on_J_pre_memory_quality_scores>", "exec"), scope)
    result = scope["predict"](projected, model, memory, public_contexts=public_contexts, variant=variant,
        calibration=calibration, policy=policy, allow_software_fixture=allow_software_fixture)
    result.update(registered_source_quality_ticks=projected.record()["registered_source_quality_ticks"],
                  formal_capture_authorized=False)
    return result
