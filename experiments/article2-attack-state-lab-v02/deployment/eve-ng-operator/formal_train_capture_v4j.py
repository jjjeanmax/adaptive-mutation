"""Prospective formal J acquisition over the unchanged original TRAIN roots.

J records are newly produced under distinct manifest/checkpoint/review kinds.
Historical I results are never accepted as J. The actor recipe, source/client
guards, component dependencies and finite budgets retain the original core.
"""
from __future__ import annotations

import ast
import copy
import hashlib
import json
import math
from pathlib import Path
import types

HERE = Path(__file__).resolve().parent
PARENT = HERE / "formal_train_capture_v4.py"
PARENT_SHA = "ffae74b2ff582f71eb99341dd898e3164ebc1816f76967d82fd5646396e345f8"
PROFILE = {"kind": "native_J_bounded_irregular_formal_source_profile_v1",
    "collector_sha256": "b9dbf7b67dd109d1d9470ccc3394da61e85170cffe9ffcad21a99fc83123b241",
    "policy_sha256": "28ff9c34bcfaf8f1ec7524e3df878f7e5a978778fb2f60e4879e10caec56c276",
    "source_quality_sha256": "b13dfb2794e5e207dfb92fc20834670cadad150fff75893ca3f7f777440d4a79",
    "prefix_replay_sha256": "d65f52f32ba6077fb0084ba3032d6bcffc7215e65ce660a6279884e5839d2af7",
    "entity_runtime_sha256": "c4bce10c9ca701875b21afd1a4c8348c7b6aa0d29704c046270c32e9d3576dd5",
    "quality_amendment_raw_sha256": "550aa3313492a3dcded7f378ca7720b9f18ddfb0c72301294b9771eb0cdc3133",
    "training_driver_sha256": "df9961e16aee486e89ce70c199f2aa75f4b6887a57f43bc50245ea7b1a8d3fc4",
    "acquisition_order": "genuine_API_READY_before_original_HTTP_owner_v1",
    "actual_dense_queries_distinct_from_nominal_opportunities": True,
    "actual_terminal_slot20_required": True, "missing_is_q0": False,
    "per_row_original_prefix_quality_required_before_TRAIN_selection": True,
    "minima_or_component_definitions_changed": False}


def need(value, reason):
    if not value:
        raise ValueError(reason)


def _engine():
    raw = PARENT.read_bytes()
    need(hashlib.sha256(raw).hexdigest() == PARENT_SHA, "unchanged_original_formal_core_required")
    original = raw.decode("utf-8")
    changes = [
        ("prospective_original_TRAIN36_full_F_I_154_acquisitions_v1", "prospective_original_TRAIN36_full_F_J_154_acquisitions_v1"),
        ("actual_paired_FORMAL_TRAIN_sources_verified_pending_independent_GT_review", "actual_paired_FORMAL_TRAIN_F_J_sources_verified_pending_independent_GT_and_prefix_quality_review"),
        ("PASS_original_TRAIN_component_sources_closed_pending_independent_GT_review", "PASS_original_TRAIN_F_J_component_sources_closed_pending_independent_GT_and_prefix_quality_review"),
        ("ROOT_actual_joint_F_I_TRAIN_execution_capacity_review_v1", "ROOT_actual_joint_F_J_TRAIN_execution_capacity_review_v1"),
        ("actual_original_TRAIN_F_I_component_checkpoint_v1", "actual_original_TRAIN_F_J_component_checkpoint_v1"),
        ("ROOT_reviewed_between_complete_TRAIN_components_source_renewal_v1", "ROOT_reviewed_between_complete_TRAIN_F_J_components_source_renewal_v1")]
    source = original
    for before, after in changes:
        need(source.count(before) == 1 and after not in source, "one_explicit_J_formal_record_kind_boundary_required")
        source = source.replace(before, after)
    inverse = source
    for before, after in reversed(changes):
        inverse = inverse.replace(after, before)
    need(inverse == original, "only_explicit_new_J_formal_record_kinds_may_change")
    ast.parse(source)
    module = types.ModuleType("unchanged_formal_core_with_explicit_new_J_record_kinds")
    module.__file__ = str(PARENT)
    exec(compile(source, "<new_J_kinds_same_original_formal_component_core>", "exec"), module.__dict__)
    return module


_BASE = _engine()
MANIFEST_KIND, PASS_ROW, PASS_COMPONENT = _BASE.MANIFEST_KIND, _BASE.PASS_ROW, _BASE.PASS_COMPONENT
canonical, sha = _BASE.canonical, _BASE.sha
MAX_PAIRED_SOURCE_BYTES = _BASE.MAX_PAIRED_SOURCE_BYTES
execution_row = _BASE.execution_row
validate_execution_policy = _BASE.validate_execution_policy
formal_native_controller, formal_join = _BASE.formal_native_controller, _BASE.formal_join
require_template_observed = _BASE.require_template_observed
continuation_source_chain = _BASE.continuation_source_chain


def build_train_manifest(*args, **kwargs):
    value = _BASE.build_train_manifest(*args, **kwargs)
    value["J_source_profile"] = copy.deepcopy(PROFILE)
    return value


def validate_train_manifest(value, **kwargs):
    _BASE.validate_train_manifest(value, **kwargs)
    need(canonical(value.get("J_source_profile")) == canonical(PROFILE), "exact_prospective_J_source_and_quality_profile_required")
    return value


_original_require_actual_row_closed = _BASE.require_actual_row_closed


def require_actual_row_closed(job, value):
    _original_require_actual_row_closed(job, value)
    budget = value.get("actual_source_first_owner_launch_budget")
    need(value.get("acquisition_order") == "source_first_no_HTTP_process_before_genuine_API_READY"
         and type(budget) is dict and budget.get("kind") == "actual_source_first_API_READY_to_original_HTTP_owner_launch_budget"
         and budget.get("original_source_clock_not_restarted") is True
         and type(budget.get("elapsed_seconds")) in (int, float) and math.isfinite(budget["elapsed_seconds"])
         and 0 <= budget["elapsed_seconds"] <= 5
         and type(budget.get("actual_remaining_seconds")) in (int, float) and math.isfinite(budget["actual_remaining_seconds"])
         and budget["actual_remaining_seconds"] >= 65,
         "actual_source_first_genuine_API_READY_and_unchanged_bounded_owner_launch_required")
    quality = value.get("native_J_actual_quality")
    need(type(quality) is dict and type(quality.get("queries_per_asset")) is int
         and 3 <= quality["queries_per_asset"] <= 22
         and type(quality.get("capsules_per_asset")) is int
         and quality.get("capsules_per_asset") == quality["queries_per_asset"] + 1
         and quality.get("actual_terminal_slot20_captured") is True
         and canonical(quality.get("source_profile")) == canonical(PROFILE)
         and quality.get("per_row_prefix_quality_required_before_TRAIN_selection") is True,
         "actual_J_source_pair_terminal_horizon_and_quality_profile_required")
    account = quality.get("quality")
    need(type(account) is dict and account.get("opportunity_accounting_complete") is True
         and type(account.get("not_attempted_after_HARD_HOLD")) is int and account["not_attempted_after_HARD_HOLD"] == 0
         and type(account.get("dispatched_active_opportunities")) is int
         and account.get("dispatched_active_opportunities") == quality["queries_per_asset"] - 1
         and type(account.get("skipped_active_opportunities")) is int
         and account.get("skipped_active_opportunities") == 22 - quality["queries_per_asset"]
         and account.get("missing_is_not_q0") is True,
         "actual_J_accounting_must_use_actual_count_and_preserve_unknown_gaps")


_BASE.require_actual_row_closed = require_actual_row_closed
collect_original_component = _BASE.collect_original_component
