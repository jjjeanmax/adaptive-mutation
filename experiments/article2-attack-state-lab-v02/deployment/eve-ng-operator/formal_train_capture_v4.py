"""Finite acquisition orchestration for the original formal TRAIN cohort.

This module contains no host address, credential path, actual source receipt,
or default execution budget. A reviewed runtime supplies the pinned component
recipe, genuine F/I collectors, formal clients, and owned local/remote transport.
The public orchestration preserves original components, stops at any HOLD, and
never converts acquisition success into labels, support, a fit, or accuracy.
"""
from __future__ import annotations

import copy
import hashlib
import json
import math
import uuid
from pathlib import Path

MANIFEST_KIND = "prospective_original_TRAIN36_full_F_I_154_acquisitions_v1"
PASS_ROW = "actual_paired_FORMAL_TRAIN_sources_verified_pending_independent_GT_review"
PASS_COMPONENT = "PASS_original_TRAIN_component_sources_closed_pending_independent_GT_review"
MAX_PAIRED_SOURCE_BYTES = 570425344


def need(value, reason):
    if not value:
        raise ValueError(reason)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def build_train_manifest(cohort, *, component_recipe, plan_raw_sha256,
                         recipe_raw_sha256, source_amendment_raw_sha256):
    """Bind a caller-authenticated immutable recipe to the original TRAIN roots.

    ``component_recipe`` must be independently pinned and reviewed by the
    runtime. It supplies reserved actions, gaps, UUIDs and within-root twins;
    this module never invents new source sessions or independence.
    """
    roots = sorted((c for c in cohort["components"] if c["partition"] == "train"),
                   key=lambda c: c["planned_slot"])
    need(len(roots) == 36, "original_TRAIN36_only")
    components = [component_recipe(c, cohort["plan_id"]) for c in roots]
    row_number = 0
    for ordinal, component in enumerate(components, 1):
        component["TRAIN_component_number"] = ordinal
        for slot in component["subcaptures"]:
            row_number += 1
            slot["TRAIN_row_number"] = row_number
            slot["API_measurement_mode"] = "full_API_F_model_input"
    need(row_number == 154, "original_TRAIN154_acquisitions_required")
    result = {
        "schema_version": 1, "kind": MANIFEST_KIND, "partition": "train",
        "status": "PROSPECTIVE_NOT_CAPTURE_AUTHORIZATION",
        "original_plan_raw_sha256": plan_raw_sha256,
        "recipe_raw_sha256": recipe_raw_sha256,
        "source_amendment_raw_sha256": source_amendment_raw_sha256,
        "plan_id": cohort["plan_id"], "independent_original_components": 36,
        "native_acquisitions": 154, "full_API_F_acquisitions": 154,
        "endpoint_only_acquisitions": 0,
        "subcaptures_are_not_new_independent_components": True,
        "components": components, "labels_approved": False,
        "model_fits": 0, "actual_capture_performed": False,
    }
    validate_train_manifest(result, cohort=cohort, component_recipe=component_recipe,
                            plan_raw_sha256=plan_raw_sha256)
    return result


def validate_train_manifest(value, *, cohort, component_recipe, plan_raw_sha256):
    need(value.get("kind") == MANIFEST_KIND and value.get("partition") == "train"
         and value.get("independent_original_components") == 36
         and value.get("native_acquisitions") == 154
         and value.get("full_API_F_acquisitions") == 154
         and value.get("endpoint_only_acquisitions") == 0,
         "TRAIN_full_F_I_profile_only_endpoint_mode_unqualified")
    roots = sorted((c for c in cohort["components"] if c["partition"] == "train"),
                   key=lambda c: c["planned_slot"])
    need(len(value["components"]) == len(roots) == 36
         and value["original_plan_raw_sha256"] == plan_raw_sha256
         and value["plan_id"] == cohort["plan_id"], "whole_original_TRAIN_inventory_required")
    identifiers, row_number = set(), 0
    for ordinal, (actual, root) in enumerate(zip(value["components"], roots), 1):
        expected = component_recipe(root, cohort["plan_id"])
        check = copy.deepcopy(actual)
        need(check.pop("TRAIN_component_number") == ordinal, "chronological_TRAIN_component_order_required")
        native = next(a for a in root["actors"] if a["channel"] == "native")
        background = next(a for a in root["actors"] if a["allocation_role"] == "HTTP_background")
        primaries = {a["actor_id"] for a in root["actors"] if a["allocation_role"] == "HTTP_primary"}
        for row in check["subcaptures"]:
            row_number += 1
            need(row.pop("TRAIN_row_number") == row_number
                 and row.pop("API_measurement_mode") == "full_API_F_model_input",
                 "original_slot_or_source_measurement_graft")
            for field in ("subcapture_id", "native_run_id", "API_run_id"):
                need(type(row[field]) is str and str(uuid.UUID(row[field])) == row[field]
                     and row[field] not in identifiers, "source_session_reuse_forbidden")
                identifiers.add(row[field])
            need(row["component_id"] == root["component_id"]
                 and row["native_actor_id"] == native["actor_id"]
                 and row["HTTP_background_actor_id"] == background["actor_id"]
                 and (row["HTTP_primary_actor_id"] is None or row["HTTP_primary_actor_id"] in primaries)
                 and row["native_interval_seconds"] == root["native_gap_s"]
                 and row["assigned_background_RPS"] == root["load_RPS"]
                 and all(row[key] == root[key] for key in ("capture_root_id", "campaign_root_id", "oracle_root_id")),
                 "original_reserved_actor_scope_gap_and_load_binding_required")
            actions, gap = row["native_actions"], row["native_interval_seconds"]
            need(type(actions) is list and 1 <= len(actions) <= 7
                 and all(a in ("inventory", "remote_inventory", "read_fixture", "remote_read_fixture") for a in actions)
                 and type(gap) in (int, float) and math.isfinite(gap)
                 and 0 < gap < 3 and len(actions)*gap < 20,
                 "unchanged_native_action_idle_and_lease_limits_required")
        need(check == expected, "original_component_actor_actions_gaps_or_load_changed")
    need(row_number == 154, "all_original_TRAIN_slots_required")
    return value


def execution_row(slot):
    # This is PRIVATE pending oracle metadata; it is never a detector feature.
    need(slot["prospective_role_candidate_only"] in ("benign", "authorized_benign_twin", "progression"),
         "explicit_private_pending_role_required")
    role = "benign" if slot["prospective_role_candidate_only"] in (
        "benign", "authorized_benign_twin") else "progression"
    return {
        "row": slot["TRAIN_row_number"], "engineering_run_id": slot["subcapture_id"],
        "HTTP_profile_run_id": slot["API_run_id"], "native_profile_run_id": slot["native_run_id"],
        "original_component_id": slot["component_id"], "native_actor_id": slot["native_actor_id"],
        "native_actions": slot["native_actions"], "native_interval_seconds": slot["native_interval_seconds"],
        "HTTP_primary_actor_id": slot["HTTP_primary_actor_id"],
        "HTTP_background_actor_id": slot["HTTP_background_actor_id"],
        "HTTP_primary_gap_seconds": slot["HTTP_primary_interval_seconds"],
        "HTTP_primary_action_plan": slot["HTTP_primary_action_plan"],
        "HTTP_background_global_RPS": slot["assigned_background_RPS"],
        "planned_role_only_not_truth": role, "fault_after_primary_durable_ends": None,
        "formal_template": slot["template"], "capture_root_id": slot["capture_root_id"],
        "campaign_root_id": slot["campaign_root_id"], "oracle_root_id": slot["oracle_root_id"],
        "episode_id": slot["episode_id"],
    }


def validate_execution_policy(policy, capacity, *, maximum_component_rows):
    fields = {"row_Job_seconds", "component_wall_seconds", "component_cleanup_reserve_seconds",
              "per_row_disk_reserve_bytes", "minimum_free_after_component_bytes"}
    need(type(policy) is dict and set(policy) == fields,
         "explicit_execution_budgets_required_no_defaults")
    need(all(type(v) is int and v > 0 for v in policy.values()),
         "positive_integer_measured_execution_budgets_required")
    need(capacity.get("kind") == "ROOT_actual_joint_F_I_TRAIN_execution_capacity_review_v1"
         and capacity.get("status") == "ROOT_REVIEWED_capacity_not_accuracy"
         and capacity.get("selected_policy") == policy
         and capacity.get("full_API_F_each_native_subcapture") is True,
         "actual_fullcapture_capacity_review_required_not_economic_proposal")
    elapsed = capacity.get("maximum_actual_joint_row_elapsed_seconds")
    need(type(elapsed) in (int, float) and math.isfinite(elapsed) and elapsed > 0
         and policy["row_Job_seconds"] > elapsed
         and policy["component_cleanup_reserve_seconds"] >= 120
         and policy["component_wall_seconds"] >= maximum_component_rows*(policy["row_Job_seconds"]+5)
         + policy["component_cleanup_reserve_seconds"]
         and policy["per_row_disk_reserve_bytes"] >= MAX_PAIRED_SOURCE_BYTES+16*1024*1024,
         "measured_row_component_cleanup_and_full_source_space_bounds_required")


def formal_native_controller(native, eve, cohort, request, bindings, row, source_sha, wall, **kwargs):
    reservation = native.reservation_from_actual_part(cohort, request, bindings,
        expected_request_canonical_sha256=sha(canonical(request)),
        expected_bindings_canonical_sha256=sha(canonical(bindings)),
        actor_id=row["native_actor_id"], run_id=row["native_profile_run_id"], source_receipt_sha256=source_sha,
        actions=tuple(row["native_actions"]), interval_seconds=row["native_interval_seconds"])
    need(request["partition"] == "train", "formal_TRAIN_controller_cannot_consume_DEV_or_later_part")
    need(reservation.component_id == row["original_component_id"], "native_actor_component_graft")
    return native.FormalNativeDevelopmentClientV4(eve, reservation, wall, **kwargs)


def formal_join(http, cohort, request, bindings, row, role, enrollment, directory, batch):
    need(request["partition"] == "train" and role in ("primary", "background"),
         "formal_TRAIN_HTTP_role_only")
    actor_id = row["HTTP_primary_actor_id"] if role == "primary" else row["HTTP_background_actor_id"]
    client = http.client_from_actual_part(cohort, request, bindings,
        expected_request_canonical_sha256=sha(canonical(request)),
        expected_bindings_canonical_sha256=sha(canonical(bindings)), actor_id=actor_id)
    contract = client.contract()
    need(contract["component_id"] == row["original_component_id"]
         and contract["allocation_role"] == "HTTP_"+role, "HTTP_actor_component_or_role_graft")
    # The formal provider carries its own exact namespace validator. Raw DEV
    # reconcile functions would reject a genuine formal enrollment.
    payload, d = client.payloads(), Path(directory)
    if role == "primary":
        return payload.primary.reconcile_source((d/"producer-progression-v4.json").read_bytes(),
            (d/"attempts-progression-v4.jsonl").read_bytes(), enrollment, batch)
    return payload.background.reconcile_source((d/"producer-v4.json").read_bytes(),
        (d/"requests-v4.jsonl").read_bytes(), enrollment, (d/"completed-01.json").read_bytes(), batch)


def require_template_observed(result, row):
    inventories = sum(a == "remote_inventory" for a in row["native_actions"])
    reads = sum(a == "remote_read_fixture" for a in row["native_actions"])
    children = result["native_feasibility"]["internal_child_sessions"]
    if inventories or reads:
        need(len(children) == 1 and children[0]["inventory_count"] == inventories
             and children[0]["read_count"] == reads, "same_actual_child_must_match_original_template")
    else:
        need(not children, "parent_only_template_cannot_gain_child")
    overlap = result["actual_source_overlap"]
    need(overlap["all_native_activity_inside_positive_background_extent"] is True
         and overlap["background_load_inside_actual_native_activity_interval"]["definitely_inside_source_event_count"] > 0,
         "actual_positive_background_native_overlap_required")
    result.update(original_formal_template=row["formal_template"], capture_root_id=row["capture_root_id"],
        campaign_root_id=row["campaign_root_id"], oracle_root_id=row["oracle_root_id"],
        episode_id=row["episode_id"], independent_component_count=0, held_or_twin_is_extra_independence=False,
        independence_assigned_only_after_complete_original_component=True)


def require_actual_row_closed(job, value):
    need(job["status"] == "completed" and type(job["exit_code"]) is int and job["exit_code"] == 0
         and job["owned_local_job_empty"] is True and job["assigned_before_target_release"] is True
         and job["timed_out"] is False,
         "owned_local_row_HOLD_no_next_row_remote_exits_REQUIRE_actual_proof")
    need(value is not None and value["status"] == PASS_ROW and value["formal_data"] is True
         and value["partition"] == "train" and value["both_genuine_factories_verified"] is True
         and value["source_workers_and_clients_actual_exit_verified"] is True
         and not any(value.get(k, False) for k in ("API_thread_unresolved", "native_control_ownership_unresolved",
                                                   "HTTP_cleanup_unresolved_no_rotation")),
         "source_client_or_clock_HOLD_no_next_row")


def continuation_source_chain(previous, *, previous_reference, component_number,
                              manifest_sha256, runner_sha256, request_sha256,
                              bindings_sha256, ROOT_review, initial_source_chain,
                              renewal_review=None):
    """Only a completed original component can precede an explicit renewal.

    A different execution review never renews authority by itself. A separately
    authenticated renewal receipt must bind the previous complete checkpoint,
    unchanged actors/materials/manifest, and both new observed source epochs.
    Its external authority is a runtime/ROOT TCB obligation, not inferred here.
    """
    need(type(component_number) is int and 2 <= component_number <= 36
         and previous.get("kind") == "actual_original_TRAIN_F_I_component_checkpoint_v1"
         and previous.get("status") == PASS_COMPONENT
         and previous["component_number"] == component_number-1
         and previous["manifest_sha256_raw"] == manifest_sha256
         and previous["runner_sha256_raw"] == runner_sha256
         and previous["request_sha256_raw"] == request_sha256
         and previous["bindings_sha256_raw"] == bindings_sha256,
         "only_immediately_previous_COMPLETE_same_original_materials_component_allowed")
    old = previous["last_reported_source_chain"]
    if previous["ROOT_review"] == ROOT_review:
        # A review admitted on an earlier boundary may still carry its original
        # renewal receipt. Reusing this review preserves the evolved chain and
        # does not replay the old authority/source cutover.
        return copy.deepcopy(old)
    expected = {
        "kind": "ROOT_reviewed_between_complete_TRAIN_components_source_renewal_v1",
        "status": "ROOT_REVIEWED_new_actual_epochs_no_in_row_extension",
        "previous_complete_checkpoint": previous_reference,
        "previous_ROOT_review": previous["ROOT_review"],
        "manifest_sha256_raw": manifest_sha256, "request_sha256_raw": request_sha256,
        "bindings_sha256_raw": bindings_sha256, "new_actual_source_chain": initial_source_chain,
        "original_components_actors_actions_and_minima_changed": False,
        "automatic_renewal_or_HOLD_retry": False,
    }
    need(renewal_review == expected, "explicit_external_between_components_renewal_binding_required")
    need(all(initial_source_chain[k] != old[k] for k in ("API", "native", "publication")),
         "new_actual_API_native_and_publication_required_for_renewal")
    need(initial_source_chain.get("material_receipt_sha256_raw") == old.get("material_receipt_sha256_raw"),
         "renewal_cannot_replace_original_materials")
    return copy.deepcopy(initial_source_chain)


def collect_original_component(component, *, policy, initial_source_chain,
                               monotonic, current_boot, dispatch_row,
                               component_start_monotonic=None):
    """Execute serial original rows using an already reviewed owned dispatcher.

    ``dispatch_row(slot, chain)`` returns actual ``job``, ``value`` and two raw
    receipt references. It must independently own each local watchdog and all
    remote source/client guards. This function does not treat return/HTTP/body
    success as a verified source exit. On any failure it retains accounting and
    the last *reported* chain and never dispatches another row or retries one.
    """
    now, boot = monotonic(), current_boot()
    started = now if component_start_monotonic is None else component_start_monotonic
    need(type(started) in (int, float) and math.isfinite(started) and started <= now,
         "original_component_monotonic_origin_required")
    deadline = started+policy["component_wall_seconds"]
    chain, outcomes, attempted = copy.deepcopy(initial_source_chain), [], []
    status, failure = "HOLD", None
    for slot in component["subcaptures"]:
        try:
            need(current_boot() == boot and deadline-monotonic() >= policy["row_Job_seconds"]+5
                 + policy["component_cleanup_reserve_seconds"],
                 "same_boot_and_remaining_original_row_cleanup_budget_required")
            attempted.append(slot["TRAIN_row_number"])
            dispatched = dispatch_row(copy.deepcopy(slot), copy.deepcopy(chain))
            value = dispatched["value"]
            outcomes.append({"row": slot["TRAIN_row_number"], "result": dispatched["result_ref"],
                             "owned_Job": dispatched["job_ref"]})
            if value is not None and "current_source_chain" in value:
                reported = value["current_source_chain"]
                if "publication_sha256_raw" in reported:
                    need(type(chain.get("publication")) is dict
                         and reported["publication_sha256_raw"] == chain["publication"].get("sha256_raw"),
                         "actual_row_publication_must_equal_original_component_authority")
                # A source rotation updates only these two observed epochs.
                # Keep publication and other explicit incoming provenance.
                updated = copy.deepcopy(chain)
                updated.update({k: {"path": reported[k]["path"], "sha256_raw": reported[k]["sha256"]}
                                for k in ("API", "native")})
                chain = updated
            require_actual_row_closed(dispatched["job"], value)
            need(value["original_component_id"] == slot["component_id"]
                 and value["row"] == slot["TRAIN_row_number"]
                 and value["run_id"] == slot["subcapture_id"], "actual_result_original_slot_binding_required")
            need(current_boot() == boot and monotonic() <= deadline-policy["component_cleanup_reserve_seconds"],
                 "original_component_deadline_or_boot_changed_at_completion")
        except BaseException as error:
            failure = {"error_type": type(error).__name__, "reason": str(error)[:500], "automatic_retries": 0}
            break
    else:
        status = PASS_COMPONENT
    return {"status": status, "attempted_rows": attempted,
            "remaining_rows_not_attempted": len(component["subcaptures"])-len(attempted),
            "reported_rows_including_HOLD": outcomes, "last_reported_source_chain": chain,
            "component_start_monotonic_seconds": started, "component_deadline_monotonic_seconds": deadline,
            "Windows_boot": boot, "failure": failure, "model_fits": 0,
            "phase_labels_approved": False, "independent_original_components": int(status == PASS_COMPONENT),
            "held_or_twin_subcaptures_add_independence": False}
