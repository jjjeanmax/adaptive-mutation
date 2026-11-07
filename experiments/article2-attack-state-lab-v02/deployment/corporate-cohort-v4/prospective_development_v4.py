"""Bounded prospective DEV16 amendments and public pre-release metadata.

No provisioning, capture, phase label, fit or source authority is created here.
Source/material/IAM receipts and root review are external prerequisites. The
old 12 components and 34 materials stay dependent DEVELOPMENT observations.
"""
from __future__ import annotations
import copy
import hashlib
import json
import math
import uuid

METHOD_SHA = "a9c1265caa08228b32f44a4ff50c01b367bf33ef9b8f39a3938041c8c407a57b"
MANIFEST_KIND = "prospective_DEV16_short_and_holding_supplement_v4"
SEED_KIND = "prospective_controlled_seeded_DMZ_initial_condition_v4"
SEED_ASSUMPTIONS = ["credential_possession_and_sandbox_execution_access_seeded", "initial_compromise_not_measured"]
HTTP_PLANS = {"progression": (3,1), "ordinary_0fail": (0,0), "ordinary_1fail": (0,1),
              "ordinary_3fail": (0,3), "catalog_0fail": (3,0), "catalog_1fail": (3,1), "catalog_3fail": (3,3)}


def need(value, reason):
    if not value: raise ValueError(reason)


def canonical(value): return json.dumps(value,sort_keys=True,separators=(",", ":"),allow_nan=False).encode()
def sha(value): return hashlib.sha256(canonical(value)).hexdigest()
def pin(value): return type(value) is str and len(value)==64 and all(c in "0123456789abcdef" for c in value)
def text(value): return type(value) is str and 0<len(value)<=256
def identifier(value):
    try: return type(value) is str and str(uuid.UUID(value))==value and uuid.UUID(value).int>0
    except (ValueError,AttributeError): return False
def fields(value, keys, reason): need(type(value) is dict and set(value)==set(keys),reason)
def bracket(value):
    need(type(value) is list and len(value)==2 and all(type(x) in (int,float) and math.isfinite(x) and x>=0 for x in value)
         and value[0]<=value[1],"finite_ordered_reference_bracket_required")
    return value


def validate_manifest(value):
    need(value["kind"]==MANIFEST_KIND and value["schema_version"]==4 and identifier(value["series_id"]),"new_prospective_DEV_manifest_required")
    need(value["formal_or_TEST_or_model_actions"] is False and value["source_facts_and_GT_created_by_plan"] is False,
         "DEV_manifest_is_not_training_or_truth")
    policy=value["policy"]
    need((policy["maximum_rows"],policy["maximum_row_wall_seconds"],policy["maximum_whole_suite_wall_seconds"])==(16,360,7200),
         "explicit_new_outer_budget_required")
    need((policy["API_source_polls"],policy["API_source_period_seconds"],policy["API_source_envelope_seconds"],
          policy["native_source_polls_per_asset"],policy["native_source_period_seconds"],policy["native_source_span_limit_seconds"],
          policy["native_source_capsule_limit"])==(40,2.,80,12,4.,60,32),"unchanged_source_schedules_and_caps_required")
    need(len(value["original_component_ids"])==len(set(value["original_component_ids"]))==12 and
         len(value["original_actor_ids"])==len(set(value["original_actor_ids"]))==34,"original_DEV_dependence_roots_required")
    owners=value["original_actor_ids_by_component"]
    need(type(owners) is dict and set(owners)==set(value["original_component_ids"]) and
         all(type(v) is list and v and len(v)==len(set(v)) for v in owners.values()) and
         sorted(a for group in owners.values() for a in group)==sorted(value["original_actor_ids"]),
         "original_actor_ownership_partition_required")
    rows=value["rows"];need(len(rows)==16 and [r["row"] for r in rows]==list(range(1,17)),"exact_sixteen_prospective_rows_required")
    used=set()
    for row in rows:
        need(row["original_component_id"] in value["original_component_ids"] and row["reuses_original_materials"] is True
             and row["independent_new_actors_or_components"]==0 and row["label_state"] is None,"no_new_independence_or_GT_from_rows")
        for key in ("engineering_run_id","HTTP_profile_run_id","native_profile_run_id"):
            need(identifier(row[key]) and row[key] not in used,"fresh_distinct_profile_and_engineering_run_IDs_required")
            used.add(row[key])
        for key in ("HTTP_background_actor_id","HTTP_primary_actor_id","native_actor_id"):
            need(row[key] is None or row[key] in owners[row["original_component_id"]],"original_component_actor_material_binding_required")
        need(type(row["HTTP_background_global_RPS"]) is int and row["HTTP_background_global_RPS"] in (1,5,20),"three_independent_background_load_levels_required")
        plan=row["HTTP_primary_action_plan"];gap=row["HTTP_primary_gap_seconds"]
        need(plan in HTTP_PLANS and type(gap) is int and gap in (2,4,8),"existing_closed_HTTP_plan_required")
        probes, failures=HTTP_PLANS[plan];attempts=(3 if probes else 1)+failures+3
        need((attempts-1)*gap<=48,"closed_HTTP_plan_does_not_fit_owned_envelope")
        actions=row["native_actions"];idle=row["native_interval_seconds"]
        need(type(actions) is list and 1<=len(actions)<=7 and all(a in ("inventory","remote_inventory","read_fixture","remote_read_fixture") for a in actions)
             and type(idle) in (int,float) and math.isfinite(idle) and 0<idle<3,"existing_closed_native_actions_required")
        # native_client_v3 waits BEFORE every requested action, including the
        # first one after session open. Execution/network costs are additional.
        need(len(actions)*idle<20,"nominal_native_idle_does_not_fit_server_lease")
    need({rows[i-1]["HTTP_background_global_RPS"] for i in (7,8,9)}=={1,5,20},"full_progressions_must_span_all_background_loads")
    need(all((rows[i-1]["HTTP_primary_action_plan"],rows[i-1]["HTTP_primary_gap_seconds"])==("catalog_3fail",4) for i in (4,7)),
         "prospective_matched_q2_holding_control_pair_required")
    need([rows[i-1]["native_actions"] for i in (14,15,16)]==[[a]*7 for a in ("inventory","remote_inventory","remote_read_fixture")],
         "three_native_state_holding_diagnostics_required")
    return value


def amend_finite16(previous, *, previous_raw_sha256, readiness_raw_sha256, series_id, source_pins):
    """New reservations only; the old manifest and captures remain untouched."""
    need(pin(previous_raw_sha256) and pin(readiness_raw_sha256) and identifier(series_id),"externally_pinned_parent_and_new_series_required")
    need(previous["kind"]=="prospective_DEV16_joint_API_native_engineering_v4e" and len(previous["rows"])==16
         and series_id!=previous["series_id"],"original_finite16_and_new_version_required")
    need(type(source_pins) is dict and source_pins and all(pin(p) for p in source_pins.values()),"actual_current_payload_pins_required")
    value=copy.deepcopy(previous);value.update(schema_version=4,kind=MANIFEST_KIND,series_id=series_id,
        status="PROSPECTIVE_SUPPLEMENT_PENDING_ROOT_FREEZE_NO_EXECUTION",source_pins=copy.deepcopy(source_pins))
    value["policy"].update(maximum_row_wall_seconds=360,maximum_whole_suite_wall_seconds=7200)
    for row in value["rows"]:
        for key in ("engineering_run_id","HTTP_profile_run_id","native_profile_run_id"):
            row[key]=str(uuid.uuid5(uuid.UUID(series_id),str(row["row"])+":"+key))
    for number in (4,7):
        value["rows"][number-1].update(HTTP_primary_action_plan="catalog_3fail",HTTP_primary_gap_seconds=4)
    value["prospective_freeze"]={"parent_manifest_raw_sha256":previous_raw_sha256,"readiness_raw_sha256":readiness_raw_sha256,
        "frozen_method_sha256":METHOD_SHA,"q2_holding_pair_rows":[4,7],"private_roles_are_not_predictor_features":True,
        "normal_native_counterparts_retained":True,"background_load_never_selected_from_actual_phase":True,
        "roles_declared_before_runs_outcomes_and_complete_SID_rosters_reviewed_afterward":True,
        "seeded_q3_declaration_after_actual_source_activation_before_capture_and_START":True,
        "public_context_only_actual_service_auth_IAM_metadata_or_null":True,
        "nominal_idle_budget_is_not_a_measured_phase_dwell_or_network_guarantee":True,
        "elapsed_memory_support_not_claimed":True,
        "memory_exit":"Measure actual known nonempty endpoints and independent components; retain 20 left-state pairs and 10 components/state plus all global identifiability minima. Unavailable elapsed memory never blocks separately supported raw/static comparisons.",
        "formal_GO_gate":"Audit per-state source availability, independently reviewed truth and actual nonempty feature windows by ORIGINAL component. Holding repeats never add independent groups; do not collect or fit formal parts with structurally invisible classes.",
        "formal_next":"Fresh independent chronological TRAIN/CALIBRATION/POLICY/TEST only after DEV exit; no promotion of these repeated 12 roots."}
    return validate_manifest(value)


SEED_FIELDS={"kind","component_id","actor_id","original_credential_root_id","actual_material_receipt_sha256",
    "public_certificate_DER_sha256","source_epoch","target_scope","reference_clock_id","source_activation_receipt_sha256",
    "source_activation_bracket","declared_initial_condition_bracket","root_review_receipt_sha256","reviewer_scope","assumptions"}
MATERIAL_FIELDS={"component_id","actor_id","original_credential_root_id","public_receipt_raw_sha256","native_certificate_sha256"}


def make_seeded_initial_condition(*, binding, source_epoch, target_scope, reference_clock_id,
        source_activation_receipt_sha256, source_activation_bracket, declared_initial_condition_bracket,
        root_review_receipt_sha256):
    """Declare controlled initial access; never assert that an exploit occurred."""
    fields(binding,MATERIAL_FIELDS,"closed_actual_native_material_binding_required")
    value={"kind":SEED_KIND,**{k:binding[k] for k in ("component_id","actor_id","original_credential_root_id")},
        "actual_material_receipt_sha256":binding["public_receipt_raw_sha256"],"public_certificate_DER_sha256":binding["native_certificate_sha256"],
        "source_epoch":copy.deepcopy(source_epoch),"target_scope":target_scope,"reference_clock_id":reference_clock_id,
        "source_activation_receipt_sha256":source_activation_receipt_sha256,"source_activation_bracket":source_activation_bracket,
        "declared_initial_condition_bracket":declared_initial_condition_bracket,"root_review_receipt_sha256":root_review_receipt_sha256,
        "reviewer_scope":"controlled_seeded_execution_access_only_not_detected_exploit_or_physical_actor", "assumptions":list(SEED_ASSUMPTIONS)}
    validate_seeded_initial_condition(value,binding=binding,source_epoch=source_epoch,reference_clock_id=reference_clock_id)
    return copy.deepcopy(value)


def validate_seeded_initial_condition(value, *, binding, source_epoch, reference_clock_id,
        first_capture_bracket=None, client_release_bracket=None):
    """Check original bytes' semantics; source/root authority stays external.

    Postcapture oracle use must provide BOTH actual capture/START brackets.
    Prospective construction alone is not proof that later release respected it.
    """
    fields(value,SEED_FIELDS,"closed_prospective_seed_declaration_required");fields(binding,MATERIAL_FIELDS,"closed_actual_native_material_binding_required")
    fields(source_epoch,("asset_id","boot_id","producer_id"),"closed_actual_source_epoch_required")
    need(value["kind"]==SEED_KIND and value["source_epoch"]==source_epoch and source_epoch["asset_id"]==value["target_scope"]=="DMZ"
         and all(identifier(source_epoch[k]) for k in ("boot_id","producer_id")),"actual_seeded_DMZ_source_scope_required")
    need(value["reference_clock_id"]==reference_clock_id and text(reference_clock_id),"seed_reference_clock_mismatch")
    need(all(identifier(value[k]) and value[k]==binding[k] for k in ("component_id","actor_id","original_credential_root_id"))
         and value["actual_material_receipt_sha256"]==binding["public_receipt_raw_sha256"]
         and value["public_certificate_DER_sha256"]==binding["native_certificate_sha256"],"seed_actual_material_or_actor_mismatch")
    need(all(pin(value[k]) for k in ("actual_material_receipt_sha256","public_certificate_DER_sha256","source_activation_receipt_sha256","root_review_receipt_sha256")),
         "explicit_seed_public_receipt_pins_required")
    need(value["reviewer_scope"]=="controlled_seeded_execution_access_only_not_detected_exploit_or_physical_actor"
         and value["assumptions"]==SEED_ASSUMPTIONS,"seed_assumptions_cannot_claim_exploitation")
    activation, declaration=bracket(value["source_activation_bracket"]),bracket(value["declared_initial_condition_bracket"])
    need(activation[1]<=declaration[0],"declaration_must_follow_actual_source_activation")
    need((first_capture_bracket is None)==(client_release_bracket is None),"both_actual_release_boundaries_required")
    checked=first_capture_bracket is not None
    if checked:
        need(declaration[1]<bracket(first_capture_bracket)[0] and declaration[1]<bracket(client_release_bracket)[0],
             "retrospective_seed_or_seed_after_capture_START_forbidden")
    return {"schema_valid":True,"actual_pre_capture_and_START_timing_checked":checked,
            "source_or_root_authority_authenticated":False,"phase_q3_produced":False,"exploit_measured":False}


def public_IAM_subject_from_observed_LDAP(entry, registry_subject, *, registry_sha256, public_metadata_receipt_sha256):
    """Use actual public LDAP values, never the provisioning plan/assigned role."""
    fields(entry,("uid","entryUUID","description"),"closed_observed_public_LDAP_projection_required")
    fields(registry_subject,("kind","identifier","principal_id","principal_type","allowlisted"),"original_public_registry_subject_required")
    need(text(entry["uid"]) and identifier(entry["entryUUID"]) and type(entry["description"]) is list and
         all(text(s) for s in entry["description"]),"actual_public_LDAP_uid_UUID_description_required")
    need(registry_subject["kind"]=="ldap_principal" and registry_subject["identifier"]==entry["uid"]
         and text(registry_subject["principal_id"]) and pin(registry_sha256) and pin(public_metadata_receipt_sha256),"actual_LDAP_registry_identity_binding_required")
    vocabulary={"controlled employee_like actor":"employee_like","controlled QA_admin_like actor":"QA_admin_like"}
    role=vocabulary.get(entry["description"][0]) if len(entry["description"])==1 else None
    return {"subject_kind":"authorization_principal_id","subject_identifier":registry_subject["principal_id"],
        "registry_sha256":registry_sha256,"directory_entry_uuid":entry["entryUUID"],"business_role":role,
        "public_metadata_receipt_sha256":public_metadata_receipt_sha256}
