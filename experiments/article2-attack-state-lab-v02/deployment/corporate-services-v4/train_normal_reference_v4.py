"""Authority-free TRAIN normal references for sealed V4 features and V3 source windows.

This reuses ContextualBaselineModel's scalar robust statistics. It authenticates
neither labels/components/public roles nor TRAIN reservation: those are an
external cohort/oracle caller's responsibility. A hash or q0 annotation is not
source/benign attestation. No classifier, policy, probability or q is produced.

Normal-profile eligibility is the parent's 30 windows/10 actual SID epochs/
3 independently supplied components. Feature-availability support is reported
separately, with no additional hidden minimum. Missing values do not enter
normal statistics or anomaly; all-missing TRAIN columns stay unavailable.
"""
from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path
import re
import sys

import numpy as np

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]
if str(LAB) not in sys.path:sys.path.insert(0, str(LAB))
from contextual_baseline import ContextualBaselineModel
import contextual_baseline as robust
import causal_features_v4 as features
from causal_windows_v3 import CausalWindowV3

KIND = "authority_free_train_normal_reference_v4"
CORE_SHA256 = "8cd0f1518948cb3d989a1a6fa02e838e9c67235112af2caf464a766b61d94572"
PARENT_SHA256 = "b2b1fb2dde0dfbeb60240bdb139ee471afd9ef2788293ca7e91d2a27550ce29c"
CONTEXT = ("service_class", "authentication_class", "business_role")
HIERARCHY = (CONTEXT, CONTEXT[:2], CONTEXT[:1], ())
DERIVED = ("train_new_route_fraction", "train_new_object_fraction")
DEFAULT_NAMES = tuple(n for n in features.FEATURE_NAMES if n != "anomaly_score")
_TOKEN = object()
_MODULE_SHA = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
_HEX = re.compile(r"[0-9a-f]{64}\Z")
MAX_ARTIFACT_BYTES = 32*1024*1024


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode()


def sha(value):return hashlib.sha256(canonical(value)).hexdigest()


class ReferenceError(ValueError):pass


def need(value, reason):
    if not value:raise ReferenceError(reason)


def text(value):return type(value) is str and 0 < len(value) <= 256


def policy():
    raw = (LAB/"config/enterprise_research_r08b.json").read_bytes().decode().replace("\r\n", "\n").encode()
    need(hashlib.sha256(raw).hexdigest() == PARENT_SHA256, "frozen_parent_normal_policy_changed")
    need(Path(robust.__file__).resolve() == LAB/"contextual_baseline.py" and
         hashlib.sha256((LAB/"contextual_baseline.py").read_bytes()).hexdigest() == CORE_SHA256,
         "reviewed_robust_numeric_core_changed")
    return json.loads(raw)["baseline_policy"]


def context(value):
    need(type(value) is dict and set(value) == set(CONTEXT), "closed_public_context_required")
    need(all(v is None or text(v) for v in value.values()), "public_context_string_or_unknown_required")
    return {k: None if value[k] == "unknown" else value[k] for k in CONTEXT}


def core_context(value):
    # Explicit numeric-core aliases: authentication quality, NOT operation type.
    return {"service_class":value["service_class"],
            "interaction_class":value["authentication_class"] or "unknown",
            "principal_role":value["business_role"]}


def floor(name, parent):
    f = parent["feature_floors"]
    if name.endswith("entropy_bits"):return f["entropy_bits"]
    if name.endswith("fraction") or name == "inter_event_gap_cv":return f["fraction"]
    if name == "observed_density_per_s":return f["observed_rate_per_s"]
    if name == "inter_event_gap_mean_s":return f["duration_s"]
    # Parent specifies seconds, not an approved latency-in-ms floor. Preserve
    # the observed value/mask, but do not invent a normal-deviation scale.
    if name == "http_latency_mean_ms":return None
    # Body bytes use the discrete-count floor in bytes, not a learned threshold.
    return f["count"]


class ReferenceObservationV4:
    __slots__ = ("_raw", "_authority")
    def __init__(self, value, *, _authority=None):
        need(_authority is _TOKEN, "sealed_feature_window_pair_factory_required")
        object.__setattr__(self, "_raw", canonical(value));object.__setattr__(self, "_authority", _TOKEN)
    def __setattr__(self, name, value):raise AttributeError("reference observation is immutable")
    def record(self):
        need(self._authority is _TOKEN, "sealed_reference_observation_required")
        return json.loads(self._raw)


def observation_from_pair(proposal, window):
    need(type(proposal) is features.CausalFeaturesV4 and type(window) is CausalWindowV3,
         "exact_sealed_V4_feature_and_V3_window_pair_required")
    p, w = proposal.authorized_record(), window.as_record()
    need(p["source_window_id"] == w["window_id"] and p["source_window_canonical_sha256"] == features.sha(w),
         "sealed_feature_window_pair_mismatch")
    identity = p["identity"]
    need(all(identity[k] == w[k] for k in identity), "feature_window_identity_mismatch")
    routes, objects = set(), set()
    if identity["source_family"] == "api":
        for item in w["activity"]:
            fact = item["admission"]["payload"]["api_fact"]
            template, object_id = features.route_tokens(fact["route"])
            routes.add(sha(template))
            if object_id is not None:objects.add(sha(object_id))
    # Observation identity retains run/scope. Minimum actual-SID support does
    # not grow when the same source SID is replayed under another run/clock.
    session = sha([identity["source_family"], identity["session_source_epoch"], identity["server_session_id"]])
    support_window = sha([session,identity["target_scope_id"],identity["reference_clock_id"],
                          w["window_start_epoch"],w["window_seconds"],w["scheduled_decision_epoch"]])
    return ReferenceObservationV4({"feature_id":p["feature_id"], "identity":identity,
        "source_window_id":p["source_window_id"],"source_window_canonical_sha256":p["source_window_canonical_sha256"],
        "support_session_id":session,"support_window_id":support_window,"feature_schema":p["feature_schema"],
        "window_seconds":w["window_seconds"],
        "feature_module_sha256":p["feature_module_sha256"], "numeric_features":p["numeric_features"],
        "timing":p["timing"], "quality":p["quality"],
        "original_observation_tokens":[sha([identity["source_family"],identity["session_source_epoch"],item["event_id"]])
            for item in p["timing"]["event_times"]],
        "route_tokens":sorted(routes), "object_tokens":sorted(objects)}, _authority=_TOKEN)


def _joined(observations, annotations):
    observations, annotations = list(observations), list(annotations)
    need(observations and len(observations) == len(annotations), "nonempty_paired_TRAIN_inventory_required")
    need(all(type(row) is ReferenceObservationV4 for row in observations), "sealed_reference_observations_required")
    rows = [row.record() for row in observations];seen = set();sessions = {};events = set();windows = set()
    for row, annotation in zip(rows, annotations):
        need(row["feature_module_sha256"] == features._MODULE_SHA and row["feature_schema"] == features.SCHEMA
             and hashlib.sha256(Path(features.__file__).read_bytes()).hexdigest() == features._MODULE_SHA,
             "one_unchanged_V4_feature_contract_required")
        need(type(annotation) is dict and set(annotation) == {"feature_id", "partition", "state_label", "component_id", "public_context"},
             "closed_external_TRAIN_annotation_required")
        need(annotation["partition"] == "train", "non_TRAIN_annotation_refused")
        q = annotation["state_label"]
        need(q is None or type(q) is int and 0 <= q <= 5, "external_q0_q5_or_unknown_required")
        need(annotation["feature_id"] == row["feature_id"] and row["feature_id"] not in seen,
             "duplicate_or_mismatched_TRAIN_feature_id")
        need(row["support_window_id"] not in windows, "same_actual_session_decision_window_repeated")
        windows.add(row["support_window_id"])
        need(not events.intersection(row["original_observation_tokens"]), "original_source_observation_replayed_in_TRAIN")
        events.update(row["original_observation_tokens"])
        need(text(annotation["component_id"]), "external_component_identity_required")
        old = sessions.setdefault(row["support_session_id"], annotation["component_id"])
        need(old == annotation["component_id"], "same_actual_SID_cannot_be_renamed_into_components")
        row.update(label=q, component_id=annotation["component_id"], context=context(annotation["public_context"]))
        seen.add(row["feature_id"])
    return rows


def training_digest(observations, annotations):
    """Reservation digest only; this function does not independently reserve it."""
    return sha(sorted(_joined(observations, annotations), key=lambda row:row["feature_id"]))


def _key(ctx, dimensions):
    return tuple(ctx[n] for n in dimensions) if all(ctx[n] is not None for n in dimensions) else None


def _support(rows):
    return {"windows":len(rows), "sessions":len({r["support_session_id"] for r in rows}),
            "components":len({r["component_id"] for r in rows})}


def _eligible(support):return support["windows"] >= 30 and support["sessions"] >= 10 and support["components"] >= 3


def _select(ctx, profiles):
    return next((p for p in sorted(profiles,key=lambda p:p["tier"])
                 if p["eligible"] and _key(ctx,HIERARCHY[p["tier"]]) == tuple(p["key"])), None)


def _novelty(row, profile, name):
    kind = "route" if name == DERIVED[0] else "object"
    tokens = set(row[kind+"_tokens"])
    if profile is None or not tokens or not profile[kind+"_windows"]:return None
    return len(tokens-set(profile["known_"+kind+"s"]))/len(tokens)


class TrainNormalReferenceV4:
    __slots__ = ("_raw", "_authority")
    def __init__(self, value, *, _authority=None):
        need(_authority is _TOKEN, "reference_fit_factory_required")
        raw = canonical(value);need(len(raw)+1 <= MAX_ARTIFACT_BYTES,"reference_artifact_byte_capacity")
        object.__setattr__(self,"_raw",raw);object.__setattr__(self,"_authority",_TOKEN)
    def __setattr__(self,name,value):raise AttributeError("TRAIN reference is immutable")
    def record(self):
        need(self._authority is _TOKEN and hashlib.sha256(Path(__file__).read_bytes()).hexdigest() == _MODULE_SHA,
             "reference_or_implementation_changed")
        return json.loads(self._raw)


def fit_train_reference(observations, annotations, *, partition, expected_train_digest,
                        provenance, expected_reference_clock_id, expected_window_seconds,
                        feature_names=DEFAULT_NAMES, software_fixture=False):
    """Fit numeric reference only; caller must verify the external TRAIN join."""
    need(partition == "train", "reference_fit_requires_TRAIN")
    parent = policy();rows = _joined(observations,annotations)
    actual_digest = sha(sorted(rows,key=lambda row:row["feature_id"]))
    need(type(expected_train_digest) is str and _HEX.fullmatch(expected_train_digest)
         and actual_digest == expected_train_digest, "externally_reserved_TRAIN_digest_mismatch")
    fields = {"kind", "train_inventory_sha256", "label_evidence_inventory_sha256", "component_inventory_sha256", "public_context_enrollment_sha256"}
    need(type(provenance) is dict and set(provenance) == fields and provenance["kind"] == "external_TRAIN_label_component_provenance_v4"
         and all(type(provenance[k]) is str and _HEX.fullmatch(provenance[k]) for k in fields-{"kind"})
         and provenance["train_inventory_sha256"] == expected_train_digest, "external_label_component_context_provenance_required")
    need(type(software_fixture) is bool, "explicit_fixture_boolean_required")
    names = tuple(feature_names)
    need(names and len(names) == len(set(names)) and all(name in DEFAULT_NAMES for name in names), "reserved_V4_feature_subset_required")
    families = {r["identity"]["source_family"] for r in rows}
    need(len(families) == 1, "one_source_family_per_normal_reference_required")
    need(text(expected_reference_clock_id) and all(r["identity"]["reference_clock_id"] == expected_reference_clock_id for r in rows),
         "one_enrolled_reference_clock_required")
    need(type(expected_window_seconds) in(int,float) and expected_window_seconds in(.2,1.,2.)
         and all(r["window_seconds"] == expected_window_seconds for r in rows),"one_reserved_window_exposure_required")
    normal = [r for r in rows if r["label"] == 0]
    need(_eligible(_support(normal)), "normal_TRAIN_requires_30_windows_10_SID_epochs_3_components")
    buckets = {}
    for tier,dims in enumerate(HIERARCHY):
        for row in normal:
            key = _key(row["context"],dims)
            if key is not None:buckets.setdefault((tier,key),[]).append(row)
    profiles = []
    for (tier,key),group in sorted(buckets.items(),reverse=True):
        support = _support(group)
        profiles.append({"tier":tier,"key":list(key),"support":support,"eligible":_eligible(support),
            "known_routes":sorted({v for r in group for v in r["route_tokens"]}),
            "known_objects":sorted({v for r in group for v in r["object_tokens"]}),
            "route_windows":sum(bool(r["route_tokens"]) for r in group),
            "object_windows":sum(bool(r["object_tokens"]) for r in group),"stats":{}})
    values = {r["feature_id"]:{name:_novelty(r,_select(r["context"],profiles),name) if name in DERIVED
                else r["numeric_features"][name] for name in names} for r in rows}
    imputation = {};floors = {name:floor(name,parent) for name in names}
    for name in names:
        available = [r for r in rows if values[r["feature_id"]][name] is not None]
        data = [values[r["feature_id"]][name] for r in available]
        need(all(type(v) in (int,float) and math.isfinite(v) for v in data), "finite_observed_TRAIN_feature_required")
        median = float(np.median(data)) if data else None
        need(median is None or math.isfinite(median), "finite_TRAIN_imputation_median_required")
        imputation[name] = {"median":median,"available_TRAIN_count":len(data),"all_missing":not bool(data)}
        if floors[name] is None:
            for profile in profiles:profile["stats"][name]=None
            continue
        core_profiles = {}
        if available:
            core_policy = {"min_windows":30,"min_sessions":10,"min_captures":3,"threshold":parent["threshold"],
                "deviation_clip":14,"scale_fallback":parent["scale_fallback"],"feature_floor_by_name":{name:floors[name]}}
            core = ContextualBaselineModel((name,),core_policy,protocol_sha256=PARENT_SHA256)
            core.fit([{name:values[r["feature_id"]][name]} for r in available],
                [core_context(r["context"]) for r in available], [r["label"] for r in available],
                [{"sample_id":r["feature_id"],"session_id":r["support_session_id"],"capture_id":r["component_id"]} for r in available],
                partition="train",provenance=provenance)
            core_profiles = {(len(p["dimensions"]),tuple(p["values"])):p for p in core.to_dict()["profiles"]}
        for profile in profiles:  # Global parents have already been populated.
            group = buckets[(profile["tier"],tuple(profile["key"]))]
            present = [r for r in group if values[r["feature_id"]][name] is not None]
            numeric = core_profiles.get((len(HIERARCHY[profile["tier"]]),tuple(profile["key"])))
            if not present or numeric is None or numeric["median"] is None:profile["stats"][name]=None;continue
            source = numeric["scale_sources"][0];scale = numeric["scale"][0]
            if source not in {"mad","iqr"}:
                sample = group[0]
                ancestor = next((p for p in sorted(profiles,key=lambda p:p["tier"])
                    if p["tier"] > profile["tier"] and p["eligible"] and p["stats"].get(name) is not None
                    and _key(sample["context"],HIERARCHY[p["tier"]]) == tuple(p["key"])),None)
                scale,source = (ancestor["stats"][name]["scale"],"parent") if ancestor else (floors[name],"feature_floor")
            profile["stats"][name] = {"median":numeric["median"][0],"scale":max(scale,floors[name]),
                "scale_source":source,"floor":floors[name],"availability_support":_support(present),
                "availability_support_is_not_an_extra_minimum":True}
    return TrainNormalReferenceV4({"schema_version":4,"kind":KIND,"authority":"none","partition":"train",
        "software_fixture":software_fixture,"source_family":next(iter(families)),"feature_names":list(names),
        "reference_clock_id":expected_reference_clock_id,"window_seconds":float(expected_window_seconds),
        "reference_module_sha256":_MODULE_SHA,"feature_schema":features.SCHEMA,
        "feature_module_sha256":rows[0]["feature_module_sha256"],"robust_core_sha256":CORE_SHA256,
        "parent_protocol_sha256":PARENT_SHA256,"train_digest":expected_train_digest,"provenance":provenance,
        "TRAIN_input_windows":len(rows),"TRAIN_non_normal_windows":sum(r["label"] not in(None,0) for r in rows),
        "TRAIN_unknown_windows":sum(r["label"] is None for r in rows),
        "normal_support":_support(normal),"profiles":profiles,"imputation":imputation,"floors":floors,
        "normal_feature_availability":{n:_support([r for r in normal if values[r["feature_id"]][n] is not None]) for n in names},
        "deviation_unavailable_contract":{n:"typed_latency_floor_not_prospectively_frozen" for n in names if floors[n] is None},
        "core_context_aliases":{"authentication_class":"interaction_class","business_role":"principal_role","component_id":"capture_id"},
        "notes":{"operation_is_not_an_exact_profile_key":True,"source_labels_components_and_public_context_attested":False,
            "all_four_cohort_inventories_and_measured_TRAIN_review_remain_external_prerequisites":True,
            "classifier_fitted":False,"calibrated":False,"policy_selected":False,"automatic_updates":False}},_authority=_TOKEN)


def transform_reference(reference, observation, *, public_context, allow_software_fixture=False):
    need(type(reference) is TrainNormalReferenceV4 and type(observation) is ReferenceObservationV4,
         "exact_reference_and_sealed_observation_required")
    artifact,row = reference.record(),observation.record();policy()
    need(not artifact["software_fixture"] or allow_software_fixture is True, "fixture_reference_cannot_be_measured")
    need(row["identity"]["source_family"] == artifact["source_family"], "normal_reference_source_family_mismatch")
    need(row["identity"]["reference_clock_id"] == artifact["reference_clock_id"],"normal_reference_clock_mismatch")
    need(row["window_seconds"] == artifact["window_seconds"],"normal_reference_window_exposure_mismatch")
    need(row["feature_module_sha256"] == artifact["feature_module_sha256"] and
         hashlib.sha256(Path(features.__file__).read_bytes()).hexdigest() == artifact["feature_module_sha256"],
         "feature_contract_changed")
    ctx = context(public_context);selected = _select(ctx,artifact["profiles"])
    path = []
    for tier,dims in enumerate(HIERARCHY):
        key = _key(ctx,dims);profile = next((p for p in artifact["profiles"] if p["tier"] == tier and tuple(p["key"]) == key),None)
        status = "missing_context" if key is None else "unseen_context" if profile is None else "eligible" if profile["eligible"] else "insufficient_support"
        path.append({"tier":tier,"key":None if key is None else list(key),"status":status})
        if profile is selected:break
    observed,filled,masks,deviations = {},{},{},{}
    for name in artifact["feature_names"]:
        value = _novelty(row,selected,name) if name in DERIVED else row["numeric_features"][name]
        observed[name] = value;masks[name] = float(value is not None)
        filled[name] = value if value is not None else artifact["imputation"][name]["median"]
        stats = None if selected is None else selected["stats"][name]
        delta = abs((value-stats["median"])/stats["scale"]) if value is not None and stats is not None else None
        need(delta is None or math.isfinite(delta), "finite_normal_reference_deviation_required")
        deviations[name] = None if delta is None else min(delta,14.)
    supported = [v for v in deviations.values() if v is not None]
    return {"kind":"authority_free_normal_reference_transform_v4","feature_id":row["feature_id"],
        "train_digest":artifact["train_digest"],"observed_values":observed,"TRAIN_median_filled_values":filled,
        "availability":masks,"deviations":deviations,"deviation_available":{k:float(v is not None) for k,v in deviations.items()},
        "anomaly_score":math.sqrt(sum(v*v for v in supported)/len(supported)) if supported else None,
        "anomaly_available":bool(supported),"selected_profile":None if selected is None else {k:selected[k] for k in("tier","key","support")},
        "context_fallback_used":selected is not None and selected["tier"] > 0,
        "context_selection_path":path,"missing_public_context_dimensions":[n for n in CONTEXT if ctx[n] is None],
        "all_missing_TRAIN_columns":[n for n,v in artifact["imputation"].items() if v["all_missing"]],
        "deviation_unavailable_reasons":{n:artifact["deviation_unavailable_contract"].get(n,
            "observed_statistic_missing" if observed[n] is None else "normal_reference_feature_unavailable" if deviations[n] is None else None)
            for n in artifact["feature_names"]},
        "source_or_GT_attested":False,"domain_applicability_established":False,"state_confidence_or_policy_produced":False,
        "automatic_updates":False}


def serialize_reference(reference):
    """Canonical JSON plus LF. RAW digest includes LF; semantic digest does not."""
    need(type(reference) is TrainNormalReferenceV4,"exact_TRAIN_reference_required")
    return canonical(reference.record())+b"\n"


def _digest(value):return type(value) is str and _HEX.fullmatch(value)


def _support_valid(value, limit):
    return type(value) is dict and set(value)=={"windows","sessions","components"} and all(
        type(v) is int and 0 <= v <= limit for v in value.values()) and value["components"] <= value["sessions"] <= value["windows"]


def load_reference_artifact(raw, *, expected_raw_sha256, expected_canonical_sha256, allow_software_fixture=False):
    """Load only frozen numeric state; no refitting or source/GT attestation.

    Expected digests must come from an independent reservation. This function
    checks equality and structure; supplying a digest does not establish trust.
    """
    need(type(raw) is bytes and len(raw)<=MAX_ARTIFACT_BYTES and _digest(expected_raw_sha256)
         and hashlib.sha256(raw).hexdigest()==expected_raw_sha256,"reference_RAW_artifact_pin_mismatch")
    def pairs(items):
        result={}
        for key,value in items:
            need(key not in result,"duplicate_reference_JSON_member");result[key]=value
        return result
    def invalid(_):raise ReferenceError("nonfinite_reference_JSON")
    try:artifact=json.loads(raw,object_pairs_hook=pairs,parse_constant=invalid)
    except (UnicodeError,json.JSONDecodeError) as error:raise ReferenceError("invalid_reference_JSON") from error
    try:canonical_digest=sha(artifact)
    except (ValueError,TypeError,OverflowError) as error:raise ReferenceError("nonfinite_reference_JSON") from error
    need(_digest(expected_canonical_sha256) and canonical_digest==expected_canonical_sha256,
         "reference_canonical_artifact_pin_mismatch")
    required={"schema_version","kind","authority","partition","software_fixture","source_family","feature_names",
        "reference_clock_id","window_seconds","normal_feature_availability","deviation_unavailable_contract",
        "reference_module_sha256","feature_schema","feature_module_sha256","robust_core_sha256","parent_protocol_sha256",
        "train_digest","provenance","TRAIN_input_windows","TRAIN_non_normal_windows","TRAIN_unknown_windows",
        "normal_support","profiles","imputation","floors","core_context_aliases","notes"}
    need(type(artifact) is dict and set(artifact)==required and type(artifact["schema_version"]) is int
         and artifact["schema_version"]==4 and artifact["kind"]==KIND and artifact["authority"]=="none"
         and artifact["partition"]=="train","closed_TRAIN_reference_artifact_required")
    parent=policy();need(type(allow_software_fixture) is bool and type(artifact["software_fixture"]) is bool
        and(not artifact["software_fixture"]or allow_software_fixture),"fixture_reference_cannot_be_measured")
    need(artifact["reference_module_sha256"]==_MODULE_SHA==hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
         and artifact["feature_module_sha256"]==features._MODULE_SHA==hashlib.sha256(Path(features.__file__).read_bytes()).hexdigest()
         and artifact["feature_schema"]==features.SCHEMA and artifact["robust_core_sha256"]==CORE_SHA256
         and artifact["parent_protocol_sha256"]==PARENT_SHA256,"reference_module_policy_or_feature_contract_changed")
    names=artifact["feature_names"]
    need(type(names) is list and names and all(type(n) is str and n in DEFAULT_NAMES for n in names)
         and len(names)==len(set(names)) and type(artifact["source_family"]) is str
         and artifact["source_family"] in features.SOURCE_KINDS and text(artifact["reference_clock_id"])
         and type(artifact["window_seconds"]) in(int,float)and artifact["window_seconds"]in(.2,1.,2.),"reference_feature_family_clock_or_exposure_contract_changed")
    counts=[artifact[n]for n in("TRAIN_input_windows","TRAIN_non_normal_windows","TRAIN_unknown_windows")]
    need(all(type(n) is int and n>=0 for n in counts)and _support_valid(artifact["normal_support"],counts[0])
         and _eligible(artifact["normal_support"])and sum(counts[1:])+artifact["normal_support"]["windows"]==counts[0],
         "reference_TRAIN_support_or_counts_invalid")
    provenance=artifact["provenance"];fields={"kind","train_inventory_sha256","label_evidence_inventory_sha256","component_inventory_sha256","public_context_enrollment_sha256"}
    need(_digest(artifact["train_digest"])and type(provenance) is dict and set(provenance)==fields
         and provenance["kind"]=="external_TRAIN_label_component_provenance_v4"and all(_digest(provenance[k])for k in fields-{"kind"})
         and provenance["train_inventory_sha256"]==artifact["train_digest"],"reference_external_provenance_invalid")
    need(artifact["core_context_aliases"]=={"authentication_class":"interaction_class","business_role":"principal_role","component_id":"capture_id"}
         and type(artifact["notes"]) is dict and all(type(v) is bool for v in artifact["notes"].values())
         and artifact["notes"]=={"operation_is_not_an_exact_profile_key":True,"source_labels_components_and_public_context_attested":False,
             "all_four_cohort_inventories_and_measured_TRAIN_review_remain_external_prerequisites":True,"classifier_fitted":False,
             "calibrated":False,"policy_selected":False,"automatic_updates":False},"reference_numeric_only_scope_changed")
    need(type(artifact["floors"]) is dict and all(v is None or type(v) in(int,float)and math.isfinite(v)for v in artifact["floors"].values())
         and artifact["floors"]=={n:floor(n,parent)for n in names}
         and type(artifact["imputation"]) is dict and set(artifact["imputation"])==set(names),"reference_floors_or_imputation_changed")
    need(type(artifact["normal_feature_availability"]) is dict and set(artifact["normal_feature_availability"])==set(names)
         and all(_support_valid(v,artifact["normal_support"]["windows"])and all(v[k]<=artifact["normal_support"][k]for k in v)
             for v in artifact["normal_feature_availability"].values())and artifact["deviation_unavailable_contract"]==
             {n:"typed_latency_floor_not_prospectively_frozen" for n in names if artifact["floors"][n] is None},
         "reference_feature_availability_or_unfrozen_floor_contract_changed")
    for value in artifact["imputation"].values():
        need(type(value) is dict and set(value)=={"median","available_TRAIN_count","all_missing"}
             and type(value["available_TRAIN_count"]) is int and 0<=value["available_TRAIN_count"]<=counts[0]
             and type(value["all_missing"]) is bool and value["all_missing"]==(value["available_TRAIN_count"]==0)
             and(value["median"] is None if value["all_missing"]else type(value["median"]) in(int,float)and math.isfinite(value["median"])),
             "reference_TRAIN_imputation_invalid")
    need(type(artifact["profiles"]) is list and artifact["profiles"],"reference_profile_inventory_required")
    by_key={}
    for p in artifact["profiles"]:
        need(type(p) is dict and set(p)=={"tier","key","support","eligible","known_routes","known_objects","route_windows","object_windows","stats"}
             and type(p["tier"]) is int and 0<=p["tier"]<4 and type(p["key"]) is list and len(p["key"])==len(HIERARCHY[p["tier"]])
             and all(text(v)and v!="unknown"for v in p["key"])and _support_valid(p["support"],artifact["normal_support"]["windows"])
             and p["support"]["windows"]>0
             and type(p["eligible"]) is bool and p["eligible"]==_eligible(p["support"]),"reference_profile_support_invalid")
        key=(p["tier"],tuple(p["key"]));need(key not in by_key,"duplicate_reference_profile");by_key[key]=p
        for kind in("route","object"):
            tokens=p["known_"+kind+"s"];number=p[kind+"_windows"]
            need(type(tokens) is list and all(_digest(v)for v in tokens)and len(tokens)==len(set(tokens))
                 and type(number) is int and 0<=number<=p["support"]["windows"]and bool(tokens)==bool(number),"reference_known_set_support_invalid")
        need(type(p["stats"]) is dict and set(p["stats"])==set(names),"reference_profile_feature_inventory_changed")
        for name,s in p["stats"].items():
            if s is None:continue
            need(artifact["floors"][name] is not None,"unfrozen_typed_floor_cannot_gain_deviation_statistics")
            need(type(s) is dict and set(s)=={"median","scale","scale_source","floor","availability_support","availability_support_is_not_an_extra_minimum"}
                 and all(type(s[n]) in(int,float)and math.isfinite(s[n])for n in("median","scale","floor"))
                 and s["floor"]==artifact["floors"][name]and s["scale"]>=s["floor"]
                 and type(s["scale_source"]) is str and s["scale_source"]in{"mad","iqr","parent","feature_floor"}and s["availability_support_is_not_an_extra_minimum"]is True
                 and _support_valid(s["availability_support"],p["support"]["windows"])and s["availability_support"]["windows"]>0
                 and s["availability_support"]["windows"]<=artifact["imputation"][name]["available_TRAIN_count"]
                 and all(s["availability_support"][n]<=p["support"][n]for n in("sessions","components")),"reference_profile_statistic_invalid")
            need(s["scale_source"]!="feature_floor"or s["scale"]==s["floor"],"reference_floor_scale_invalid")
    need((3,())in by_key and by_key[(3,())]["support"]==artifact["normal_support"],"reference_global_support_invalid")
    for p in artifact["profiles"]:
        if p["tier"]<3:
            ancestor=by_key.get((p["tier"]+1,tuple(p["key"][:len(HIERARCHY[p["tier"]+1])])))
            need(ancestor is not None and all(ancestor["support"][n]>=p["support"][n]for n in("windows","sessions","components")),"reference_parent_support_invalid")
        for name,s in p["stats"].items():
            if s is None or s["scale_source"]!="parent":continue
            ancestors=[v for v in sorted(artifact["profiles"],key=lambda x:x["tier"])if v["tier"]>p["tier"]and v["eligible"]and v["stats"][name]is not None
                and tuple(p["key"][:len(HIERARCHY[v["tier"]])])==tuple(v["key"])]
            need(ancestors and s["scale"]==max(ancestors[0]["stats"][name]["scale"],s["floor"]),"reference_parent_scale_invalid")
    return TrainNormalReferenceV4(artifact,_authority=_TOKEN)
