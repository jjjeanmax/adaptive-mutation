"""Raw/static/elapsed controls sharing the exact V4 fitted classifier.

The reviewed r08b numerical endpoint optimizer is reused with its unchanged
support limits. Input anchors here are original scheduled V3 decisions, not
renamed raw receipts, and this distinction is retained in the V4 wrapper.
No calibration feedback, oracle reset, private campaign or phase enters scoring.
"""
from __future__ import annotations

from collections import defaultdict
import copy
import hashlib
import math
from pathlib import Path
import sys

import numpy as np

LAB=Path(__file__).resolve().parents[2]
if str(LAB)not in sys.path:sys.path.insert(0,str(LAB))
import enterprise_runtime_r08b as numerical
import label_memory_r08a as kernels
import entity_estimator_v4 as estimator
import train_normal_reference_v4 as reference

MODULE_SHA=hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
VARIANTS=("raw","static_prior","elapsed_memory")


def need(v,r):estimator.need(v,r)
def sha(v):return reference.sha(v)


def streams(observations,annotations):
    rows=reference._joined(observations,annotations)
    grouped=defaultdict(list)
    for row in rows:grouped[estimator.observation_key(row)].append(row)
    result=[]
    for key,values in sorted(grouped.items()):
        values.sort(key=lambda row:row["timing"]["scheduled_decision_epoch"])
        component={row["component_id"]for row in values}
        need(len(component)==1,"one_actual_component_per_public_memory_stream_required")
        # Include unknown labels as breaks; never bridge them using an oracle
        # phase boundary that the eventual runtime cannot observe.
        samples=[{"original_receipt_s":row["timing"]["scheduled_decision_epoch"],
            "state_label":row["label"],"discontinuity":False}for row in values]
        need(all(b["original_receipt_s"]>a["original_receipt_s"]for a,b in zip(samples,samples[1:])),
             "same_entity_equal_decision_anchors_require_upstream_coalescing")
        binding=next(iter(component));ident=values[0]["identity"]
        result.append({"stream_id":key,"entity_id":sha([ident["public_entity_id"],ident["server_session_id"],ident["session_source_epoch"]]),
            "scope_id":ident["target_scope_id"],"episode_id":sha([ident["run_id"],ident["run_origin_epoch"]]),
            "clock_id":ident["reference_clock_id"],
            "dependence_groups":{kind:[binding]for kind in("capture","session","identity","campaign")},"samples":samples})
    return result


def fit(model,observations,annotations,*,partition,expected_train_digest,provenance):
    need(partition=="train","memory_fit_requires_TRAIN")
    need(type(model)is estimator.EntityEstimatorV4,"typed_V4_classifier_required")
    artifact=model.artifact()
    need(reference.training_digest(observations,annotations)==expected_train_digest==artifact["TRAIN_inventory_sha256"],
         "same_classifier_and_memory_TRAIN_inventory_required")
    numeric=numerical.fit_memory(streams(observations,annotations),classifier_pin=model.sha256,
        reference_prior=artifact["effective_classifier_reference_prior"],provenance=provenance,
        software_fixture=artifact["software_fixture"])
    return {"schema_version":4,"kind":"scheduled_public_entity_score_memory_v4",
        "module_sha256":MODULE_SHA,"classifier_sha256":model.sha256,
        "TRAIN_inventory_sha256":expected_train_digest,"TRAIN_partition_tokens_sha256":sha(artifact["TRAIN_partition_tokens"]),
        "anchor_semantics":"original_scheduled_decision_epoch_not_raw_or_proof_receipt",
        "numeric_endpoint_candidate":numeric,"software_fixture":artifact["software_fixture"],
        "native_source_or_oracle_attested":False,"TEST_payload_or_labels_used":False}


def variant_sha256(model,memory,variant):
    need(type(model)is estimator.EntityEstimatorV4 and variant in VARIANTS,"typed_model_and_control_required")
    if variant!="raw":
        need(memory["kind"]=="scheduled_public_entity_score_memory_v4"and memory["module_sha256"]==MODULE_SHA and
             memory["classifier_sha256"]==model.sha256,"memory_bound_to_exact_classifier_required")
        numerical._validate_memory(memory["numeric_endpoint_candidate"],model.sha256,model.artifact()["software_fixture"])
    return sha({"primary_classifier_sha256":model.sha256,"control":variant,
        "memory_sha256":None if variant=="raw"else sha(memory),"module_sha256":MODULE_SHA})


def score(model,memory,observations,*,public_contexts,variant,allow_software_fixture=False):
    """No labels/groups accepted. Temporal state is local to this replay call."""
    pin=variant_sha256(model,memory,variant)
    obs,contexts=list(observations),list(public_contexts)
    need(len(obs)==len(contexts),"paired_public_context_required")
    rows=[model.score(o,public_context=c,allow_software_fixture=allow_software_fixture)for o,c in zip(obs,contexts)]
    numeric=None if variant=="raw"else memory["numeric_endpoint_candidate"]
    previous={};seen=set();result=[]
    for original in rows:
        row=copy.deepcopy(original);raw=row["final_uncalibrated_distribution"]
        row.update(classifier_model_sha256=model.sha256,model_sha256=pin,
            raw_classifier_distribution=raw,temporal_control=variant,
            temporal_diagnostics={"calibrated_feedback":False,"oracle_boundaries_used":False})
        key=row["entity_key"];instant=row["timing"]["scheduled_decision_epoch"]
        need((key,instant)not in seen,"duplicate_public_entity_decision_window")
        seen.add((key,instant))
        if variant=="raw":result.append(row);continue
        if raw is None or not row["applicable"]:
            previous.pop(key,None)
            row["final_uncalibrated_distribution"]=None
            row["temporal_diagnostics"]["status"]="source_or_OOD_refusal_resets_memory"
            result.append(row);continue
        pi=np.asarray(numeric["pi"]);prior=pi
        if variant=="elapsed_memory":
            if numeric["status"]!="fitted_label_memory_candidate":
                row["final_uncalibrated_distribution"]=None;row["candidate_state"]=None;row["applicable"]=False
                row["reasons"]=sorted(set(row["reasons"]+["memory_TRAIN_support_or_identifiability_unavailable"]))
                row["temporal_diagnostics"]["status"]=numeric["status"]
                result.append(row);continue
            old=previous.get(key);elapsed=None if old is None else instant-old["time"]
            need(elapsed is None or elapsed>0,"public_entity_memory_decision_clock_must_advance")
            reset=old is None or elapsed>numeric["memory_policy"]["max_pair_gap_s"]
            if not reset:prior=np.asarray(old["mass"])@kernels.kernel(pi,numeric["lambda_per_s"],elapsed)
            row["temporal_diagnostics"].update(elapsed_s=elapsed,reset_to_TRAIN_pi=reset)
        fused=kernels.fuse_scores(raw,prior.tolist(),numeric["classifier_reference_prior"],score_stage="raw_classifier")
        row["final_uncalibrated_distribution"]=fused;row["candidate_state"]=int(np.argmax(fused))
        family=row["identity"]["source_family"]
        minimum=1 if model.artifact()["software_fixture"]else 5
        if model.artifact()["family_state_support"][family][str(row["candidate_state"])]<minimum:
            row["applicable"]=False
            row["reasons"]=sorted(set(row["reasons"]+["temporal_candidate_source_family_TRAIN_support_unavailable"]))
            previous.pop(key,None)
        row["temporal_diagnostics"].update(status=variant,predicted_prior=prior.tolist())
        if row["applicable"]:previous[key]={"time":instant,"mass":fused}
        result.append(row)
    return {"kind":"FINAL_public_entity_control_scores_v4","variant":variant,
        "score_source_sha256":pin,"rows":result,"labels_or_private_components_used":False,
        "live_inference_latency_measured":False}
