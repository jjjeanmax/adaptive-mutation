"""Compose genuine V3 causal replay with V4 features, controls and decisions.

This is source-causal retrospective evaluation. Original acquisition clocks
are preserved; host processing time is not relabelled as live decision latency.
The source replay and API batch capabilities must be supplied by their actual
verifiers. Report JSON is never admitted back as a protected source object.
"""
from __future__ import annotations

from collections import defaultdict
import copy
import hashlib
import os
from pathlib import Path
import sys

V3=Path(__file__).resolve().parent.parent/"corporate-services-v3"
if str(V3)not in sys.path:sys.path.insert(0,str(V3))

import api_capture_admission_v3 as api
from development_replay_v3 import DevelopmentReplayV3
import api_session_history_v4 as history_tools
import causal_features_v4 as features
import train_normal_reference_v4 as reference
import source_effects_v4 as effects
import entity_memory_v4 as memory_tools
import entity_decision_v4 as decisions

MODULE_SHA=hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
_TOKEN=object()


def need(v,r):reference.need(v,r)
def sha(v):return reference.sha(v)


def _namespace(row):
    return sha([row["run_id"],row["reference_clock_id"],row["run_origin_epoch"],row["source_epoch"]])


def observed_activity(values):
    """Useful observations survive an unknown attack state/intent attribution."""
    columns=(("HTTP_requests","http_request_count"),("HTTP_object_diversity","observed_object_diversity"),
        ("failed_LDAP_attempts_current","api_auth_failure_count"),
        ("failed_LDAP_attempts_observed_prefix","api_recent_auth_failure_count"),
        ("failed_LDAP_attempts_verified_parent_SID","api_parent_auth_failure_count"),
        ("native_inventory","native_discovery_action_count"),
        ("observed_linked_child_sessions","native_observed_linked_child_chain_count"),
        ("local_collection_in_linked_child","native_observed_collection_after_child_open_count"))
    return [{"observation":label,"value":values[name],"positive_prefix_only":True,
        "malicious_intent_asserted":False}for label,name in columns if values.get(name)is not None and values[name]>0]


class ProjectedEntityReplayV4:
    __slots__=("_raw","_observations","_windows","_effects","_authority")
    def __init__(self,record,observations,windows,assessments,*,_authority=None):
        need(_authority is _TOKEN,"protected_entity_projection_factory_required")
        for name,value in(("_raw",reference.canonical(record)),("_observations",tuple(observations)),
            ("_windows",tuple(windows)),("_effects",tuple(reference.canonical(v)for v in assessments)),("_authority",_TOKEN)):
            object.__setattr__(self,name,value)
    def __setattr__(self,name,value):raise AttributeError("sealed entity projection is immutable")
    def record(self):
        need(self._authority is _TOKEN and hashlib.sha256(Path(__file__).read_bytes()).hexdigest()==MODULE_SHA,
             "entity_projection_or_implementation_changed")
        return __import__("json").loads(self._raw)
    def observations(self):self.record();return self._observations
    def windows(self):self.record();return self._windows
    def effects(self):self.record();return tuple(__import__("json").loads(v)for v in self._effects)


def project(replay,*,API_full_source_pairs=()):
    """Project only facts present in the original logical ingress windows.

    A full original API prefix may locate a previously admitted row/SID edge.
    Its genuine batch must match that earlier admission's proof time and row
    hash exactly. Only those admissions enter history; later rows, SIDs and
    outcomes in the prefix cannot contribute to an earlier window.
    """
    need(type(replay)is DevelopmentReplayV3,"genuine_source_replay_required")
    parent=replay.authorized_record();source_pairs={}
    for batch,journal_raw in API_full_source_pairs:
        need(type(batch)is api.VerifiedAPIBatchV3 and type(journal_raw)is bytes,"genuine_API_batch_and_original_journal_required")
        value=batch.authorized_record();key=_namespace(value)
        need(key not in source_pairs,"one_full_API_batch_per_original_source_epoch_required")
        source_pairs[key]=(batch,journal_raw)
    admitted={}
    for admission in replay.admissions():
        if type(admission)is api.AdmittedAPIEventV3:
            row=admission.authorized_record();key=(_namespace(row),row["event_id"])
            need(key not in admitted,"API_admission_identity_repeated")
            admitted[key]=admission
    history=history_tools.ObservedAPIHistoryV4()
    support=effects.SourceEffectHistoryV4()
    projector=features.CausalFeatureProjectorV4(api_history=history,native_effect_history=support)
    batches=defaultdict(list)
    for window in replay.windows():batches[window.as_record()["scheduled_decision_epoch"]].append(window)
    observations=[];windows=[];assessments=[]
    for decision,current in sorted(batches.items()):
        ingress=defaultdict(list)
        for window in current:
            row=window.as_record()
            if row["source_family"]!="api":continue
            for envelope in row["activity"]:
                saved=envelope["admission"];namespace=_namespace(saved)
                admission=admitted.get((namespace,saved["event_id"]))
                need(admission is not None and admission.authorized_record()==saved,"original_typed_API_window_admission_required")
                ingress[(envelope["pipeline_observed_epoch"],namespace)].append(admission)
        for (observed,namespace),originals in sorted(ingress.items()):
            need(namespace in source_pairs,"full_original_API_source_for_SID_history_required")
            batch,journal=source_pairs[namespace]
            history.ingest(batch,journal,originals,pipeline_observed_epoch=observed)
        support.observe_decision_batch(current)
        for window in sorted(current,key=lambda w:w.as_record()["window_id"]):
            proposal=projector.project(window)
            if proposal is None:continue
            observations.append(reference.observation_from_pair(proposal,window))
            windows.append(window)
            assessment=support.assess(window)
            assessment["observable_activity"]=observed_activity(proposal.authorized_record()["numeric_features"])
            assessments.append(assessment)
    return ProjectedEntityReplayV4({"schema_version":4,"kind":"source_causal_entity_replay_projection_v4",
        "module_sha256":MODULE_SHA,"parent_logical_result_sha256":parent["logical_result_sha256"],
        "observation_feature_ids":[o.record()["feature_id"]for o in observations],
        "genuine_source_observations":len(observations),"registered_tick_accounting":copy.deepcopy(parent["logical_result"]["accounting"]),
        "features_schema":features.SCHEMA,"source_GТ_or_physical_identity_inferred":False,
        "private_oracle_loaded":False,"live_decision_latency_measured":False,
        "empty_or_pending_ticks_never_become_q0":True},observations,windows,assessments,_authority=_TOKEN)


def predict(projected,model,memory,*,public_contexts,variant,calibration,policy,allow_software_fixture=False):
    need(type(projected)is ProjectedEntityReplayV4,"genuine_V4_projection_required")
    contexts=list(public_contexts)
    scored=memory_tools.score(model,memory,projected.observations(),public_contexts=contexts,variant=variant,
        allow_software_fixture=allow_software_fixture)
    need(calibration["model_sha256"]==scored["score_source_sha256"],"calibration_of_exact_FINAL_control_required")
    masks=[];assessments=projected.effects()
    for row,assessment in zip(scored["rows"],assessments):
        candidate=row["candidate_state"]
        masks.append(candidate is not None and assessment["supported_states"][candidate])
    output=decisions.decide(scored["rows"],calibration=calibration,policy=policy,effect_support_mask=masks,
        allow_software_fixture=allow_software_fixture)
    last={};unknown_since=set()
    for result,row,assessment in zip(output,scored["rows"],assessments):
        result.update(original_scheduled_decision_epoch=row["timing"]["scheduled_decision_epoch"],
            observed_effects=assessment["observed_effects"],source_evidence_support=assessment["supported_states"],
            observable_activity=assessment["observable_activity"],
            evidence_age_upper_s=row.get("latest_evidence_age_upper_s"),
            OOD={"distance":row.get("ood_distance"),"threshold":row.get("ood_threshold"),
                "flag":"ood_TRAIN_neighbour_distance"in row["reasons"]},
            observation_scope="positive_source_prefix_whole_behavior_completeness_unobserved",
            temporal_diagnostics=row.get("temporal_diagnostics"),transition=None)
        key=row["entity_key"];time=result["original_scheduled_decision_epoch"]
        if result["accepted"]:
            if key in last and last[key]["state"]!=result["state"]:
                result["transition"]={"from":last[key]["state"],"to":result["state"],
                    "observation_bracket":[last[key]["time"],time],"intermediate_states_unobserved":key in unknown_since,
                    "physical_attack_transition_proved":False}
            last[key]={"state":result["state"],"time":time};unknown_since.discard(key)
        else:unknown_since.add(key)
    return {"schema_version":4,"kind":"frozen_entity_state_and_effect_predictions_v4","variant":variant,
        "score_source_sha256":scored["score_source_sha256"],"projection":projected.record(),"predictions":output,
        "source_review_not_equivalent_to_attack_accuracy":True,"TEST_labels_opened":False,
        "live_inference_latency_measured":False,"automatic_defensive_mutation_authorized":False}


def persist_predictions_once(path,all_variant_predictions):
    """Seal every TEST variant before a caller opens the independent labels."""
    raw=reference.canonical(all_variant_predictions)+b"\n"
    need(len(raw)<=128*1024*1024,"bounded_prediction_inventory_required")
    target=Path(path)
    with target.open("xb")as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
    return {"bytes":len(raw),"raw_sha256":hashlib.sha256(raw).hexdigest(),"overwritten":False,
        "TEST_labels_or_oracle_read":False}
