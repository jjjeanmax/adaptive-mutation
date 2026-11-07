"""Receipt-causal observed effect support, separate from learned state scores.

Positive source facts establish operations and a transport/session chain. They
do not establish malicious intent, physical agent identity or controlled benign
truth. In particular an approved inventory and a compromised inventory can
have exactly the same support. No absence of events supplies q0.
"""
from __future__ import annotations

import copy
import hashlib
from pathlib import Path

import causal_features_v4 as features
from causal_windows_v3 import CausalWindowV3

MODULE_SHA=hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


class EffectError(ValueError):pass


def need(value,reason):
    if not value:raise EffectError(reason)


def session_identity(window):
    return features.sha([window["source_family"],window["session_source_epoch"],window["server_session_id"]])


class SourceEffectHistoryV4:
    def __init__(self,*,horizon_s=3600.,max_events=100000):
        need(horizon_s==3600. and type(max_events)is int and max_events==100000,"frozen_bounded_effect_history_required")
        self._facts={};self._seen=set();self._last=None;self._horizon=horizon_s;self._maximum=max_events

    def observe_decision_batch(self,windows):
        """All contemporaneous windows enter before any window is assessed.

        This removes lexical host/window-order effects without adding facts
        received after the scheduled decision. Each input is a genuine sealed
        causal window created from protected source admissions.
        """
        need(hashlib.sha256(Path(__file__).read_bytes()).hexdigest()==MODULE_SHA and features.dependencies_unchanged(),
             "frozen_effect_implementation_required")
        windows=list(windows)
        need(windows and all(type(w)is CausalWindowV3 for w in windows),"genuine_causal_window_batch_required")
        records=[w.as_record()for w in windows]
        decisions={r["scheduled_decision_epoch"]for r in records}
        need(len(decisions)==1,"one_original_scheduled_decision_per_batch_required")
        decision=next(iter(decisions))
        need(self._last is None or decision>self._last,"effect_decision_clock_must_advance")
        pending={}
        for window in records:
            for envelope in window["activity"]:
                features.original._source_observation(envelope,window)
                admission=envelope["admission"];family=window["source_family"]
                payload=admission["payload"]
                fact=payload["api_fact"if family=="api"else"native_fact"]
                key=features.sha([family,window["session_source_epoch"],admission["event_id"]])
                row={"family":family,"fact":copy.deepcopy(fact),"session_key":session_identity(window),
                    "source_epoch":copy.deepcopy(window["session_source_epoch"]),
                    "known_epoch":envelope["pipeline_observed_epoch"],"proof_complete_epoch":admission["proof_complete_epoch"],
                    "occurred_epoch":admission["occurred_epoch"],"reference_clock_id":window["reference_clock_id"],
                    "run_id":window["run_id"],"scope":window["target_scope_id"]}
                need(key not in self._seen and key not in pending,"original_effect_observation_replayed")
                pending[key]=row
        retained={k:v for k,v in self._facts.items()if v["occurred_epoch"]>decision-self._horizon}
        need(len(self._seen)+len(pending)<=self._maximum,"effect_history_capacity_exceeded")
        retained.update(pending);self._facts=retained;self._seen.update(pending);self._last=decision

    def assess(self,window):
        need(type(window)is CausalWindowV3,"genuine_causal_window_required")
        value=window.as_record();decision=value["scheduled_decision_epoch"]
        need(decision==self._last,"effect_assessment_requires_ingested_contemporaneous_batch")
        current=session_identity(value)
        facts=[r for r in self._facts.values()if r["known_epoch"]<decision and
            r["occurred_epoch"]>decision-self._horizon and r["reference_clock_id"]==value["reference_clock_id"] and
            r["run_id"]==value["run_id"]]
        own=[r for r in facts if r["session_key"]==current and r["scope"]==value["target_scope_id"]]
        support=[False]*6;effects=[]
        if own:
            support[0]=True  # Capability to score q0, not proof of benign intent.
            if value["source_family"]=="api":support[1]=support[2]=True
            else:support[3]=any(r["fact"]["operation"]=="discovery_action"and r["fact"]["result"]=="success"for r in own)
        child_opens=[r for r in facts if r["family"]=="native_delegated"and r["fact"]["operation"]=="remote_session_open"and
            r["fact"]["result"]=="success"and r["fact"]["asset_id"]=="INTERNAL"]
        chains=[]
        for child in child_opens:
            cf=child["fact"]
            need(type(cf.get("connection_id"))is str and cf["connection_id"] and
                 type(cf.get("process_ref"))is str and cf["process_ref"],"actual_child_connection_and_process_binding_required")
            parents=[r for r in facts if r["family"]=="native_delegated"and r["fact"]["operation"]=="remote_connection"and
                r["fact"]["result"]=="success"and r["fact"]["asset_id"]=="DMZ"and
                r["fact"].get("source_asset_id")==cf.get("source_asset_id")=="DMZ"and
                r["fact"].get("target_asset_id")==cf.get("target_asset_id")=="INTERNAL"and
                r["fact"].get("connection_id")==cf.get("connection_id")and
                r["fact"].get("auth_session_id")==cf["session_id"]and
                r["fact"].get("auth_session_id")==cf.get("auth_session_id")]
            need(len(parents)<=1,"ambiguous_observed_parent_child_effect_chain")
            if parents and (parents[0]["session_key"]==current or child["session_key"]==current):
                chains.append((parents[0],child))
        linked_reads={};linked_inventory={}
        if chains:
            support[4]=True
            effects.append({"effect":"verified_observed_DMZ_to_INTERNAL_session_chain","physical_agent_attributed":False})
            for _,child in chains:
                child_rows=[r for r in facts if r["session_key"]==child["session_key"]and r["family"]=="native_delegated"and
                    r["fact"]["result"]=="success"and r["fact"].get("process_ref")==child["fact"].get("process_ref")and
                    r["source_epoch"]==child["source_epoch"]and r["occurred_epoch"]>=child["occurred_epoch"]]
                reads=[r for r in child_rows if r["fact"]["operation"]=="collection_action"]
                linked_reads.update({r["fact"]["event_id"]:r for r in reads})
                linked_inventory.update({r["fact"]["event_id"]:r for r in child_rows if r["fact"]["operation"]=="discovery_action"})
                if reads:
                    support[5]=True
                    effects.append({"effect":"verified_local_collection_in_same_child_session",
                        "count":len(reads),"remote_delivery_or_exfiltration_proved":False})
        numeric={name:None for name in features.NATIVE_EFFECT_NAMES}
        if value["source_family"]in("native","native_delegated"):
            numeric.update(native_observed_parent_connection_count=float(sum(r["fact"]["operation"]=="remote_connection"and
                    r["fact"]["result"]=="success"for r in own)),
                native_observed_child_open_count=float(sum(r["session_key"]==current for r in child_opens)),
                native_observed_linked_child_chain_count=float(len(chains)),
                native_observed_inventory_after_child_open_count=float(len(linked_inventory)),
                native_observed_collection_after_child_open_count=float(len(linked_reads)))
        return {"kind":"observed_source_effect_support_v4","source_window_id":value["window_id"],
            "source_window_canonical_sha256":features.sha(value),"session_key":current,
            "scheduled_decision_epoch":decision,"supported_states":support,"observed_effects":effects,
            "numeric_features":numeric,"numeric_scope":"counts_in_admitted_positive_prefix_not_whole_behavior",
            "benign_or_malicious_intent_proved":False,"physical_agent_attribution":"unresolved",
            "GT_or_private_role_used":False,"absence_as_q0":False,"module_sha256":MODULE_SHA}

    def candidate_mask(self,windows,scores):
        windows,scores=list(windows),list(scores)
        need(len(windows)==len(scores),"paired_source_windows_and_scores_required")
        result=[]
        for window,score in zip(windows,scores):
            value=window.as_record();assessment=self.assess(window)
            need(score["session_key"]==assessment["session_key"]and
                score["source_window_id"]==value["window_id"]and
                score["source_window_canonical_sha256"]==features.sha(value)and
                score["identity"]=={k:value[k]for k in score["identity"]},"source_effect_candidate_entity_mismatch")
            candidate=score["candidate_state"]
            result.append(candidate is not None and assessment["supported_states"][candidate])
        return result
