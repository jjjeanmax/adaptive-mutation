"""Observed API history and public SID rotation, bound to genuine source proof.

LDAP/session facts in a source row can link an anonymous SID to the new SID.
Principal or IP equality never creates an edge. No past observation becomes
authenticated retrospectively, and the edge says nothing about benign intent
or physical-agent identity. Only actually admitted, observed facts may enter
the prefix used by a decision window.
"""
from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path
import re
import sys

HERE=Path(__file__).resolve().parent
V3=HERE.parent/"corporate-services-v3"
if str(V3) not in sys.path:sys.path.insert(0,str(V3))
import api_capture_admission_v3 as api
import request_response_correlation_v3 as wire
from causal_windows_v3 import CausalWindowV3

_TOKEN=object()
_MODULE_SHA=hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
NAMES=("api_parent_session_evidence_available", "api_parent_observed_request_count",
       "api_parent_auth_failure_count", "api_recent_observed_request_count",
       "api_recent_auth_failure_count", "api_recent_404_object_diversity")


class HistoryError(ValueError):pass
def need(value,reason):
    if not value:raise HistoryError(reason)
def canonical(value):return wire.canonical(value)
def sha(value):return hashlib.sha256(canonical(value)).hexdigest()
def number(value):
    need(type(value) in(int,float) and math.isfinite(value) and value>=0,"finite_history_clock_required")
    return float(value)
def namespace(row):
    return (row["run_id"],row["reference_clock_id"],row["run_origin_epoch"],
        *(row["source_epoch"][k] for k in("asset_id","boot_id","producer_id")),row["target_scope_id"])


class APIHistoryContextV4:
    __slots__=("_raw","_token")
    def __init__(self,value,*,_authority=None):
        need(_authority is _TOKEN,"history_context_factory_required")
        object.__setattr__(self,"_raw",canonical(value));object.__setattr__(self,"_token",_TOKEN)
    def __setattr__(self,name,value):raise AttributeError("API history context is immutable")
    def record(self):
        need(self._token is _TOKEN and hashlib.sha256(Path(__file__).read_bytes()).hexdigest()==_MODULE_SHA,
             "history_context_or_implementation_changed")
        return json.loads(self._raw)


class ObservedAPIHistoryV4:
    """Bounded positive prefix; not complete traffic or a benign-role oracle."""
    def __init__(self,*,horizon_seconds=60.,max_events=100000):
        self.horizon=number(horizon_seconds)
        need(self.horizon>0 and type(max_events)is int and max_events>0,"bounded_history_policy_required")
        self.max_events=max_events;self._events={};self._watermarks={};self._halted=False

    def ingest(self,batch,journal_raw,admissions,*,pipeline_observed_epoch):
        need(not self._halted,"API_history_halted")
        try:
            need(type(batch)is api.VerifiedAPIBatchV3,"genuine_full_API_batch_required")
            value=batch.authorized_record();observed=number(pipeline_observed_epoch)
            need(isinstance(journal_raw,bytes)and len(journal_raw)<=32*1024*1024 and
                 (not journal_raw or journal_raw.endswith(b'\n')),"complete_bounded_original_journal_required")
            lines=journal_raw.splitlines();prefix=value["prefix_record_hashes"]
            need(len(lines)==len(prefix)==value["all_record_count"],"complete_source_prefix_required")
            by_envelope={}
            for index,(line,pin)in enumerate(zip(lines,prefix),1):
                need(hashlib.sha256(line).hexdigest()==pin,"typed_prefix_byte_mismatch")
                envelope=api.strict(line);row=envelope["api_record_v2"]
                need(envelope["producer_id"]==value["source_epoch"]["producer_id"] and
                     envelope["sequence"]==index and row["sequence"]==index and
                     envelope["record_sha256"]==hashlib.sha256(canonical(row)).hexdigest(),
                     "source_record_binding_mismatch")
                by_envelope[pin]=row
            source={event["fact"]["event_id"]:event for event in value["events"]}
            additions={}
            for admission in admissions:
                need(type(admission)is api.AdmittedAPIEventV3,"genuine_API_admission_required")
                a=admission.authorized_record();event=source.get(a["event_id"])
                need(event is not None and a["source_epoch"]==value["source_epoch"] and
                     all(a[k]==value[k]for k in("run_id","reference_clock_id","run_origin_epoch")),
                     "admission_source_namespace_mismatch")
                need(a["payload"]["api_source_proof"]["envelope_sha256"]==event["envelope_sha256"] and
                     a["proof_complete_epoch"]==event["proof_complete_epoch"] and
                     a["proof_complete_epoch"]<=a["admitted_at_epoch"]<=observed,
                     "history_cannot_use_future_or_retimed_admission")
                row=by_envelope[event["envelope_sha256"]]
                need(hashlib.sha256(canonical(row)).hexdigest()==event["record_sha256"] and
                     wire.claim_for_record(row,producer_enrollment_canonical_sha256=event["actual_claim"]["producer_enrollment_canonical_sha256"])==event["actual_claim"],
                     "actual_row_claim_mismatch")
                key=(namespace(a),a["event_id"])
                need(key not in self._events and key not in additions,"history_admission_replayed")
                ns=key[0];need(observed>=self._watermarks.get(ns,observed),"history_observation_clock_regression")
                before=row["session_before"];after=row["session_after"];authentication=row["authentication"]
                parent=None
                if authentication is not None and authentication["result"]=="success":
                    need(before is not None and after is not None and before["session_id"]!=after["session_id"],
                         "successful_authentication_requires_actual_SID_rotation")
                    need(after["session_id"]==a["server_session_id"],"actual_child_SID_mismatch")
                    parent=before["session_id"]
                additions[key]={"namespace":ns,"event_id":a["event_id"],"sid":a["server_session_id"],
                    "parent_sid":parent,"sequence":event["source_sequence"],
                    "occurred_epoch":a["occurred_epoch"],"pipeline_observed_epoch":observed,
                    "authentication":None if authentication is None else authentication["result"],
                    "route":event["fact"]["route"],"status":event["fact"]["status"]}
            need(len(self._events)+len(additions)<=self.max_events,"API_history_capacity_exceeded")
            self._events.update(additions)
            for item in additions.values():self._watermarks[item["namespace"]]=observed
        except Exception:
            self._halted=True
            raise

    def context_for(self,window):
        need(not self._halted,"API_history_halted")
        need(type(window)is CausalWindowV3,"genuine_causal_window_required")
        w=window.as_record();need(w["source_family"]=="api","API_history_requires_API_window")
        ns=(w["run_id"],w["reference_clock_id"],w["run_origin_epoch"],
            *(w["session_source_epoch"][k]for k in("asset_id","boot_id","producer_id")),w["target_scope_id"])
        decision=w["scheduled_decision_epoch"]
        available=[v for v in self._events.values()if v["namespace"]==ns and v["pipeline_observed_epoch"]<decision]
        need({v["admission"]["event_id"]for v in w["activity"]}<=
             {v["event_id"]for v in available},"history_missing_current_window_admissions")
        sid=w["server_session_id"];limits={sid:math.inf};parents=[];cursor=sid
        for _ in range(64):
            edges=[v for v in available if v["sid"]==cursor and v["parent_sid"]is not None and v["sequence"]<limits[cursor]]
            if not edges:break
            need(len({(v["parent_sid"],v["sequence"])for v in edges})==1,"ambiguous_server_session_lineage")
            edge=edges[0];parent=edge["parent_sid"]
            need(parent not in limits,"cyclic_server_session_lineage")
            limits[parent]=edge["sequence"];parents.append(parent);cursor=parent
        else:raise HistoryError("server_session_lineage_depth_exceeded")
        recent=[v for v in available if v["sid"]in limits and v["sequence"]<limits[v["sid"]]and
                v["occurred_epoch"]>decision-self.horizon]
        inherited=[v for v in recent if v["sid"]!=sid]
        objects=set()
        for event in recent:
            if event["status"]==404:
                match=re.fullmatch(r"/api/items/([1-9][0-9]{0,8})",event["route"])
                if match:objects.add(match.group(1))
        values=dict(zip(NAMES,(float(bool(parents)),float(len(inherited)),
            float(sum(v["authentication"]=="failure"for v in inherited)),float(len(recent)),
            float(sum(v["authentication"]=="failure"for v in recent)),float(len(objects)))))
        return APIHistoryContextV4({"kind":"observed_API_session_history_context_v4",
            "window_id":w["window_id"],"window_canonical_sha256":hashlib.sha256(json.dumps(w,
                sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()).hexdigest(),
            "numeric_features":values,"horizon_seconds":self.horizon,
            "observed_event_ids":sorted(v["event_id"]for v in recent),
            "past_authentication_relabelled":False,"physical_agent_or_benign_intent_proved":False,
            "counts_are_observed_positive_prefix_only":True},_authority=_TOKEN)
