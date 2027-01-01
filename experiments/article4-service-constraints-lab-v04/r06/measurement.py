"""r04 raw measurement, adapted explicitly from the frozen r02 runner.

HTTP calls, cache, deadlines, load, service work, readiness, and permitted probe
are unchanged.  Added: explicit current/context inputs, controller decision,
post-observation historical-mask events, and retired-r02 diagnostics.  No target
argument is accepted; only the fixed loopback fixture can be requested.
"""
from __future__ import annotations

import concurrent.futures as cf
from datetime import datetime, timezone
import hashlib
import http.client
import json
import math
from pathlib import Path
import threading
import time

from controller import (choose_action, update_mask, checked_mask, empty_mask,
                        observed_forecast_context)
from service import FIXTURE

HERE=Path(__file__).resolve().parent
HOSTS={"127.0.0.1","127.0.0.2","127.0.0.3"}


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def utc():
    return datetime.now(timezone.utc).isoformat()


def wait_until(target_ns):
    while True:
        left=(target_ns-time.monotonic_ns())/1e9
        if left <= 0:
            return
        time.sleep(min(left, .02))


def request(endpoint, path, *, role, request_id, descriptor=None, deadline_ns=None):
    host, port=endpoint
    if host not in HOSTS or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("only this experiment's fixed loopback endpoints are accepted")
    start=time.monotonic_ns()
    row={"request_id":request_id,"role":role,"endpoint":[host,port],"path":path,
         "descriptor":descriptor,"start_ns":start,"status":None,"body":None,"error":None}
    if deadline_ns is None:
        deadline_ns=start+500_000_000
    row["deadline_ns"]=deadline_ns
    conn=None
    try:
        remaining=(deadline_ns-time.monotonic_ns())/1e9
        if remaining <= 0:
            raise TimeoutError("operation deadline before request")
        conn=http.client.HTTPConnection(host,port,timeout=remaining)
        headers={"X-Client-Role":role,"X-Request-ID":request_id,"Connection":"close"}
        if descriptor is not None:
            headers["X-Descriptor"]=descriptor
        conn.request("GET",path,headers=headers)
        response=conn.getresponse()
        row["status"]=response.status
        row["body"]=json.loads(response.read(16384))
    except (OSError,ValueError,http.client.HTTPException) as exc:
        row["error"]=type(exc).__name__
    finally:
        if conn:
            conn.close()
    row["end_ns"]=time.monotonic_ns()
    row["within_deadline"]=row["end_ns"]<=deadline_ns
    return row


def directory(endpoint, role, request_id, deadline_ns=None):
    row=request(endpoint,"/directory",role=role,request_id=request_id,deadline_ns=deadline_ns)
    body=row["body"] or {}
    valid=(row["status"]==200 and row["within_deadline"]
           and body.get("host") in HOSTS and isinstance(body.get("port"),int)
           and isinstance(body.get("descriptor"),str))
    return (body if valid else None), row


def valid_document(row, episode_id, expected_generation=None):
    body=row.get("body") or {}
    return bool(row.get("within_deadline") and row.get("status")==200
                and body.get("payload")==FIXTURE and body.get("episode_id")==episode_id
                and (expected_generation is None or body.get("generation")==expected_generation))


class Cache:
    def __init__(self, initial, ttl_s):
        self.lock=threading.Lock()
        self.value=dict(initial)
        self.updated=time.monotonic_ns()
        self.ttl_ns=round(ttl_s*1e9)

    def get(self):
        with self.lock:
            if self.value is not None and time.monotonic_ns()-self.updated<self.ttl_ns:
                return dict(self.value)
        return None

    def set(self,value):
        with self.lock:
            self.value=dict(value) if value else None
            self.updated=time.monotonic_ns()


def operation(idx, scheduled_ns, cache, directory_endpoint, episode_id, timeout_s):
    start=time.monotonic_ns()
    deadline=scheduled_ns+round(timeout_s*1e9)
    rid=f"{episode_id}:L:{idx}"
    calls=[]
    meta=cache.get()
    if start >= deadline:
        return {"index":idx,"request_id":rid,"scheduled_ns":scheduled_ns,
                "start_ns":start,"deadline_ns":deadline,"end_ns":start,"success":False,"error":"scheduler_deadline",
                "status":None,"latency_ms":(start-scheduled_ns)/1e6,"calls":calls}
    if meta is None:
        meta, discovery=directory(directory_endpoint,"legitimate",rid+":directory",deadline)
        calls.append(discovery)
        if meta:
            cache.set(meta)
    if meta is not None:
        row=request((meta["host"],meta["port"]),"/document",role="legitimate",
                    request_id=rid,descriptor=meta["descriptor"],deadline_ns=deadline)
        calls.append(row)
        success=valid_document(row,episode_id)
    else:
        row={"end_ns":time.monotonic_ns(),"status":None,"error":"directory_unavailable"}
        success=False
    if not success:
        cache.set(None)  # next operation refreshes; this operation is not retried
    return {"index":idx,"request_id":rid,"scheduled_ns":scheduled_ns,"start_ns":start,
            "deadline_ns":deadline,"end_ns":row["end_ns"],"success":success,"status":row["status"],
            "error":row.get("error"),"latency_ms":(row["end_ns"]-scheduled_ns)/1e6,
            "calls":calls}


def launch(executor, indices, first_ns, rate, cache, d_endpoint, episode, timeout):
    futures=[]
    for offset,idx in enumerate(indices):
        planned=first_ns+round(offset/rate*1e9)
        wait_until(planned)
        futures.append(executor.submit(operation,idx,planned,cache,d_endpoint,episode,timeout))
    return futures


def check_readiness(d_endpoint, episode_id, generation, start_ns, plan):
    rows=[]
    consecutive=0
    deadline=start_ns+round(plan["readiness_timeout_s"]*1e9)
    while time.monotonic_ns()<deadline:
        index=len(rows)
        meta, discover=directory(d_endpoint,"readiness",f"{episode_id}:ready-dir:{index}",
                                min(deadline,time.monotonic_ns()+200_000_000))
        rows.append(discover)
        good=False
        if meta and meta["generation"]==generation and meta.get("ready"):
            row=request((meta["host"],meta["port"]),"/document",role="readiness",
                        request_id=f"{episode_id}:ready:{index}",descriptor=meta["descriptor"],
                        deadline_ns=min(deadline,time.monotonic_ns()+200_000_000))
            rows.append(row)
            good=valid_document(row,episode_id,generation)
        consecutive=consecutive+1 if good else 0
        if consecutive>=plan["readiness_successes"]:
            return {"ready_ns":time.monotonic_ns(),"calls":rows,"success":True}
        time.sleep(plan["readiness_interval_s"])
    return {"ready_ns":None,"calls":rows,"success":False}


def continuation_probe(mutation_future, readiness_future, old, d_endpoint, episode, dependency, plan):
    mutation=mutation_future.result()
    readiness=readiness_future.result() if readiness_future else None
    fresh, discover=directory(d_endpoint,"probe",episode+":probe:uncached-fields")
    if fresh is None:
        return {"error":"directory_unavailable", "calls":[discover]}
    host,port=(old["host"],old["port"]) if "E" in dependency else (fresh["host"],fresh["port"])
    desc=old["descriptor"] if "S" in dependency else fresh["descriptor"]
    first=request((host,port),"/document",role="probe",request_id=episode+":probe:old",descriptor=desc)
    wait_until(first["end_ns"]+round(plan["probe_refresh_delay_s"]*1e9))
    updated, reacquire=directory(d_endpoint,"probe",episode+":probe:refresh")
    second=None
    if updated:
        second=request((updated["host"],updated["port"]),"/document",role="probe",
                       request_id=episode+":probe:new",descriptor=updated["descriptor"])
    return {"dependency":dependency,"mutation":mutation,"readiness":readiness,
            "old":first,"new":second,"refresh":reacquire,"calls":[discover,first,reacquire,second],
            "old_success":valid_document(first,episode),
            "new_success":valid_document(second,episode) if second else False,
            "refresh_duration_ms":(reacquire["end_ns"]-reacquire["start_ns"])/1e6,
            "resume_from_first_ms":(second["end_ns"]-first["start_ns"])/1e6 if second else None}


def percentile95(rows):
    values=sorted(row["latency_ms"] for row in rows if row["success"])
    return values[math.ceil(.95*len(values))-1] if values else None


def episode(service, spec, plan, forecasts=None, *, current=None, qualified_context=None):
    """Measure one reset episode using explicit historical mask/context inputs.

    r02 request/cache/readiness/probe/metric definitions are preserved.  The
    controller is called only after the actual prefix ends and is sealed.
    Returned post-observation mask is applied by the runner to the NEXT window.
    """
    identifier=spec["id"]
    metadata=service.command("reset",request_iterations=plan["request_iterations"],
                             binding_iterations=plan["binding_iterations"])
    if not metadata["affinity_applied"] or len(metadata["affinity"])!=1:
        raise RuntimeError("this protocol requires a service process pinned to one CPU")
    planned_faults=plan["prefix_failure_order"][:spec["prefix_failure_target"]]
    info=service.command("begin",episode_id=identifier,prefix_operations=plan["prefix_operations"],
                         prefix_failure_indices=planned_faults)
    endpoint=tuple(info["directory"])
    initial, bootstrap=directory(endpoint,"probe",identifier+":probe:initial-directory")
    if initial is None or initial["generation"]!=0 or not initial["ready"]:
        raise RuntimeError("initial directory response did not establish the prescribed state")
    cache=Cache(initial,plan["cache_ttl_s"])
    rate=plan["loads"][spec["load"]]
    n,prefix_n=plan["operations"],plan["prefix_operations"]
    start_ns=time.monotonic_ns()+20_000_000
    with cf.ThreadPoolExecutor(max_workers=plan["workers"]) as clients, cf.ThreadPoolExecutor(max_workers=3) as control:
        prefix_f=launch(clients,range(prefix_n),start_ns,rate,cache,endpoint,identifier,plan["operation_timeout_s"])
        prefix=[f.result() for f in prefix_f]
        prefix_evidence=service.command("seal_prefix")
        spent=sum(not row["success"] for row in prefix)
        cache_at_decision=cache.get()
        base_limits=plan["limits"][spec.get("limits","loose")]
        bounds=[base_limits[0]-spent,*base_limits[1:]]
        U=forecasts["by_load"][spec["load"]] if forecasts else None
        expected_context=qualified_context or plan["forecast_context"]
        observed_context=observed_forecast_context(plan,spec,metadata,initial,prefix_evidence,spent)
        V_before=checked_mask(current if current is not None else empty_mask())
        mask_before_ns=time.monotonic_ns()
        decision_start=time.monotonic_ns()
        choice=choose_action(U,bounds,spec["family"],plan["scales"],
                              policy=spec["policy"],historical_mask=V_before,
                              expected_context=expected_context,observed_context=observed_context,
                              fixed_action=spec.get("action","a0"))
        decision=choice["decision"]
        action=decision["action"]
        decision_ns=time.monotonic_ns()
        # The experimental disturbance is supplied only after the choice has
        # returned.  It is never an argument to choose_action or select_action.
        mutation_future=control.submit(service.command,"mutate",action=action,
                                       test_delay_s=spec["prescribed_delay_s"],
                                       test_delay_target=spec["target_action"])
        readiness_future=(control.submit(check_readiness,endpoint,identifier,1,decision_ns,plan)
                          if action!="a0" else None)
        probe_future=control.submit(continuation_probe,mutation_future,readiness_future,initial,
                                    endpoint,identifier,spec["dependency"],plan)
        post_start=decision_ns+5_000_000
        post_f=launch(clients,range(prefix_n,n),post_start,rate,cache,endpoint,identifier,plan["operation_timeout_s"])
        post=[f.result() for f in post_f]
        mutation=mutation_future.result()
        readiness=readiness_future.result() if readiness_future else {"success":True,"ready_ns":None,"calls":[]}
        probe=probe_future.result()
        window_end=post_start+round((n-prefix_n-1)/rate*1e9)+round(plan["operation_timeout_s"]*1e9)
        wait_until(window_end)
    snapshot=service.command("snapshot")
    rows=prefix+post
    samples=[r for r in snapshot["cpu_samples"] if r["start_ns"]>=start_ns and r["monotonic_ns"]<=window_end]
    peak=max((r["bounded_pct"] for r in samples),default=None)
    raw_peak=max((r["raw_pct"] for r in samples),default=None)
    recovery=(0.0 if action=="a0" else (readiness["ready_ns"]-mutation["mutation_start_ns"])/1e9 if readiness["success"] else None)
    X=[sum(not row["success"] for row in post),percentile95(rows),peak,recovery]
    upper=U[action] if U else None
    violations=[value is None or value>bound for value,bound in zip(X,bounds)]
    exceed=[value is None or value>bound for value,bound in zip(X,upper)] if upper else None
    events=snapshot["events"]
    sent={e["request_id"]:e for e in events if e["event"]=="response_sent" and e.get("fixture_issued")}
    mismatches=[r["request_id"] for r in rows if r["success"] and r["request_id"] not in sent]
    if "old" in probe:
        probe["old_server_confirmed"]=probe["old"]["request_id"] in sent
        probe["new_server_confirmed"]=bool(probe["new"] and probe["new"]["request_id"] in sent)
    prefix_delivery=[]
    for index in planned_faults:
        operation_row=rows[index]
        client=[c for c in operation_row["calls"] if c["path"]=="/document"]
        evidence=[e for e in prefix_evidence["events"] if e["event"]=="response_sent"
                  and e.get("request_id")==operation_row["request_id"]]
        ok=(len(client)==len(evidence)==1 and client[0]["status"]==503
            and client[0]["within_deadline"]
            and (client[0].get("body") or {}).get("response_reason")=="prescribed_prefix_503"
            and evidence[0].get("status")==503 and evidence[0].get("prescribed_prefix_failure")
            and not evidence[0].get("fixture_issued")
            and evidence[0].get("operation_index")==index)
        prefix_delivery.append({"operation_index":index,"confirmed":bool(ok)})
    extra_prefix_errors=[r["index"] for r in prefix if not r["success"] and r["index"] not in planned_faults]
    observation_complete_ns=time.monotonic_ns()
    update=update_mask(V_before,policy=spec["policy"],action=action,X=X,
                       upper=upper,context_match=choice["context_match"])
    mask_update_ns=time.monotonic_ns()
    monitor_events=[
        {"event":"context_checked","monotonic_ns":decision_ns,
         "context_match":choice["context_match"],"reasons":choice["context_mismatch_reasons"]},
        {"event":"decision_recorded","monotonic_ns":decision_ns,"action":action,
         "reason":decision["reason"],"baseline":decision.get("baseline"),
         "V_before":V_before,"V_effective":choice["V_effective"]},
        {"event":"forecast_observation","monotonic_ns":observation_complete_ns,"action":action,
         "context_comparable":choice["context_match"],
         "exceedance_components":update["exceedance_components"],
         "undefined_components":update["undefined_components"]},
        {"event":"historical_mask_updated","monotonic_ns":mask_update_ns,"action":action,
         "reason":update["reason"],"revoked":update["revoked"],"V_after":update["V_after"]},
    ]
    error_budget=base_limits[0]
    expected_invalid=(action=="aE" and "E" in spec["dependency"]) or (action=="aS" and "S" in spec["dependency"])
    return {
        "id":identifier,"spec":spec,"utc_completed":utc(),"plan_sha256":sha(HERE/"plan.json"),
        "start_ns":start_ns,"decision_ns":decision_ns,"decision_start_ns":decision_start,
        "decision_end_ns":decision_ns,"window_end_ns":window_end,
        "planned_prefix_failure_indices":planned_faults,"prefix_evidence":prefix_evidence,
        "prefix_failure_delivery":prefix_delivery,"additional_prefix_error_indices":extra_prefix_errors,
        "cache_at_decision":cache_at_decision,"error_budget_total":error_budget,
        "preexisting_budget_violation":spent>error_budget,
        "new_budget_violation":spent<=error_budget and spent+X[0]>error_budget,
        "error_excess_increment":max(0,spent+X[0]-error_budget)-max(0,spent-error_budget),
        "disturbance": {
            "mode": spec["mode"], "target_action": spec["target_action"],
            "prescribed_delay_s": spec["prescribed_delay_s"],
            "applied_delay_s": mutation["test_delay_applied_s"],
            "start_ns": mutation["test_delay_start_ns"],
            "end_ns": mutation["test_delay_end_ns"],
            "scope": "controlled postdecision execution wait; not observed by selector",
        },
        "V_before":V_before,"V_effective":choice["V_effective"],"V_after":update["V_after"],
        "mask_before_ns":mask_before_ns,"observation_complete_ns":observation_complete_ns,
        "mask_update_ns":mask_update_ns,
        "context_expected":expected_context,"context_observed":observed_context,
        "context_match":choice["context_match"],"context_mismatch_reasons":choice["context_mismatch_reasons"],
        "forecast_monitor_events":monitor_events,"mask_update_reason":update["reason"],
        "mask_revoked":update["revoked"],"forecast_check_comparable":choice["context_match"],
        "selector_duration_ms":(decision_ns-decision_start)/1e6,
        "metadata":metadata,"decision":decision,"action":action,"spent_errors":spent,
        "limits":bounds,"forecast":upper,"X":X,"quality_violation_components":violations,
        "forecast_exceedance_components":exceed,"total_errors":spent+X[0],
        "successful_operations":sum(r["success"] for r in rows),"planned_operations":n,
        "cpu_samples_used":len(samples),"raw_cpu_peak":raw_peak,
        "legitimate_success_without_server_event":mismatches,
        "expected_old_information_invalid":expected_invalid,"probe":probe,
        "mutation":mutation,"readiness":readiness,"initial_directory":bootstrap,
        "operations":rows,"server":snapshot,
    }

