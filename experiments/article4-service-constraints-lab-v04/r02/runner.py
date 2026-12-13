"""Measured loopback-only r02 experiment: spent error budget and load transfer.

This program serves and requests a fixed harmless document.  A second permitted
client performs two prescribed requests separated by an explicit directory
refresh.  It has no target argument, discovery scan, exploit or attack logic.
All rates, limits and forecast margins are frozen in plan.json before testing.
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
from datetime import datetime, timezone
from fractions import Fraction
import gzip
import hashlib
import http.client
import json
import math
import os
from pathlib import Path
import platform
import random
import statistics
import threading
import time

from selector import FAMILIES, select_action
from service import ServiceProcess, FIXTURE

HERE = Path(__file__).resolve().parent
HOSTS = {"127.0.0.1", "127.0.0.2", "127.0.0.3"}


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def source_hashes():
    return {p.name:sha(p) for p in (HERE/"runner.py",HERE/"service.py",HERE/"selector.py")}


def utc():
    return datetime.now(timezone.utc).isoformat()


def write_json(path, data):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(data, ensure_ascii=False, indent=2, allow_nan=False)+"\n")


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


def episode(service, spec, plan, forecasts=None):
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
        decision_start=time.monotonic_ns()
        if spec["policy"] in ("full","no_limits"):
            if forecasts is None:
                raise ValueError("frozen forecasts are required")
            U=forecasts["by_load"][spec["load"]]
            decision=select_action(U,bounds,FAMILIES[spec["family"]],basis=True,
                                   current={a:True for a in ("a0","aE","aS")},
                                   scales=plan["scales"],numeric_checks=spec["policy"]=="full")
            if decision["reason"]=="invalid_input":
                raise ValueError(decision["input_errors"])
            action=decision["action"]
        else:
            action=spec.get("action","a0")
            U=forecasts["by_load"][spec["load"]] if forecasts else None
            decision={"action":action,"reason":"fixed_action","baseline":None}
        decision_ns=time.monotonic_ns()
        mutation_future=control.submit(service.command,"mutate",action=action)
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
    reference=json.loads((HERE/"reference_v01_forecasts.json").read_text())
    legacy_U=reference["by_load"]["higher"][action]
    legacy_exceed=[value is None or value>bound for value,bound in zip(X,legacy_U)]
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
        "reference_forecast":legacy_U,"reference_forecast_exceedance_components":legacy_exceed,
        "reference_forecast_sha256":sha(HERE/"reference_v01_forecasts.json"),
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


def make_plan():
    return {
        "version":"lab04-loopback-r02-budget-load-transfer", "created_utc":utc(),
        "status":"prospectively-fixed-exploratory-series",
        "operations":200,"prefix_operations":40,"loads":{"reference":160,"shifted":240},
        "prefix_failure_targets":[0,2,4,5],"prefix_failure_order":[0,2,4,6,8],
        "dependencies":["E","S","ES"],"workers":8,"cache_ttl_s":.25,"operation_timeout_s":.2,
        "request_iterations":10000,"binding_iterations":200000,
        "readiness_successes":3,"readiness_interval_s":.01,"readiness_timeout_s":1.0,
        "probe_refresh_delay_s":.15,
        "limits":{"strict":[4,25,80,.10],"loose":[20,100,100,.75]},
        "availability_targets":{"strict":"0.98","loose":"0.90"},
        "evaluation_limits":"strict","scales":[1,20,10,.1],"order_seed":2026121302,
        "calibration_design":"load x fixed action x prefix target x dependency; 72 episodes, 12 per load/action",
        "evaluation_design":"load x prefix target x family x dependency x policy; 48 blocks, 144 episodes",
        "pilot_actions_by_target":{"0":"aE","2":"aS","4":"a0","5":"a0"},
        "forecast_rule":{"new_errors":"maximum + 1",
                         "latency_ms":"1.25 * maximum + 2 ms",
                         "cpu_pct":"min(100, maximum + 5 percentage points), bounded sampled metric",
                         "readiness_s":"1.25 * maximum + 0.01 s; a0 = 0"},
        "reference_forecast_sha256":sha(HERE/"reference_v01_forecasts.json"),
        "reference_forecast_context":{"source_commit":"23ef0160a5fff0aa8041418e959c886606e12d36",
                                      "source_load":"higher","source_rate":160,
                                      "role":"diagnostic_only; never controls r02 selection"},
        "reference_diagnostic_subset":[["no_limits","E_more","aE"],
                                       ["no_limits","S_more","aS"],["keep","E_more","a0"]],
        "reference_primary_subset":"prescribed diagnostic rows with prefix_failure_target=0; 18 episodes",
        "interpretation":"fixed permitted fixture, real prescribed prefix 503; no exploit or real attack outcome",
    }


def schedule(stage,plan):
    specs=[]
    if stage=="pilot":
        for load in plan["loads"]:
            for target in plan["prefix_failure_targets"]:
                specs.append(dict(load=load,action=plan["pilot_actions_by_target"][str(target)],
                                  prefix_failure_target=target,dependency="ES",repeat=0,
                                  policy="fixed",limits="strict",family="equal"))
    elif stage=="calibration":
        for load in plan["loads"]:
            for action in ("a0","aE","aS"):
                for target in plan["prefix_failure_targets"]:
                    for dependency in plan["dependencies"]:
                        specs.append(dict(load=load,action=action,prefix_failure_target=target,
                                          dependency=dependency,repeat=0,policy="fixed",limits="loose",family="equal"))
    elif stage=="evaluation":
        blocks=[]
        for load in plan["loads"]:
            for target in plan["prefix_failure_targets"]:
                for family in ("E_more","S_more"):
                    for index,dependency in enumerate(plan["dependencies"]):
                        blocks.append(dict(load=load,limits=plan["evaluation_limits"],family=family,
                                           prefix_failure_target=target,repeat=index,dependency=dependency))
        rng=random.Random(plan["order_seed"]+1)
        rng.shuffle(blocks)
        for block_index,block in enumerate(blocks):
            policies=["full","no_limits","keep"]
            rng.shuffle(policies)
            for policy in policies:
                specs.append({**block,"block":block_index,"policy":policy,"action":"a0"})
    else:
        raise ValueError(stage)
    if stage!="evaluation":
        random.Random(plan["order_seed"]+(0 if stage=="pilot" else 2)).shuffle(specs)
    for index,spec in enumerate(specs):
        spec["id"]=f"r02-{stage}-{index:03d}"
    return specs


def freeze_forecasts(calibration_dir,plan):
    records=verify_calibration(calibration_dir,plan)
    U={}
    for load in plan["loads"]:
        U[load]={}
        for action in ("a0","aE","aS"):
            group=[r for r in records if r["spec"]["load"]==load and r["action"]==action]
            if any(any(x is None for x in r["X"]) for r in group):
                raise ValueError("undefined calibration metric: forecast cannot be frozen")
            maxima=[max(r["X"][j] for r in group) for j in range(4)]
            U[load][action]=[maxima[0]+1,1.25*maxima[1]+2,min(100,maxima[2]+5),
                             0 if action=="a0" else 1.25*maxima[3]+.01]
    return {"created_utc":utc(),"plan_sha256":sha(HERE/"plan.json"),"by_load":U,
            "reference_forecast_sha256":sha(HERE/"reference_v01_forecasts.json"),
            "calibration_episodes":len(records),"source_hashes":{p.name:sha(p) for p in sorted(Path(calibration_dir).glob("episode-*.json.gz"))},
            "code_sha256":source_hashes(),"calibration_manifest_sha256":sha(Path(calibration_dir)/"run_manifest.json"),
            "rule":plan["forecast_rule"],"status":"empirical envelope; no probability guarantee"}


def read_episodes(folder):
    result=[]
    for path in sorted(Path(folder).glob("episode-*.json.gz")):
        with gzip.open(path,"rt",encoding="utf8") as f:
            result.append(json.load(f))
    return result


def verify_calibration(folder,plan):
    folder=Path(folder)
    manifest=json.loads((folder/"run_manifest.json").read_text())
    expected=schedule("calibration",plan)
    records=read_episodes(folder)
    if manifest.get("completed_episodes")!=len(expected) or not manifest.get("finished_utc"):
        raise ValueError("calibration manifest is incomplete")
    if manifest.get("stage")!="calibration" or manifest["schedule"]!=expected:
        raise ValueError("calibration schedule mismatch")
    if manifest["plan_sha256"]!=sha(HERE/"plan.json") or manifest["source_sha256"]!=source_hashes():
        raise ValueError("calibration plan or source fingerprint mismatch")
    if len(records)!=len(expected) or [r["spec"] for r in records]!=expected:
        raise ValueError("calibration records do not match the complete declared schedule")
    if len({r["id"] for r in records})!=len(records):
        raise ValueError("duplicate calibration IDs")
    for row in records:
        if row["plan_sha256"]!=manifest["plan_sha256"]:
            raise ValueError("calibration episode has a different plan")
        if row["id"]!=row["spec"]["id"] or len(row["operations"])!=plan["operations"]:
            raise ValueError("incomplete calibration episode")
        if row["legitimate_success_without_server_event"]:
            raise ValueError("client success lacks a matching server event")
        if not all(item["confirmed"] for item in row["prefix_failure_delivery"]):
            raise ValueError("prescribed prefix 503 lacks delivered client/server evidence")
    return records


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("stage",choices=("init","pilot","calibration","freeze","evaluation"))
    parser.add_argument("--out",type=Path,default=HERE/"data")
    args=parser.parse_args()
    if args.stage=="init":
        target=HERE/"plan.json"
        if target.exists():
            raise SystemExit("plan already exists; preserve the frozen plan")
        write_json(target,make_plan())
        print(target,flush=True)
        return
    plan=json.loads((HERE/"plan.json").read_text())
    if sha(HERE/"reference_v01_forecasts.json")!=plan["reference_forecast_sha256"]:
        raise SystemExit("reference forecast changed since the plan freeze")
    if args.stage=="freeze":
        target=args.out/"forecasts.json"
        if target.exists():
            raise SystemExit("forecasts already frozen")
        write_json(target,freeze_forecasts(args.out/"calibration",plan))
        print(json.dumps(json.loads(target.read_text()),ensure_ascii=False),flush=True)
        return
    stage_dir=args.out/args.stage
    if stage_dir.exists():
        raise SystemExit("stage directory exists; no overwrite or selective restart")
    stage_dir.mkdir(parents=True)
    specs=schedule(args.stage,plan)
    forecasts=None
    if args.stage=="evaluation":
        forecasts=json.loads((args.out/"forecasts.json").read_text())
        if forecasts["plan_sha256"]!=sha(HERE/"plan.json"):
            raise SystemExit("forecast plan mismatch")
        verify_calibration(args.out/"calibration",plan)
        if forecasts["code_sha256"]!=source_hashes():
            raise SystemExit("code changed since calibration freeze")
        if forecasts["calibration_manifest_sha256"]!=sha(args.out/"calibration/run_manifest.json"):
            raise SystemExit("calibration manifest changed after freeze")
        for name,fingerprint in forecasts["source_hashes"].items():
            if sha(args.out/"calibration"/name)!=fingerprint:
                raise SystemExit("calibration data changed after freeze")
    manifest={"stage":args.stage,"started_utc":utc(),"plan_sha256":sha(HERE/"plan.json"),
              "source_sha256":source_hashes(),
              "reference_forecast_sha256":sha(HERE/"reference_v01_forecasts.json"),
              "forecast_sha256":sha(args.out/"forecasts.json") if forecasts else None,
              "python":platform.python_version(),"platform":platform.platform(),"schedule":specs}
    write_json(stage_dir/"run_manifest.json",manifest)
    service=ServiceProcess()
    try:
        service.start()
        for index,spec in enumerate(specs):
            row=episode(service,spec,plan,forecasts)
            with gzip.open(stage_dir/f"episode-{index:03d}.json.gz","wt",encoding="utf8") as f:
                json.dump(row,f,ensure_ascii=False,allow_nan=False)
            print(json.dumps({"stage":args.stage,"completed":index+1,"total":len(specs),
                              "id":row["id"],"action":row["action"],"e":row["spent_errors"],"X":row["X"],
                              "violations":row["quality_violation_components"],
                              "old_success":row["probe"].get("old_success"),
                              "new_success":row["probe"].get("new_success")}),flush=True)
    finally:
        service.stop()
    manifest["finished_utc"]=utc()
    manifest["completed_episodes"]=len(specs)
    write_json(stage_dir/"run_manifest.json",manifest)


if __name__=="__main__":
    main()
