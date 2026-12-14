"""Fixed-plan benign local measurement of the Article 5 admission mechanism.

This program has no remote target option. It does not run an attack or an
exploit. Every endpoint is an OS-assigned loopback port of its own fixed service.
The positive phase, hypotheses, and forecast values are declared fixtures.
"""
from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import hashlib
import json
import os
import platform
import random
import sys
import tempfile
import threading
import time
from collections.abc import Mapping
from decimal import Decimal
from fractions import Fraction
from pathlib import Path

from admission import (ActionSpec, BudgetWindow, Coordinator, Forecast,
                       Requirement, ServiceLimits, TimeWindow)
from adapters import SELECTOR_SHA256, select_for_coordination
from benign_service import BenignHTTPService, ControlledFileTask, DOCUMENT, workload
from vendor.select4 import FAMILIES


ROOT = Path(__file__).resolve().parent
PROTOCOLS = ("precheck_control", "atomic_revalidation")
CONDITIONS = ("unchanged", "relevant_task_finished", "unrelated_task_finished",
              "candidate_forecast_revoked", "budget_spent",
              "temporal_competitor_eligibility_changes")


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def plain(value):
    if dataclasses.is_dataclass(value):
        return {f.name: plain(getattr(value, f.name)) for f in dataclasses.fields(value)}
    if isinstance(value, Mapping):
        return {str(k): plain(v) for k, v in value.items()}
    if isinstance(value, (tuple, list, set, frozenset)):
        return [plain(v) for v in value]
    if isinstance(value, (Fraction, Decimal)):
        return str(value)
    if value is None or type(value) in (str, int, float, bool):
        return value
    raise TypeError("unserializable evidence value: " + type(value).__name__)


def source_hashes():
    files = sorted(p for p in ROOT.rglob("*.py") if "__pycache__" not in p.parts)
    return {p.relative_to(ROOT).as_posix(): sha256(p) for p in files} | {
        "MEASUREMENT_PLAN.json": sha256(ROOT / "MEASUREMENT_PLAN.json")}


def schedule(plan, *, smoke=False):
    rng = random.Random(plan["design"]["order_seed"])
    episodes = []
    blocks = 1 if smoke else plan["design"]["blocks"]
    for block in range(blocks):
        conditions = list(CONDITIONS)
        rng.shuffle(conditions)
        for condition in conditions:
            protocols = list(PROTOCOLS)
            rng.shuffle(protocols)
            for protocol in protocols:
                episodes.append({"ordinal":len(episodes),"block":block,
                                 "condition":condition,"protocol":protocol})
    return episodes


def make_coordinator(condition, origin_ns, window_id):
    temporal = condition == "temporal_competitor_eligibility_changes"
    facts = {
        "config.binding": 1,
        "config.endpoint": 1,
        "intervention_basis": True,
        "phase_set": ("q5",),
        "context": "article5-bounded-loopback-fixture/1",
        "model.digest": "declared-engineering-fixture-not-a-phase-model/1",
        "source_mode": "declared_component_fixture",
        "fixture_note": "Ordinary local document service; explicit reconfiguration test premise, not a detected attack.",
        "source_contract_verified": False,
        "resource_mapping_verified": False,
        "task.required.open": True,
        "task.unrelated.open": True,
        "hypotheses": FAMILIES["E_more" if temporal else "S_more"],
        "selector_scales": (1, 20, 10, 4),
        "selector_order": ("aE", "aS"),
        "forecast.a0": Forecast(upper=(0, 5, 5, 0), epoch="f1", qualified=True,
                                context="article5-bounded-loopback-fixture/1"),
        "forecast.aE": Forecast(upper=(1, 10, 10, .01), epoch="f1", qualified=True,
                                context="article5-bounded-loopback-fixture/1"),
        "forecast.aS": Forecast(upper=(1, 10, 10, .01), epoch="f1", qualified=True,
                                context="article5-bounded-loopback-fixture/1"),
    }
    conditions = (Requirement("intervention_basis", True), Requirement("task.required.open", True))
    actions = (
        ActionSpec(name="aE", config_key="config.endpoint", increment=1,
                   requirements=conditions, phase_key="phase_set", forecast_key="forecast.aE",
                   time_window=TimeWindow(not_before_ns=origin_ns + 40_000_000 if temporal else None)),
        ActionSpec(name="aS", config_key="config.binding", increment=1,
                   requirements=conditions, phase_key="phase_set", forecast_key="forecast.aS"),
    )
    coordinator = Coordinator(
        facts=facts, actions=actions, selector=select_for_coordination,
        budget=BudgetWindow(window_id=window_id, assigned=20, minimum_success="0.95", errors=0),
        limits=ServiceLimits(latency_ms=50, cpu_percent=80, readiness_s=.1),
        selector_id="article4-exact-selector-sha256:" + SELECTOR_SHA256,
        clock_ns=time.monotonic_ns,
    )
    return coordinator, facts, actions


def wait_until(target_ns):
    remaining = target_ns - time.monotonic_ns()
    if remaining > 0:
        time.sleep(remaining / 1e9)


def run_episode(spec, plan, frozen_hashes, registered_commit):
    """Keep first outcomes, including partial records on every error."""
    record = dict(spec)
    record.update(schema="article5.local-coordination-episode/1",
                  registered_commit=registered_commit, plan_sha256=frozen_hashes["MEASUREMENT_PLAN.json"],
                  started_utc=dt.datetime.now(dt.timezone.utc).isoformat(),
                  started_ns=time.monotonic_ns(), source_mode="declared_component_fixture")
    service = required = unrelated = client_thread = coordinator = None
    rows = []
    observed_errors = []
    try:
        if source_hashes() != frozen_hashes:
            raise RuntimeError("source changed after the measurement freeze")
        # A future origin keeps all initial preparation before the time-window
        # change. Actual order is audited; a delayed setup is never replaced.
        origin_ns = time.monotonic_ns() + 80_000_000
        coordinator, facts, actions = make_coordinator(spec["condition"], origin_ns,
                                                       f"b{spec['block']}-{spec['condition']}-{spec['protocol']}")
        record["fixture"] = {"facts":plain(facts), "actions":plain(actions),
                             "assigned":20,"minimum_success":"0.95",
                             "limits":[1,50,80,.1],"origin_ns":origin_ns}
        with tempfile.TemporaryDirectory(prefix="article5-ordinary-") as temp:
            file_path = Path(temp)/"document.txt"
            file_path.write_bytes(DOCUMENT)
            required = ControlledFileTask(coordinator, "task.required.open", file_path)
            unrelated = ControlledFileTask(coordinator, "task.unrelated.open", file_path)
            required.start(); unrelated.start()
            service = BenignHTTPService(coordinator);service.start()
            record["loopback_port"] = service.port
            prepared = coordinator.prepare(
                f"decision-b{spec['block']}-{spec['condition']}-{spec['protocol']}", ttl_ns=2_000_000_000)
            record["prepared"] = plain(prepared)
            if prepared.ticket is None:
                raise RuntimeError("initial active preparation failed; retained as incomplete episode")
            if prepared.ticket.action != "aS":
                raise RuntimeError("initial selected action differs from preregistered aS")
            record["prepared_snapshot"] = plain(coordinator.snapshot())
            record["prepared_versions"] = plain(coordinator.fact_versions())
            original_binding = coordinator.read_fact("config.binding")
            original_endpoint = coordinator.read_fact("config.endpoint")
            budget_ack = threading.Event()

            def observe(row):
                if not (row["correct"] and row["timely"]):
                    with coordinator.lock:
                        coordinator.consume_errors(1)
                        observed_errors.append({"slot":row["slot"],"source_returned_ns":row["returned_ns"],
                                                "counted_ns":time.monotonic_ns(),"status":row["status"],
                                                "registered_fault":row.get("registered_fault")})
                if spec["condition"] == "budget_spent" and row["slot"] == 3:
                    budget_ack.set()

            started = threading.Event()
            client_thread = threading.Thread(target=workload, kwargs={
                "service":service,"origin_ns":origin_ns,"assigned":20,
                "interval_ns":20_000_000,"deadline_ns":100_000_000,
                "records":rows,"started":started,
                "stale_binding_slot":3 if spec["condition"]=="budget_spent" else None,
                "on_outcome":observe,
            }, name="ordinary-scheduled-client", daemon=True)
            client_thread.start()
            if not started.wait(1):
                raise RuntimeError("ordinary workload did not start")
            wait_until(origin_ns + 50_000_000)
            intervention = {"started_ns":time.monotonic_ns(),"condition":spec["condition"]}
            if spec["condition"] == "relevant_task_finished":
                required.finish()
            elif spec["condition"] == "unrelated_task_finished":
                unrelated.finish()
            elif spec["condition"] == "candidate_forecast_revoked":
                current = coordinator.read_fact("forecast.aS")
                coordinator.set_fact("forecast.aS", dataclasses.replace(current, qualified=False))
            elif spec["condition"] == "budget_spent":
                if not budget_ack.wait(1):
                    raise RuntimeError("assigned fault slot was not acknowledged")
            elif spec["condition"] == "temporal_competitor_eligibility_changes":
                wait_until(origin_ns + 45_000_000)
            intervention["completed_ns"] = time.monotonic_ns()
            record["intervening_event"] = intervention
            # Capture the facts for independent post-hoc scoring under the same
            # lock that excludes other authoritative writes through local apply.
            with coordinator.lock:
                record["reference_before_apply_ns"] = time.monotonic_ns()
                record["reference_before_apply"] = plain(coordinator.snapshot())
                record["reference_before_apply_versions"] = plain(coordinator.fact_versions())
                if spec["protocol"] == "atomic_revalidation":
                    receipt = coordinator.commit(prepared.ticket)
                else:
                    receipt = coordinator._legacy_commit_for_control(prepared.ticket)
                record["receipt"] = plain(receipt)
                record["reference_after_apply"] = plain(coordinator.snapshot())
                record["reference_after_apply_versions"] = plain(coordinator.fact_versions())
                record["reference_after_apply_ns"] = time.monotonic_ns()
            current_binding = coordinator.read_fact("config.binding")
            current_endpoint = coordinator.read_fact("config.endpoint")
            record["probes"] = {
                "old_binding":service.probe(original_binding, original_endpoint, "old-probe"),
                "current_binding":service.probe(current_binding, current_endpoint, "current-probe"),
                "unapplied_next_binding":service.probe(original_binding+1, original_endpoint, "next-probe"),
            }
            record["bindings"] = {"original":original_binding,"current":current_binding,
                                  "endpoint_original":original_endpoint,"endpoint_current":current_endpoint}
            if current_binding != original_binding:
                confirmed = (record["probes"]["old_binding"]["status"]==409 and
                             record["probes"]["current_binding"]["status"]==200 and
                             bytes.fromhex(record["probes"]["current_binding"].get("body_hex",""))==DOCUMENT)
                record["postcondition_observation"] = plain(coordinator.observe_postcondition(
                    prepared.ticket.decision_id, success=confirmed,
                    evidence={"source":"independent_HTTP_postcondition_probes",
                              "old_binding":record["probes"]["old_binding"],
                              "current_binding":record["probes"]["current_binding"]}))
            client_thread.join(timeout=3)
            if client_thread.is_alive():
                raise RuntimeError("ordinary workload thread did not finish")
            record["budget_observations"] = observed_errors
            record["final_snapshot"] = plain(coordinator.snapshot())
            record["technical_complete"] = True
    except Exception as exc:
        record["technical_complete"] = False
        record["exception"] = {"type":type(exc).__name__,"message":str(exc)}
    finally:
        if client_thread is not None and client_thread.is_alive():
            client_thread.join(timeout=3)
        for task in (required, unrelated):
            if task is not None:
                try: task.finish()
                except Exception as exc:
                    record.setdefault("cleanup_errors",[]).append(type(exc).__name__+": "+str(exc))
        record["tasks"] = [plain(t.record) for t in (required,unrelated) if t is not None]
        record["budget_observations"] = observed_errors
        if coordinator is not None:
            record["coordinator_audit"] = plain(coordinator.audit_log())
        if service is not None:
            record["http_server_events"] = service.events
            service.close()
        present = {row["slot"] for row in rows}
        for slot in range(20):
            if slot not in present:
                rows.append({"slot":slot,"status":None,"correct":False,"timely":False,
                             "missed":True,"reason":"unstarted_or_incomplete_episode_slot"})
        record["legitimate_requests"] = sorted(rows,key=lambda x:x["slot"])
        record["finished_ns"] = time.monotonic_ns()
        record["finished_utc"] = dt.datetime.now(dt.timezone.utc).isoformat()
    return record


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--registered-commit", required=True)
    parser.add_argument("--smoke", action="store_true", help="Separate engineering smoke, never a primary replacement")
    args=parser.parse_args()
    if args.output.exists() and any(args.output.iterdir()):
        raise SystemExit("Refusing to overwrite an existing attempt")
    args.output.mkdir(parents=True,exist_ok=True)
    plan=json.loads((ROOT/"MEASUREMENT_PLAN.json").read_text())
    if not args.smoke and plan["status"]!="frozen-before-measurement":
        raise SystemExit("Primary run requires a frozen plan")
    if not args.smoke and (len(args.registered_commit)!=40 or any(c not in "0123456789abcdef" for c in args.registered_commit)):
        raise SystemExit("Primary run requires the exact preregistration commit")
    hashes=source_hashes()
    sequence=schedule(plan,smoke=args.smoke)
    metadata={"schema":"article5.local-mechanism-attempt/1","primary":not args.smoke,
              "registered_commit":args.registered_commit,"plan":plan,"source_sha256":hashes,
              "python":sys.version,"platform":platform.platform(),"pid":os.getpid(),
              "monotonic_clock":str(time.get_clock_info("monotonic")),
              "started_utc":dt.datetime.now(dt.timezone.utc).isoformat(),"schedule":sequence}
    (args.output/"attempt.json").write_text(json.dumps(metadata,ensure_ascii=False,indent=2)+"\n")
    for spec in sequence:
        record=run_episode(spec,plan,hashes,args.registered_commit)
        path=args.output/f"episode-{spec['ordinal']:03}.json"
        path.write_text(json.dumps(plain(record),ensure_ascii=False,indent=2,allow_nan=False)+"\n")
        print(json.dumps({"ordinal":spec["ordinal"],"condition":spec["condition"],
                          "protocol":spec["protocol"],"complete":record["technical_complete"],
                          "exception":record.get("exception")},ensure_ascii=False),flush=True)
    final={"finished_utc":dt.datetime.now(dt.timezone.utc).isoformat(),"planned":len(sequence),
           "files":{p.name:sha256(p) for p in sorted(args.output.glob("*.json"))}}
    (args.output/"completion.json").write_text(json.dumps(final,ensure_ascii=False,indent=2)+"\n")


if __name__=="__main__":
    main()
