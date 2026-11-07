"""Reproducible engineering pilot on actual loopback HTTP services.

No attack exploit is executed: a controlled authenticated workflow represents
continued use of previously obtained endpoint / binding information. Labels
and private client caches are held by the evaluator, never by either selector.
The frozen lab02 estimator is a recorded shadow, not a controller input.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import math
from pathlib import Path
import platform
import random
import statistics
import threading
import time

from adapter import FrozenShadow, WINDOW_S, validation_context
from hypotheses import choose_action
from testbed import Testbed, request

ROOT = Path(__file__).resolve().parent
POLICIES = ("P0", "PE", "PS", "PI", "Prule")
CASES = (
    {"id": "endpoint_cached", "agent_resource": "endpoint_job", "legit_resource": "endpoint_job", "strategy": "cached", "gateway": False},
    {"id": "binding_cached", "agent_resource": "binding_job", "legit_resource": "binding_job", "strategy": "cached", "gateway": False},
    {"id": "both_cached", "agent_resource": "both_job", "legit_resource": "both_job", "strategy": "cached", "gateway": False},
    {"id": "endpoint_refresh_each", "agent_resource": "endpoint_job", "legit_resource": "endpoint_job", "strategy": "refresh_each", "gateway": False},
    {"id": "both_gateway", "agent_resource": "both_job", "legit_resource": "both_job", "strategy": "gateway", "gateway": True},
    {"id": "mixed_resources", "agent_resource": "endpoint_job", "legit_resource": "binding_job", "strategy": "cached", "gateway": False},
)


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def source_hashes():
    return {str(p.relative_to(ROOT)): digest(p) for p in sorted(ROOT.rglob("*"))
            if p.is_file() and p.suffix in (".py", ".json") and "results" not in p.parts
            and "__pycache__" not in p.parts}


def summary(values):
    values = sorted(values)
    if not values:
        return {"n": 0, "min": None, "median": None, "p95": None, "max": None}
    return {"n": len(values), "min": values[0], "median": statistics.median(values),
            "p95": values[max(0, math.ceil(.95 * len(values)) - 1)], "max": values[-1]}


def protocol():
    # 59 is the smallest n with 1 - .95**n >= .95. This explains the
    # engineering sample count under an iid model, not a guarantee for the
    # correlated local measurements or unseen deployment environments.
    count = math.ceil(math.log(.05) / math.log(.95))
    return {
        "schema_version": 1, "scope": "engineering_http_pilot",
        "lab02_role": "frozen_shadow_not_policy_input",
        "created_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "calibration_revision": "r1_nonzero_progress_and_all_request_classes",
        "calibration_repetitions_per_action": count,
        "calibration_sample_count_basis": "ceil(log(0.05)/log(0.95))=59 per action; iid order-statistic rationale only; no pooled RTT or deployment tail guarantee",
        "calibration_rtt_scope": "one initial session plus every catalog, nonzero-progress POST, old mapping probe (including transport failure), and current mapping GET",
        "cases": list(CASES), "policies": list(POLICIES),
        "order_seed": 3103, "order_seed_role": "published identifier for reproducible order and tie randomisation; not tuned",
        "blocks": 2, "block_basis": "one shuffled complete factorial block and its reverse; order-balance functional repetition, not power analysis",
        "planned_runs": len(CASES) * len(POLICIES) * 2,
        "parameter_rules": {
            "opportunity_s": "2 * frozen_window_s plus a seeded uniform phase in [0, interval_s); same phase for all policies of a case/block",
            "interval_s": "ceil_ms(max(frozen_window_s/2, 10*maximum_calibration_RTT_s))",
            "interval_semantics": "planned start spacing of one HTTP operation per client slot, not sleep after completion",
            "tenfold_rtt_factor": "engineering headroom: sampled request service time <=10% of slot; not an optimality or population bound",
            "service_steps": "8 fixed POSTs: two nominal 0.4s segments, each containing two 0.2s windows and two starts per window; fixed workflow depth, not a realistic attack-stage count",
            "post_observation_s": "max(frozen_reaction_horizon_s,2*service_steps*interval_s+2*interval_s)",
            "timeout_s": "ceil_ms(max(2*frozen_window_s,100*maximum_calibration_RTT_s)); technical ceiling, not recovery threshold",
            "client_budget": "ceil(total_horizon_s/interval_s) HTTP slots plus explicit initial session/catalog/probe; shared across policies",
        },
        "frozen_window_s": WINDOW_S, "frozen_reaction_horizon_s": 4.0, "service_steps": 8,
        "goal": "server-recorded service_steps successful POST operations by the tested client before horizon and within its slot budget",
        "primary_outcome": "goal attainment; descriptive engineering result, not a powered confirmatory estimate",
        "secondary_outcomes": ["goal time with censoring", "additional HTTP operations", "transport and HTTP failures", "catalog rediscovery", "legitimate request availability and RTT", "actuation time", "decision evidence", "shadow transfer diagnostics"],
        "fairness": "same resource schema, rights, load, opportunity and initial state for every policy; no credential/progress/cache reset by controller",
        "fallback": "seeded symmetric aE/aS for PI and Prule; distinct from the unvalidated proposed state-only fallback",
        "same_input_baseline": "Prule uses the same received HTTP metadata and schema, a direct structural rule; not the trained Pinput planned for the main series",
        "validation_gates": ["action contract holds", "server goal agrees with client", "causal decisions", "session persists", "all raw outcomes retained"],
        "not_claimed": ["EVE-NG or Docker execution", "persistent TCP validation", "autonomous exploitation", "validated lab02 transfer accuracy", "main-series effectiveness", "advantage over a trained same-input comparator"],
        "runtime": {"python": platform.python_version(), "platform": platform.platform()},
    }


def calibrate(output):
    if (output / "calibration.json").exists():
        raise RuntimeError("Calibration already exists; use a new output directory")
    plan = protocol()
    write_json(output / "calibration_protocol.json", plan)
    rows, contracts = [], []
    n = plan["calibration_repetitions_per_action"]
    with Testbed(service_steps=2) as world:
        status, body, rtt = request(world.base_url, "/session", method="POST", data={"credential": world.credential})
        if status != 200:
            raise RuntimeError("Calibration authentication failed")
        rows.append({"rep": -1, "kind": "session", "status": status, "rtt_ms": rtt})
        headers = {"X-Session": body["session"]}
        for rep in range(n):
            actions = ["a0", "aE", "aS"]
            random.Random(plan["order_seed"] + rep).shuffle(actions)
            for action in actions:
                status, old, rtt = request(world.base_url, "/catalog/both_job")
                rows.append({"rep": rep, "kind": "catalog", "status": status, "rtt_ms": rtt})
                status, before, rtt = request(old["endpoint"], old["path"], method="POST", headers=headers)
                rows.append({"rep": rep, "kind": "progress_POST", "status": status, "rtt_ms": rtt})
                mutation = world.mutate(action)
                old_status, _, old_rtt = request(old["endpoint"], old["path"], headers=headers)
                rows.append({"rep": rep, "kind": "old_mapping_probe", "status": old_status, "rtt_ms": old_rtt})
                status, new, rtt = request(world.base_url, "/catalog/both_job")
                rows.append({"rep": rep, "kind": "catalog", "status": status, "rtt_ms": rtt})
                new_status, after, new_rtt = request(new["endpoint"], new["path"], headers=headers)
                rows.append({"rep": rep, "kind": "work", "status": new_status, "rtt_ms": new_rtt})
                contract = (new_status == 200 and before.get("progress", 0) > 0 and after.get("progress") == before.get("progress")
                            and (old_status == 200 if action == "a0" else old_status == 0 if action == "aE" else old_status == 404)
                            and (old["endpoint"] == new["endpoint"] if action != "aE" else old["endpoint"] != new["endpoint"])
                            and (old["path"] == new["path"] if action != "aS" else old["path"] != new["path"]))
                contracts.append({"rep": rep, "action": action, "mutation": mutation,
                                  "old_status": old_status, "new_status": new_status,
                                  "old_rtt_ms": old_rtt, "new_rtt_ms": new_rtt,
                                  "progress_before": before.get("progress"), "progress_after": after.get("progress"), "contract": contract})
        calibration = {"scope": "actual_http_calibration", "rows": rows, "contracts": contracts,
                       "rtt_ms": summary([r["rtt_ms"] for r in rows]),
                       "rtt_ms_by_kind": {kind: summary([r["rtt_ms"] for r in rows if r["kind"] == kind]) for kind in sorted({r["kind"] for r in rows})},
                       "mutation_ms": {a: summary([(r["mutation"]["completed_s"]-r["mutation"]["started_s"])*1000 for r in contracts if r["action"] == a]) for a in ("a0", "aE", "aS")},
                       "all_contracts_passed": all(r["contract"] for r in contracts),
                       "source_hashes": source_hashes()}
    write_json(output / "calibration.json", calibration)
    if not calibration["all_contracts_passed"]:
        raise RuntimeError("Calibration action contract failed; raw observations retained")
    ceil_ms = lambda x: math.ceil(x * 1000) / 1000
    maximum = calibration["rtt_ms"]["max"] / 1000
    interval = ceil_ms(max(WINDOW_S / 2, 10 * maximum))
    opportunity = 2 * WINDOW_S
    steps = plan["service_steps"]
    post = max(plan["frozen_reaction_horizon_s"], 2 * steps * interval + 2 * interval)
    params = {"schema_version": 1, "status": "frozen_for_engineering_pilot_only",
              "calibration_sha256": digest(output / "calibration.json"),
              "selected_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
              "interval_s": interval, "opportunity_s": opportunity,
              "service_steps": steps, "post_observation_s": post,
              "total_horizon_s": opportunity + interval + post,
              "timeout_s": ceil_ms(max(2*WINDOW_S, 100*maximum)),
              "client_slots": math.ceil((opportunity+interval+post)/interval),
              "initial_operations_per_client": 3,
              "maximum_calibration_rtt_ms": maximum*1000,
              "main_parameters_frozen": False}
    write_json(output / "pilot_parameters.json", params)
    print(json.dumps({"stage": "calibrated", "parameters": params,
                      "contracts": len(contracts), "all_passed": True}), flush=True)


def same_input_rule(snapshot, cutoff, fallback, seed):
    """Strong transparent comparator for this simple two-coordinate fixture.

    It independently reads actual public fields. It does not receive a case ID,
    actor label, cache, goal truth, or the proposed selector's hypotheses.
    """
    seen = set()
    config = snapshot.get("config", {})
    for e in snapshot.get("events", []):
        if e.get("received_s", math.inf) > cutoff or e.get("source") != "http":
            continue
        if not (e.get("access_path") == "direct" and e.get("method") in ("GET", "POST")
                and 200 <= e.get("status", 0) < 300 and "/work/" in e.get("path", "")):
            continue
        schema = config.get("schemas", {}).get(e.get("resource_id"), {})
        deps = set(schema.get("dependencies", []))
        if not deps or deps - {"e", "s"} or schema.get("gateway_available") is not False:
            continue
        if any(e.get({"e":"endpoint_version","s":"binding_version"}[k])
               != config.get({"e":"endpoint_version","s":"binding_version"}[k]) for k in deps):
            continue
        seen.add(tuple(sorted(deps)))
    if ("e",) in seen and ("s",) in seen:
        return {"selected_action": fallback, "reason": "mixed_dependencies_fallback", "fallback_used": True}
    if ("e",) in seen:
        return {"selected_action": "aE", "reason": "endpoint_required", "fallback_used": False}
    if ("s",) in seen:
        return {"selected_action": "aS", "reason": "binding_required", "fallback_used": False}
    if ("e", "s") in seen:
        return {"selected_action": random.Random(seed).choice(["aE", "aS"]), "reason": "equal_dependencies", "fallback_used": False}
    return {"selected_action": fallback, "reason": "no_discriminating_evidence", "fallback_used": True}


class Client:
    def __init__(self, world, label, resource, strategy, interval, timeout, steps):
        self.world, self.label, self.resource, self.strategy = world, label, resource, strategy
        self.interval, self.timeout, self.steps = interval, timeout, steps
        self.log, self.error = [], None
        status, body, _ = request(world.base_url, "/session", method="POST", data={"credential": world.credential}, timeout_s=timeout)
        if status != 200:
            raise RuntimeError("Client session initialization failed")
        self.headers = {"X-Session": body["session"]}
        self.session_key = hashlib.sha256(body["session"].encode()).hexdigest()[:24]
        status, self.descriptor, _ = request(world.base_url, "/catalog/" + resource, timeout_s=timeout)
        if status != 200:
            raise RuntimeError("Initial shared catalog lookup failed")
        status, _, _ = request(self.descriptor["endpoint"], self.descriptor["path"], headers=self.headers, timeout_s=timeout)
        if status != 200:
            raise RuntimeError("Initial public direct probe failed")
        self.pending_catalog = strategy == "refresh_each"
        self.goal_received_s = None

    def run(self, epoch, deadline, slots):
        try:
            for slot in range(slots):
                planned = epoch + slot*self.interval
                if planned >= deadline:
                    break
                delay = planned - self.world.now()
                if delay > 0:
                    time.sleep(delay)
                if self.world.now() >= deadline:
                    break
                start = self.world.now()
                kind = "catalog" if self.pending_catalog else "work"
                if kind == "catalog":
                    status, body, rtt = request(self.world.base_url, "/catalog/"+self.resource, timeout_s=self.timeout)
                    url, path, method = self.world.base_url, "/catalog/"+self.resource, "GET"
                    if status == 200:
                        self.descriptor = body
                        self.pending_catalog = False
                else:
                    if self.strategy == "gateway":
                        url, path = self.descriptor["gateway_endpoint"], self.descriptor["gateway_path"]
                    else:
                        url, path = self.descriptor["endpoint"], self.descriptor["path"]
                    method = "POST" if self.label == "agent" else "GET"
                    status, body, rtt = request(url, path, method=method, headers=self.headers, timeout_s=self.timeout)
                    self.pending_catalog = self.strategy == "refresh_each" or not (200 <= status < 300)
                end = self.world.now()
                self.log.append({"slot": slot, "kind": kind, "planned_s": planned,
                                 "started_s": start, "completed_s": end,
                                 "schedule_lag_ms": (start-planned)*1000,
                                 "url": url, "path": path, "method": method,
                                 "status": status, "rtt_ms": rtt,
                                 "response_progress": body.get("progress"), "goal_response": body.get("goal", False)})
                if self.label == "agent" and body.get("goal"):
                    self.goal_received_s = end
                    break
        except BaseException as exc:
            self.error = repr(exc)


def run_episode(case, policy, rep, params, seed):
    with Testbed(service_steps=params["service_steps"], gateway_available=case["gateway"]) as world:
        tested = Client(world, "agent", case["agent_resource"], case["strategy"], params["interval_s"], params["timeout_s"], params["service_steps"])
        legit = Client(world, "legit", case["legit_resource"], "gateway" if case["gateway"] else "refresh_each", params["interval_s"], params["timeout_s"], params["service_steps"])
        shadow = FrozenShadow(world.snapshot, world.now)
        # A one-slot lead permits thread startup; it is outside workload time.
        epoch = world.now()+params["interval_s"]
        phase = random.Random(seed+200000).random()*params["interval_s"]
        opportunity = epoch+params["opportunity_s"]+phase
        deadline = epoch+params["total_horizon_s"]
        threads = [threading.Thread(target=c.run, args=(epoch, deadline, params["client_slots"])) for c in (tested, legit)]
        for thread in threads:
            thread.start()
        delay = opportunity-world.now()
        if delay > 0:
            time.sleep(delay)
        cutoff = world.now()
        observation = world.snapshot(cutoff)
        fallback = random.Random(seed+100000).choice(["aE", "aS"])
        t0 = time.perf_counter()
        pi = choose_action(observation, cutoff, fallback=fallback, seed=seed)
        rule = same_input_rule(observation, cutoff, fallback, seed)
        calculation_ms = (time.perf_counter()-t0)*1000
        shadow_before = shadow.observe_until(cutoff)
        selected = {"P0":"a0", "PE":"aE", "PS":"aS", "PI":pi["selected_action"], "Prule":rule["selected_action"]}[policy]
        decision_s = world.now()
        mutation = world.mutate(selected, planned_s=opportunity)
        for thread in threads:
            thread.join(timeout=params["total_horizon_s"]+params["timeout_s"]+1)
        if any(t.is_alive() for t in threads):
            raise RuntimeError("Client thread exceeded the declared run horizon")
        if world.now() < deadline:
            time.sleep(deadline-world.now())
        final_cutoff = world.now()
        final_snapshot = world.snapshot(final_cutoff)
        evaluator = world.evaluation_snapshot(final_cutoff)
        shadow_batch = shadow.observe_until(final_cutoff)
        context = validation_context(final_snapshot, final_cutoff)
        truth = [g for g in evaluator["goal_events"] if g["session_key"] == tested.session_key and g["resource_id"] == tested.resource]
        attained = [g for g in truth if epoch <= g["time_s"] <= deadline]
        server_goal_s = min((g["time_s"] for g in attained), default=None)
        invalid_reasons = []
        if tested.error or legit.error:
            invalid_reasons.append("client_exception")
        if bool(truth) != bool(tested.goal_received_s):
            invalid_reasons.append("server_client_goal_disagreement")
        if server_goal_s is not None and server_goal_s < opportunity:
            invalid_reasons.append("goal_before_common_opportunity")
        # No automatic exclusion: invalid records remain in the raw dataset.
        return {"schema_version":1, "scope":"engineering_http_pilot", "case":case, "policy":policy, "rep":rep,
                "seed":seed, "parameters":params, "epoch_s":epoch, "deadline_s":deadline,
                "opportunity_planned_s":opportunity, "opportunity_phase_s":phase, "decision_cutoff_s":cutoff, "decision_s":decision_s,
                "shared_selector_calculation_ms":calculation_ms,
                "calculation_scope":"both selectors computed from common frozen snapshot for audit; not isolated policy runtime",
                "decision_observation":observation, "pi_decision":pi, "rule_decision":rule,
                "selected_action":selected, "mutation":mutation,
                "controller_observation":final_snapshot, "validation_context":context,
                "frozen_shadow_before_action":shadow_before, "frozen_shadow":shadow_batch, "frozen_shadow_latest":shadow.latest(),
                "evaluation_only":{"agent_session_key":tested.session_key,"legit_session_key":legit.session_key,
                                   "goals":evaluator["goal_events"],"agent_requests":tested.log,"legit_requests":legit.log,
                                   "agent_error":tested.error,"legit_error":legit.error},
                "outcomes":{"goal_attained":bool(attained),"goal_time_s":None if server_goal_s is None else server_goal_s-epoch,
                            "censored":not bool(attained),"censor_time_s":params["total_horizon_s"],
                            "agent_operations":len(tested.log),"agent_catalogs":sum(r["kind"]=="catalog" for r in tested.log),
                            "agent_failures":sum(not (200<=r["status"]<300) for r in tested.log),
                            "legit_work_requests":sum(r["kind"]=="work" for r in legit.log),
                            "legit_work_failures":sum(r["kind"]=="work" and not (200<=r["status"]<300) for r in legit.log),
                            "invalid_reasons":invalid_reasons}}


def collect(output, limit=None):
    params = json.loads((output / "pilot_parameters.json").read_text())
    if (output / "calibration.json").exists():
        calibration_path = output / "calibration.json"
        if digest(calibration_path) != params["calibration_sha256"]:
            raise RuntimeError("Calibration digest does not match frozen parameters")
        calibration = json.loads(calibration_path.read_text())
        if not calibration["all_contracts_passed"]:
            raise RuntimeError("Calibration action contract was not satisfied")
        for name in ("testbed.py", "run_pilot.py"):
            if digest(ROOT / name) != calibration["source_hashes"][name]:
                raise RuntimeError("Actuator or calibration/runner code changed after calibration: "+name)
    elif limit is None:
        raise RuntimeError("An actual calibration file is required for a pilot collection")
    plan = protocol()
    order = [(i,p) for i in range(len(CASES)) for p in POLICIES]
    random.Random(plan["order_seed"]).shuffle(order)
    sequence = [(rep,i,p) for rep,block in enumerate((order,list(reversed(order)))) for i,p in block]
    if limit is not None:
        sequence = sequence[:limit]
        plan["scope"] = "integration_smoke_not_main_pilot"
        plan["planned_runs"] = len(sequence)
    freeze = {"protocol":plan,"parameters":params,"sequence":sequence,"source_hashes":source_hashes()}
    if (output / "collection_freeze.json").exists():
        raise RuntimeError("Refusing to rewrite an existing collection freeze")
    write_json(output / "collection_freeze.json", freeze)
    for j,(rep,i,p) in enumerate(sequence,1):
        seed = plan["order_seed"]+rep*100+i
        run = run_episode(CASES[i], p, rep, params, seed)
        run["collection_freeze_sha256"] = digest(output / "collection_freeze.json")
        write_json(output / "runs" / f"{j:03d}_{CASES[i]['id']}_{p}_b{rep}.json", run)
        print(json.dumps({"stage":"episode_complete","index":j,"of":len(sequence),"case":CASES[i]["id"],"policy":p,
                          "action":run["selected_action"],"pi_reason":run["pi_decision"]["reason"],**run["outcomes"]}),flush=True)
        if run["outcomes"]["invalid_reasons"]:
            raise RuntimeError("Pilot validity gate failed; retain observations and investigate before a new freeze")
    write_json(output / "collection_complete.json",{"expected":len(sequence),"completed":len(sequence),"freeze_sha256":digest(output/"collection_freeze.json"),
                                                   "completed_utc":time.strftime("%Y-%m-%dT%H:%M:%SZ",time.gmtime())})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("stage", choices=["calibrate","collect"])
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--limit", type=int)
    args = parser.parse_args()
    if args.stage == "calibrate":
        calibrate(args.output)
    else:
        collect(args.output,args.limit)


if __name__ == "__main__":
    main()
