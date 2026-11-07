"""Registered r03 loopback check of technical S_t controller integration.

Commands: freeze OUTPUT; collect OUTPUT; verify OUTPUT. Collection never fits
or calibrates a model. The r01/r02 collectors and evidence remain unchanged.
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
import shutil
import threading
import time

from adapter import FrozenShadow, MODEL_SHA256, METHOD_SHA256, validation_context
from controller import (CONTRACT_VERSION, GATE_VERSION, PRIMARY_VARIANT, EXPECTED_MASK,
                        MAX_STATE_AGE_S, POLICIES, state_contract, decide, check_state)
from run_pilot import Client, CASES
from testbed import Testbed

ROOT = Path(__file__).resolve().parent
PROTOCOL_ID = "lab03-r03-transfer-contract-1"


def read(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def write_new(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2)
        handle.write("\n")


def protocol():
    return {
        "schema_version": 1, "protocol_id": PROTOCOL_ID,
        "scope": "experimental_technical_state_contract_loopback_check",
        "experimental": True, "transfer_accuracy_validated": False,
        "contract_version": CONTRACT_VERSION, "gate_version": GATE_VERSION,
        "primary_estimator": PRIMARY_VARIANT,
        "audit_only_estimator": "P1-reaction-aE-only",
        "model_sha256": MODEL_SHA256, "method_sha256": METHOD_SHA256,
        "source_mask": EXPECTED_MASK, "maximum_state_age_s": MAX_STATE_AGE_S,
        "freshness_basis": "one unchanged 0.2 second lab02 window; engineering contract, not an optimized detection threshold",
        "class_rule": "all known classes q=0..5 have identical admissibility; no phase-conditioned ranking",
        "action_semantics": "PI and Prule choose candidates from the same public schema and HTTP snapshot; the same frozen state gate allows the candidate or chooses a0",
        "policies": list(POLICIES), "cases": [dict(CASES[0]), dict(CASES[1])],
        "blocks": 2, "planned_episodes": 12, "order_seed": 2026110303,
        "block_rule": "one shuffled 2x3 block and one reversed block; engineering repetition, not statistical power",
        "parameters": {"interval_s": .1, "opportunity_s": .4, "service_steps": 8,
                       "total_horizon_s": 4.5, "timeout_s": .696, "client_slots": 45},
        "parameter_origin": "fixed values retained from the existing r01 0.1-second engineering pilot, without new calibration or outcome-based adjustment",
        "phase_rule": "seeded phase in [0,0.1) shared by all policies of a case/block",
        "primary_checks": ["controller consumes an actually computed causal S_t before actuation",
                           "missing, unknown, stale, future, malformed, mismatched state selects a0",
                           "PI and Prule use the identical gate, model, mask and opportunity rules",
                           "action, mutation event and state timing agree in every retained raw record"],
        "secondary_descriptive_outputs": ["server goal attainment", "client operation count",
                                          "HTTP and transport failures", "action-specific observed recovery evidence"],
        "stopping_rule": "complete exactly twelve planned episodes; preserve failures and partial records; no replacement of unfavorable episodes or threshold adjustment",
        "frozen_feature_semantics": "unchanged; aS omitted from legacy reaction context; catalog target remains actual stable, not rewritten to registry",
        "not_claimed": ["validated transfer accuracy or confidence calibration", "phase-specific selection",
                        "superiority of PI", "state-only baseline Pstate", "autonomous exploitation",
                        "production readiness", "EVE-NG validation", "SLA or resource optimization"],
        "pending": ["validated six-state labels on lab03", "phase-conditioned hypothesis filtering",
                    "independent confirmatory comparison of mutation selection"],
    }


def make_plan(p):
    block = [(case["id"], policy) for case in p["cases"] for policy in p["policies"]]
    random.Random(p["order_seed"]).shuffle(block)
    entries = []
    for rep, order in enumerate((block, list(reversed(block)))):
        for case_id, policy in order:
            case_index = next(i for i, c in enumerate(p["cases"]) if c["id"] == case_id)
            entries.append({"run_id": f"{len(entries)+1:03d}_{case_id}_{policy}_b{rep}",
                            "case_id": case_id, "policy": policy, "block": rep,
                            "seed": p["order_seed"] + 100*rep + case_index})
    return entries


def source_files():
    return [p for p in sorted(ROOT.rglob("*")) if p.is_file()
            and p.suffix in (".py", ".json", ".txt", ".md")
            and "results" not in p.relative_to(ROOT).parts
            and "__pycache__" not in p.relative_to(ROOT).parts]


def freeze(output):
    output = Path(output)
    if output.exists():
        raise RuntimeError("Output already exists; no existing run may be overwritten")
    output.mkdir(parents=True)
    p = protocol()
    write_new(output/"protocol.json", p)
    write_new(output/"plan.json", make_plan(p))
    hashes = {}
    for source in source_files():
        relative = str(source.relative_to(ROOT))
        hashes[relative] = digest(source)
        target = output/"source_snapshot"/relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
    frozen = {
        "protocol_id": PROTOCOL_ID,
        "frozen_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "protocol_sha256": digest(output/"protocol.json"),
        "plan_sha256": digest(output/"plan.json"), "source_hashes": hashes,
        "runtime": {"python": platform.python_version(), "platform": platform.platform()},
        "model_sha256": digest(ROOT/"vendor/frozen_models.json"),
        "method_sha256": digest(ROOT/"vendor/lab02_method.py"),
        "collection_started": False,
    }
    if (frozen["model_sha256"], frozen["method_sha256"]) != (MODEL_SHA256, METHOD_SHA256):
        raise RuntimeError("Frozen inputs have changed")
    write_new(output/"freeze.json", frozen)
    print(json.dumps({"stage": "protocol_frozen", "output": str(output),
                      "protocol_sha256": frozen["protocol_sha256"],
                      "plan_sha256": frozen["plan_sha256"], "episodes": 12}), flush=True)


def verify_freeze(output):
    f = read(output/"freeze.json")
    for key in ("protocol", "plan"):
        if digest(output/(key+".json")) != f[key+"_sha256"]:
            raise RuntimeError("Frozen "+key+" changed")
    for relative, expected in f["source_hashes"].items():
        if digest(output/"source_snapshot"/relative) != expected or digest(ROOT/relative) != expected:
            raise RuntimeError("Frozen source changed: "+relative)
    return f


def run_episode(spec, case, params, partial_path):
    with Testbed(service_steps=params["service_steps"], gateway_available=False) as world:
        # Preserve a partial record if any subsequent technical step fails.
        try:
            tested = Client(world, "agent", case["agent_resource"], "cached", params["interval_s"], params["timeout_s"], params["service_steps"])
            legit = Client(world, "legit", case["legit_resource"], "refresh_each", params["interval_s"], params["timeout_s"], params["service_steps"])
            shadow = FrozenShadow(world.snapshot, world.now)
            epoch = world.now()+params["interval_s"]
            phase = random.Random(spec["seed"]+200000).random()*params["interval_s"]
            opportunity = epoch+params["opportunity_s"]+phase
            deadline = epoch+params["total_horizon_s"]
            threads = [threading.Thread(target=c.run, args=(epoch, deadline, params["client_slots"])) for c in (tested, legit)]
            for thread in threads:
                thread.start()
            wait = opportunity-world.now()
            if wait > 0:
                time.sleep(wait)
            cutoff = world.now()
            observation = world.snapshot(cutoff)
            # S_t is computed for the fixed public prefix before calling decide.
            before = shadow.observe_until(cutoff)
            estimate = shadow.latest()[PRIMARY_VARIANT]
            state = state_contract(estimate)
            decision = decide(spec["policy"], observation, cutoff, state, world.now, spec["seed"])
            mutation = world.mutate(decision["selected_action"], planned_s=opportunity)
            for thread in threads:
                thread.join(timeout=params["total_horizon_s"]+params["timeout_s"]+1)
            if any(thread.is_alive() for thread in threads):
                raise RuntimeError("Client exceeded fixed observation horizon")
            wait = deadline-world.now()
            if wait > 0:
                time.sleep(wait)
            final_cutoff = world.now()
            final_snapshot = world.snapshot(final_cutoff)
            evaluator = world.evaluation_snapshot(final_cutoff)
            after = shadow.observe_until(final_cutoff)
            goals = [g for g in evaluator["goal_events"] if g["session_key"] == tested.session_key
                     and g["resource_id"] == tested.resource and epoch <= g["time_s"] <= deadline]
            goal_time = min((g["time_s"] for g in goals), default=None)
            invalid = []
            if tested.error or legit.error:
                invalid.append("client_exception")
            if bool(goals) != bool(tested.goal_received_s is not None and tested.goal_received_s <= deadline):
                invalid.append("server_client_goal_disagreement")
            if goal_time is not None and goal_time < opportunity:
                invalid.append("goal_before_common_opportunity")
            return {
                "schema_version": 1, "scope": PROTOCOL_ID, "experimental": True,
                "transfer_accuracy_validated": False, "spec": spec, "case": case,
                "parameters": params, "epoch_s": epoch, "deadline_s": deadline,
                "opportunity_planned_s": opportunity, "opportunity_phase_s": phase,
                "decision_observation": observation, "controller_decision": decision,
                "frozen_primary_estimate_before_action": estimate,
                "frozen_shadow_before_action": before, "mutation": mutation,
                "controller_observation": final_snapshot, "frozen_shadow_after_action": after,
                "validation_context": validation_context(final_snapshot, final_cutoff),
                "evaluation_only": {"agent_session_key": tested.session_key,
                                    "agent_resource": tested.resource, "goals": evaluator["goal_events"],
                                    "agent_requests": tested.log, "legit_requests": legit.log,
                                    "agent_error": tested.error, "legit_error": legit.error},
                "outcomes": {"goal_attained": bool(goals),
                             "goal_time_s": None if goal_time is None else goal_time-epoch,
                             "censored": not bool(goals), "censor_time_s": params["total_horizon_s"],
                             "agent_operations": len(tested.log),
                             "agent_failures": sum(not 200 <= r["status"] < 300 for r in tested.log),
                             "legit_work_failures": sum(r["kind"] == "work" and not 200 <= r["status"] < 300 for r in legit.log),
                             "invalid_reasons": invalid},
            }
        except BaseException as error:
            write_new(partial_path, {"spec": spec, "error": repr(error),
                                    "public_snapshot": world.snapshot(),
                                    "evaluation_only": world.evaluation_snapshot(),
                                    "experimental": True, "transfer_accuracy_validated": False})
            raise


def collect(output):
    output = Path(output)
    verify_freeze(output)
    p, plan = read(output/"protocol.json"), read(output/"plan.json")
    write_new(output/"collection_started.json", {
        "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "freeze_sha256": digest(output/"freeze.json"), "planned_episodes": len(plan),
    })
    for spec in plan:
        verify_freeze(output)
        case = next(c for c in p["cases"] if c["id"] == spec["case_id"])
        result = run_episode(spec, case, p["parameters"], output/"partial"/(spec["run_id"]+".json"))
        result["freeze_sha256"] = digest(output/"freeze.json")
        write_new(output/"runs"/(spec["run_id"]+".json"), result)
        decision = result["controller_decision"]
        print(json.dumps({"stage": "episode_complete", "run_id": spec["run_id"],
                          "action": decision["selected_action"],
                          "gate": decision["state_gate"]["admissible"],
                          "q": None if decision["state"] is None else decision["state"]["q_hat"],
                          "reasons": decision["state_gate"]["rejection_reasons"],
                          "goal": result["outcomes"]["goal_attained"]}), flush=True)
    write_new(output/"collection_complete.json", {"episodes": len(plan),
        "completed_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})


def verify(output):
    output = Path(output)
    verify_freeze(output)
    plan = read(output/"plan.json")
    issues, rows, hashes = [], [], {}
    for spec in plan:
        file = output/"runs"/(spec["run_id"]+".json")
        hashes[file.name] = digest(file)
        r = read(file)
        decision = r["controller_decision"]
        state = state_contract(r["frozen_primary_estimate_before_action"])
        repeated = decide(spec["policy"], r["decision_observation"], decision["observation_cutoff_s"],
                          state, lambda: decision["decision_s"], spec["seed"])
        if repeated != decision:
            issues.append([spec["run_id"], "controller_replay_mismatch"])
        if r["mutation"]["action"] != decision["selected_action"]:
            issues.append([spec["run_id"], "actuation_mismatch"])
        if r["mutation"]["started_s"] < decision["decision_s"]:
            issues.append([spec["run_id"], "actuation_precedes_decision"])
        if state is not None and state["source_decision_s"] > decision["decision_s"]:
            issues.append([spec["run_id"], "state_computed_after_control"])
        if not decision["state_gate"]["admissible"] and decision["selected_action"] != "a0":
            issues.append([spec["run_id"], "rejected_state_mutated"])
        if spec["policy"] == "P0" and decision["selected_action"] != "a0":
            issues.append([spec["run_id"], "static_control_mutated"])
        if r["freeze_sha256"] != digest(output/"freeze.json"):
            issues.append([spec["run_id"], "freeze_reference_mismatch"])
        evaluation = r["evaluation_only"]
        goals = [g for g in evaluation["goals"] if g["session_key"] == evaluation["agent_session_key"]
                 and g["resource_id"] == evaluation["agent_resource"]
                 and r["epoch_s"] <= g["time_s"] <= r["deadline_s"]]
        if bool(goals) != r["outcomes"]["goal_attained"]:
            issues.append([spec["run_id"], "server_goal_mismatch"])
        rows.append({"run_id": spec["run_id"], "case": spec["case_id"], "policy": spec["policy"],
                     "candidate_action": decision["candidate_action"], "selected_action": decision["selected_action"],
                     "gate_admissible": decision["state_gate"]["admissible"],
                     "rejection_reasons": decision["state_gate"]["rejection_reasons"],
                     "q_hat": None if state is None else state["q_hat"],
                     "state_age_s": decision["state_gate"]["state_age_s"],
                     "state_decision_s": None if state is None else state["source_decision_s"],
                     "controller_decision_s": decision["decision_s"],
                     "mutation_started_s": r["mutation"]["started_s"],
                     "goal_attained": bool(goals), "agent_operations": r["outcomes"]["agent_operations"],
                     "invalid_reasons": r["outcomes"]["invalid_reasons"]})
    report = {"scope": PROTOCOL_ID, "experimental": True, "transfer_accuracy_validated": False,
              "episodes": len(rows), "server_goals": sum(r["goal_attained"] for r in rows),
              "invalid_episodes": sum(bool(r["invalid_reasons"]) for r in rows),
              "gate_admissible": sum(r["gate_admissible"] for r in rows),
              "gate_rejections": dict(Counter(reason for row in rows for reason in row["rejection_reasons"])),
              "actions": dict(Counter(r["selected_action"] for r in rows)),
              "state_classes": dict(Counter(str(r["q_hat"]) for r in rows)),
              "rows": rows, "verification_issues": issues, "raw_sha256": hashes,
              "freeze_sha256": digest(output/"freeze.json"),
              "limitations": read(output/"protocol.json")["not_claimed"],
              "verification_scope": "raw timing and controller replay; not classifier or efficacy validation"}
    write_new(output/"summary.json", report)
    print(json.dumps({k: report[k] for k in ("episodes", "server_goals", "invalid_episodes", "gate_admissible", "gate_rejections", "actions", "state_classes", "verification_issues")}), flush=True)
    if issues:
        raise RuntimeError("Verification found discrepancies; all records retained")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=("freeze", "collect", "verify"))
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    {"freeze": freeze, "collect": collect, "verify": verify}[args.command](args.output)


if __name__ == "__main__":
    main()
