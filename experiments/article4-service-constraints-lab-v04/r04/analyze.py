"""Independent audit of r04 physical disturbances, qualification and histories.

No runner, measurement, service, selector or controller module is imported.
Only the independent raw-measurement checker from r02/analyze.py is reused.
The adapter changes a COPY of the old checker's policy/reference interface;
r04 decisions, contexts, qualification and histories are checked separately.
All outputs are written to analysis/, never to the source measurement data.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import datetime
from fractions import Fraction
import csv
import importlib.util
import json
import math
from pathlib import Path
import random
import re

HERE = Path(__file__).resolve().parent
BASE_PATH = HERE.parent / "r02" / "analyze.py"
_spec = importlib.util.spec_from_file_location("r04_independent_r02_raw_analysis", BASE_PATH)
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)

ACTIONS = ("a0", "aE", "aS")
DEPENDENCIES = ("E", "S", "ES")
POLICIES = ("monitor", "frozen", "keep")
STAGES = ("pilot", "calibration", "qualification", "evaluation")
SOURCE_NAMES = ("runner.py", "measurement.py", "controller.py", "service.py", "selector.py", "analyze.py")
METRICS = base.METRICS


def fail_if(condition, message):
    if condition:
        raise ValueError(message)


def time_value(value):
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    fail_if(result.tzinfo is None, "timezone missing from provenance timestamp")
    return result


def empty_mask():
    return dict.fromkeys(ACTIONS, False)


def valid_mask(mask):
    return isinstance(mask, dict) and set(mask) == set(ACTIONS) and all(type(mask[a]) is bool for a in ACTIONS)


def expected_schedule(stage, plan, cycle):
    """Independent enumeration; no execution or selection module is imported."""
    if stage == "pilot":
        fail_if(cycle != 0, "pilot must be the one shared cycle-zero stage")
    else:
        fail_if(cycle not in (1, 2), "only the two fixed measured cycles are allowed")
    seed = plan["order_seed"]+plan["seed_offsets"][stage]+(0 if stage == "pilot" else 3*(cycle-1))
    rng = random.Random(seed)
    common = dict(load="reference", prefix_failure_target=0, cycle=cycle,
                  mode="nominal", target_action="aE", prescribed_delay_s=0.0)
    specs = []
    if stage == "pilot":
        specs = [dict(common, action=a, dependency="ES", repeat=0, policy="fixed",
                      limits="strict", family="equal") for a in ACTIONS]
    elif stage in ("calibration", "qualification"):
        repeats = 4 if stage == "calibration" else 2
        for a in ACTIONS:
            for dep in DEPENDENCIES:
                for rep in range(repeats):
                    specs.append(dict(common, action=a, dependency=dep, repeat=rep,
                                      policy="fixed", limits="loose", family="equal"))
    elif stage == "evaluation":
        block = 0
        for step in range(1, 7):
            cells = [(family, mode) for family in ("E_more", "S_more")
                     for mode in ("nominal", "challenge")]
            rng.shuffle(cells)
            for family, mode in cells:
                policies = list(POLICIES)
                rng.shuffle(policies)
                target = {"E_more": "aE", "S_more": "aS"}[family]
                delay = .4 if mode == "challenge" and step in (2, 3, 4) else 0.0
                specs.extend(dict(common, action="a0", dependency="ES", repeat=0,
                                  policy=policy, limits="strict", family=family, mode=mode,
                                  target_action=target, prescribed_delay_s=delay,
                                  block=block, trajectory_step=step) for policy in policies)
                block += 1
    else:
        raise ValueError("unknown stage")
    if stage != "evaluation":
        rng.shuffle(specs)
    for i, spec in enumerate(specs):
        spec["id"] = (f"r04-pilot-{i:03d}" if stage == "pilot"
                      else f"r04-c{cycle:02d}-{stage}-{i:03d}")
    fail_if(len(specs) != plan["stage_sizes"][stage], "unexpected complete stage size")
    return specs


def check_plan_and_sources(plan):
    required = {
        "loads": {"reference": 160}, "prefix_failure_targets": [0],
        "dependencies": list(DEPENDENCIES), "operations": 200, "prefix_operations": 40,
        "order_seed": 2026121313, "seed_offsets": dict(zip(STAGES, range(4))),
        "cycle_seed_stride": 3, "cycles": [1, 2],
        "stage_sizes": dict(zip(STAGES, (3, 36, 18, 72))),
        "evaluation_policies": list(POLICIES), "evaluation_families": ["E_more", "S_more"],
        "evaluation_modes": ["nominal", "challenge"], "evaluation_steps": 6,
        "evaluation_dependency": "ES", "evaluation_limits": "strict",
        "limits": {"strict": [20, 25, 100, .75], "loose": [20, 25, 100, .75]},
        "calibration_repeats": 4, "qualification_repeats": 2,
    }
    for key, value in required.items():
        fail_if(plan.get(key) != value, "plan differs from the declared r04 design: "+key)
    for key, value in {"delay_s": .4, "active_steps": [2,3,4],
                       "target_by_family": {"E_more": "aE", "S_more": "aS"}}.items():
        fail_if(plan["challenge"].get(key) != value, "controlled disturbance plan differs: "+key)
    hashes = {name: base.sha(HERE/name) for name in SOURCE_NAMES}
    fail_if(hashes["selector.py"] != plan["source_origin"]["selector.py_r03_sha256"],
            "the original multicriteria selector was changed")
    fail_if(base.sha(BASE_PATH) != plan["source_origin"]["analyzer_r02_sha256"],
            "independent raw measurement checker changed")
    registration = base.load_json(HERE/"registration.json")
    fail_if(not re.fullmatch(r"[0-9a-f]{40}", registration.get("commit", "")),
            "missing published premeasurement commit")
    expected = {"plan_sha256": base.sha(HERE/"plan.json"),
                "protocol_sha256": base.sha(HERE/"PROTOCOL_RU.md"),
                "source_sha256": hashes,
                "analysis_sha256": base.sha(Path(__file__)),
                "raw_analysis_sha256": base.sha(BASE_PATH)}
    for key, value in expected.items():
        fail_if(registration.get(key) != value, "premeasurement source registration differs: "+key)
    fail_if(time_value(registration["registered_utc"]) < time_value(plan["created_utc"]),
            "source registration predates its plan")
    return hashes, registration


def checked_stage(data, stage, plan, source_hashes, cycle, registration):
    folder = data/stage
    manifest = base.load_json(folder/"run_manifest.json")
    expected = expected_schedule(stage, plan, cycle)
    seed = plan["order_seed"]+plan["seed_offsets"][stage]+(0 if stage == "pilot" else 3*(cycle-1))
    fail_if(manifest.get("stage") != stage or manifest.get("cycle") != cycle
            or manifest.get("schedule") != expected or manifest.get("seed") != seed,
            stage+": complete schedule, cycle or seed mismatch")
    fail_if(not manifest.get("finished_utc") or manifest.get("completed_episodes") != len(expected),
            stage+": incomplete measured stage")
    identities = {"plan_sha256": base.sha(HERE/"plan.json"), "source_sha256": source_hashes,
                  "protocol_sha256": base.sha(HERE/"PROTOCOL_RU.md"),
                  "registration_sha256": base.sha(HERE/"registration.json"),
                  "registration_commit": registration["commit"]}
    for key, value in identities.items():
        fail_if(manifest.get(key) != value, stage+": provenance mismatch: "+key)
    fail_if(time_value(manifest["finished_utc"]) < time_value(manifest["started_utc"]),
            stage+": inverted manifest timestamps")
    fail_if(time_value(registration["registered_utc"]) > time_value(manifest["started_utc"]),
            stage+": started before published source registration")
    paths = sorted(folder.glob("episode-*.json.gz"))
    expected_files = {"run_manifest.json", *(f"episode-{i:03d}.json.gz" for i in range(len(expected)))}
    fail_if({p.name for p in folder.iterdir()} != expected_files, stage+": missing or extra files")
    records, previous_end = [], None
    for path, spec in zip(paths, expected):
        row = base.load_json(path)
        base.finite_tree(row)
        fail_if(row.get("id") != spec["id"] or row.get("spec") != spec, path.name+": identity mismatch")
        for key in ("plan_sha256", "registration_sha256"):
            fail_if(row.get(key) != identities[key], path.name+": changed provenance: "+key)
        fail_if(time_value(row["utc_completed"]) > time_value(manifest["finished_utc"])
                or time_value(row["utc_completed"]) < time_value(manifest["started_utc"]),
                path.name+": completion outside stage timestamps")
        if previous_end is not None:
            fail_if(row["start_ns"] <= previous_end, stage+": physical windows overlap or reorder")
        previous_end = row["mask_update_ns"]
        records.append(row)
    pids = {r["metadata"].get("pid") for r in records}
    fail_if(len(pids) != 1 or None in pids, "expected one distinct service process per stage")
    return {"records": records, "manifest": manifest, "service_pid": next(iter(pids)),
            "hashes": {p.name: base.sha(p) for p in paths},
            "manifest_sha256": base.sha(folder/"run_manifest.json")}


def check_stage_separation(datasets):
    seen_ids, seen_requests, seen_hashes = set(), set(), set()
    previous = None
    for stage in STAGES:
        if stage not in datasets:
            continue
        dataset = datasets[stage]
        manifest = dataset["manifest"]
        if previous is not None:
            fail_if(time_value(previous["finished_utc"]) > time_value(manifest["started_utc"]),
                    "measured stages overlap")
        previous = manifest
        ids = {row["id"] for row in dataset["records"]}
        fail_if(len(ids) != len(dataset["records"]) or bool(ids & seen_ids), "stage episode IDs intersect")
        seen_ids |= ids
        requests = set()
        for row in dataset["records"]:
            requests.update(event["request_id"] for event in row["server"]["events"] if "request_id" in event)
        fail_if(bool(requests & seen_requests), "request IDs intersect across data stages")
        seen_requests |= requests
        hashes = set(dataset["hashes"].values())
        fail_if(len(hashes) != len(dataset["hashes"]) or bool(hashes & seen_hashes), "episode archive reused across stages")
        seen_hashes |= hashes


def independent_context(row, plan, measured_spent):
    """Build the context from raw prefix/service evidence and fixed settings."""
    meta = row["metadata"]
    sealed = row["prefix_evidence"]
    sealed_meta = sealed["metadata"]
    initial = row["initial_directory"]["body"]
    affinity = meta.get("affinity") or []
    return {
        "fixture": meta.get("fixture"), "rate_ops_s": plan["loads"][row["spec"]["load"]],
        "operations": plan["operations"], "prefix_operations": sealed_meta.get("prefix_operations"),
        "prefix_failure_target": row["spec"]["prefix_failure_target"],
        "prescribed_prefix_failure_count": len(sealed_meta.get("prefix_failure_indices", [])),
        "prefix_errors": measured_spent,
        "prefix_sealed": bool(sealed.get("sealed_ns") is not None and sealed_meta.get("prefix_open") is False
                              and sealed.get("active_documents") == 0),
        "initial_generation": initial.get("generation"), "initial_ready": initial.get("ready"),
        "workers": plan["workers"], "cache_ttl_s": plan["cache_ttl_s"],
        "operation_timeout_s": plan["operation_timeout_s"],
        "request_iterations": meta.get("request_iterations"), "binding_iterations": meta.get("binding_iterations"),
        "service_cpu_affinity_count": len(affinity) if meta.get("affinity_applied") else 0,
        "cpu_sampling_interval_s": plan["cpu_sampling_interval_s"],
        "readiness_successes": plan["readiness_successes"], "readiness_interval_s": plan["readiness_interval_s"],
        "readiness_timeout_s": plan["readiness_timeout_s"], "probe_refresh_delay_s": plan["probe_refresh_delay_s"],
        "post_decision_delay_s": plan["post_decision_delay_s"], "endpoint_scope": "fixed_loopback_fixture",
        "mutation_delay_hook_version": meta.get("mutation_delay_hook_version"),
    }


def independent_decision(forecasts, bounds, family, scales, effective):
    """Direct pairwise reconstruction, including baseline validity gates."""
    b = tuple(Fraction(str(v)) for v in bounds)
    U = {a: tuple(Fraction(str(v)) for v in forecasts[a]) for a in ACTIONS}
    s = tuple(Fraction(str(v)) for v in scales)
    result = {"action": "a0", "reason": "baseline_missing", "baseline": "unknown",
              "feasible": [], "positive": [], "front": [],
              "G": {a: None for a in ACTIONS[1:]}, "C": {a: None for a in ACTIONS[1:]},
              "selected_forecast": None, "selected_forecast_exact": None,
              "active_violation": False, "input_errors": [], "numeric_checks": True}
    if not effective["a0"]:
        return result
    result["baseline"] = "violation" if any(u > limit for u, limit in zip(U["a0"], b)) else "within_forecast_limits"
    result["selected_forecast"] = forecasts["a0"]
    result["selected_forecast_exact"] = [str(u) for u in U["a0"]]
    feasible = [a for a in ACTIONS[1:] if effective[a] and all(u <= limit for u, limit in zip(U[a], b))]
    result["feasible"] = feasible
    if not feasible:
        result["reason"] = "no_feasible"
        return result
    G = dict(zip(ACTIONS[1:], {"E_more": (Fraction(3, 4), Fraction(1, 2)),
                              "S_more": (Fraction(1, 2), Fraction(3, 4)),
                              "equal": (Fraction(1, 2), Fraction(1, 2))}[family]))
    result["positive"] = list(feasible)
    costs = {a: max(max(Fraction(0), U[a][j]-U["a0"][j])/s[j] for j in range(4)) for a in feasible}
    for a in feasible:
        result["G"][a], result["C"][a] = str(G[a]), str(costs[a])
    front = [a for a in feasible if not any(other != a and G[other] >= G[a]
             and all(x <= y for x, y in zip(U[other], U[a]))
             and (G[other] > G[a] or any(x < y for x, y in zip(U[other], U[a]))) for other in feasible)]
    result["front"] = front
    winner = min(front, key=lambda a: (-G[a], costs[a], ACTIONS.index(a)))
    result.update(action=winner, reason="selected", selected_forecast=forecasts[winner],
                  selected_forecast_exact=[str(u) for u in U[winner]])
    return result


def independent_update(before, policy, action, X, upper, comparable):
    after = dict(before)
    undefined = [value is None or isinstance(value, bool) or not math.isfinite(value) for value in X]
    exceeds = [None]*4 if upper is None else [None if missing else value > bound
              for value, bound, missing in zip(X, upper, undefined)]
    revoked = False
    if policy == "monitor":
        if not comparable:
            reason = "context_mismatch_no_historical_update"
        elif any(undefined) or any(v is True for v in exceeds):
            after[action] = False
            revoked = before[action]
            reason = "selected_metric_undefined" if any(undefined) else "selected_forecast_exceeded"
        else:
            reason = "selected_forecast_not_exceeded"
    else:
        reason = {"frozen": "historical_mask_frozen", "keep": "fixed_preservation_no_mask_update",
                  "fixed": "fixed_action_no_mask_update"}[policy]
    return after, reason, revoked, undefined, exceeds


def reconstruct_episode(row, plan, frozen):
    # The old independent checker validates unchanged HTTP, timing, budget and
    # metric definitions. Only its archived policy/reference interface is adapted
    # in a COPY; r04 choice, context, disturbance and history are checked below.
    adapted = dict(row)
    adapted_spec = dict(row["spec"])
    if adapted_spec["policy"] in ("monitor", "frozen"):
        adapted_spec.update(policy="fixed", action=row["action"])
    adapted["spec"] = adapted_spec
    adapted_plan = dict(plan, reference_forecast_sha256=None, reference_diagnostic_subset=[])
    for suffix in ("forecast", "forecast_exceedance_components", "forecast_sha256"):
        adapted["reference_"+suffix] = None
    result = base.analyze_episode(adapted, adapted_plan, frozen, None)
    result["policy"] = row["spec"]["policy"]
    errors = result["validation_errors"]
    def check(condition, message):
        if not condition:
            errors.append(message)
    before = row["V_before"]
    check(valid_mask(before) and valid_mask(row["V_effective"]) and valid_mask(row["V_after"]),
          "invalid historical/effective mask")
    if not valid_mask(before):
        raise ValueError("historical mask is structurally invalid")
    context = independent_context(row, plan, result["spent_errors"])
    expected_context = plan["forecast_context"]
    reasons = sorted(key for key in set(context) | set(expected_context)
                     if key not in context or key not in expected_context or context[key] != expected_context[key])
    comparable = not reasons
    effective = {a: before[a] and comparable for a in ACTIONS}
    check(row["context_expected"] == expected_context, "forecast expected context differs from plan")
    check(row["context_observed"] == context, "observed context differs from raw prefix/service data")
    check(row["context_match"] is comparable and row["context_mismatch_reasons"] == reasons,
          "context comparison differs")
    check(row["forecast_check_comparable"] is comparable, "comparable forecast flag differs")
    check(row["V_effective"] == effective, "effective mask differs from historical mask and context gate")
    policy, action = result["policy"], result["action"]
    if policy in ("monitor", "frozen"):
        check(frozen is not None, "algorithmic policy without frozen forecast")
        expected_decision = independent_decision(frozen["by_load"][row["spec"]["load"]], result["limits"],
                                                 row["spec"]["family"], plan["scales"], effective)
        for key, value in expected_decision.items():
            check(row["decision"].get(key) == value, "independent r04 decision differs: "+key)
        check(action == expected_decision["action"], "executed action differs from independent decision")
    else:
        expected_action = "a0" if policy == "keep" else row["spec"]["action"]
        check(row["decision"] == {"action": expected_action, "reason": "fixed_action", "baseline": None},
              "fixed decision differs")
        check(action == expected_action, "fixed action differs")
    upper = result["forecast"]
    after, reason, revoked, undefined, exceeds = independent_update(before, policy, action, result["X"], upper, comparable)
    check(row["V_after"] == after, "historical mask transition differs")
    check(row["mask_update_reason"] == reason and row["mask_revoked"] is revoked, "mask update reason/revocation differs")
    check(not any(not before[a] and after[a] for a in ACTIONS), "historical bit reopened without new qualification")
    check(row["prefix_evidence"]["sealed_ns"] <= row["mask_before_ns"] <= row["decision_start_ns"],
          "mask snapshot follows the decision or precedes completed prefix")
    check(row["window_end_ns"] <= row["observation_complete_ns"] <= row["mask_update_ns"],
          "mask updated before complete observation")
    check(all(event["monotonic_ns"] <= row["observation_complete_ns"] for event in row["server"]["events"]),
          "server observation postdates mask observation")
    check(all(op["end_ns"] <= row["observation_complete_ns"] for op in row["operations"]),
          "operation completed after mask observation")
    monitor_events = [
        {"event": "context_checked", "monotonic_ns": row["decision_ns"], "context_match": comparable, "reasons": reasons},
        {"event": "decision_recorded", "monotonic_ns": row["decision_ns"], "action": action,
         "reason": row["decision"]["reason"], "baseline": row["decision"].get("baseline"),
         "V_before": before, "V_effective": effective},
        {"event": "forecast_observation", "monotonic_ns": row["observation_complete_ns"], "action": action,
         "context_comparable": comparable, "exceedance_components": exceeds, "undefined_components": undefined},
        {"event": "historical_mask_updated", "monotonic_ns": row["mask_update_ns"], "action": action,
         "reason": reason, "revoked": revoked, "V_after": after},
    ]
    check(row["forecast_monitor_events"] == monitor_events, "controller event sequence differs")
    disturbance = audit_disturbance(row, plan, check)
    result.update(valid_data=not errors, V_before=before, V_effective=effective, V_after=after,
                  context_observed=context, context_match=comparable, context_mismatch_reasons=reasons,
                  mask_update_reason=reason, mask_revoked=revoked,
                  trajectory_step=row["spec"].get("trajectory_step"),
                  cycle=row["spec"]["cycle"], mode=row["spec"]["mode"],
                  target_action=row["spec"]["target_action"], disturbance=disturbance,
                  history_key=row["history_key"],
                  mask_before_ns=row["mask_before_ns"], observation_complete_ns=row["observation_complete_ns"],
                  mask_update_ns=row["mask_update_ns"], start_ns=row["start_ns"], decision_ns=row["decision_ns"],
                  previous_own_episode_id=row["previous_own_episode_id"],
                  previous_mask_update_ns=row["previous_mask_update_ns"],
                  selected_model_coverage=(0 if action == "a0" else float(
                      {"E_more": {"aE": Fraction(3, 4), "aS": Fraction(1, 2)},
                       "S_more": {"aE": Fraction(1, 2), "aS": Fraction(3, 4)},
                       "equal": {"aE": Fraction(1, 2), "aS": Fraction(1, 2)}}[row["spec"]["family"]][action])))
    return result


def audit_disturbance(row, plan, check):
    spec, action = row["spec"], row["action"]
    expected_request = (.4 if spec["mode"] == "challenge" and spec.get("trajectory_step") in (2,3,4) else 0.0)
    check(spec["prescribed_delay_s"] == expected_request, "prescribed delay differs from plan")
    expected_target = {"E_more":"aE", "S_more":"aS", "equal":"aE"}[spec["family"]]
    check(spec["target_action"] == expected_target, "prescribed delay target differs from family")
    expected_applied = expected_request if action == expected_target else 0.0
    events = row["server"]["events"]
    starts = [e for e in events if e["event"] == "test_delay_start"]
    ends = [e for e in events if e["event"] == "test_delay_end"]
    mutation = row["mutation"]
    mutation_starts = [e for e in events if e["event"] == "mutation_start"]
    check(len(mutation_starts) == 1, "missing mutation event for disturbance audit")
    if mutation_starts:
        e = mutation_starts[0]
        check(e.get("test_delay_requested_s") == expected_request
              and e.get("test_delay_applied_s") == expected_applied
              and e.get("test_delay_target") == expected_target,
              "server mutation-start disturbance prescription differs")
    for key, value in {"test_delay_requested_s": expected_request,
                       "test_delay_applied_s": expected_applied,
                       "test_delay_target": expected_target}.items():
        check(mutation.get(key) == value, "mutation reply disturbance differs: "+key)
    start_ns = end_ns = actual_s = None
    if expected_applied:
        check(len(starts) == len(ends) == 1, "applied disturbance lacks one start/end pair")
        if len(starts) == len(ends) == 1:
            first, last = starts[0], ends[0]
            start_ns, end_ns = first["monotonic_ns"], last["monotonic_ns"]
            actual_s = (end_ns-start_ns)/1e9
            check(row["decision_ns"] <= mutation["mutation_start_ns"] <= start_ns < end_ns <= mutation["mutation_end_ns"],
                  "disturbance is not after decision and inside the physical mutation")
            check(actual_s >= expected_applied, "physical wait is shorter than its prescribed duration")
            for e in (first, last):
                check(e.get("action") == action and e.get("target_action") == expected_target
                      and e.get("requested_delay_s") == expected_request
                      and e.get("applied_delay_s") == expected_applied
                      and e.get("ready") is True and e.get("generation") == 0,
                      "disturbance server event does not retain initial ready generation")
            check(all(e.get("generation") == 0 for e in events if start_ns <= e["monotonic_ns"] <= end_ns),
                  "new generation appeared before the prescribed wait completed")
            if row["readiness"]["success"]:
                check(row["readiness"]["ready_ns"] > end_ns, "new readiness preceded the controlled wait end")
    else:
        check(not starts and not ends, "unassigned/non-target action acquired a disturbance")
    check(mutation.get("test_delay_start_ns") == start_ns and mutation.get("test_delay_end_ns") == end_ns,
          "disturbance reply timing differs from server events")
    expected_record = {"mode": spec["mode"], "target_action": expected_target,
                       "prescribed_delay_s": expected_request, "applied_delay_s": expected_applied,
                       "start_ns": start_ns, "end_ns": end_ns,
                       "scope": "controlled postdecision execution wait; not observed by selector"}
    check(row.get("disturbance") == expected_record, "stored disturbance summary differs from independent server audit")
    operations_during = []
    if start_ns is not None:
        operations_during = [op["request_id"] for op in row["operations"] if op["success"]
                             and start_ns <= op["start_ns"] <= op["end_ns"] <= end_ns]
    return {**expected_record, "actual_wait_s": actual_s,
            "assigned": expected_request > 0, "applied": expected_applied > 0,
            "successful_operations_fully_during_wait": len(operations_during)}


def reconstruct_stage(dataset, plan, frozen):
    rows = [reconstruct_episode(row, plan, frozen) for row in dataset["records"]]
    fail_if(any(not row["valid_data"] for row in rows), "raw/controller reconstruction failed: "+
            json.dumps({r["id"]: r["validation_errors"] for r in rows if not r["valid_data"]}, ensure_ascii=False))
    return rows


def recompute_forecasts(rows, plan):
    fail_if(any(not row["context_match"] or row["spent_errors"] != 0 for row in rows),
            "out-of-context calibration cannot be selectively filtered")
    U = {"reference": {}}
    for action in ACTIONS:
        group = [r for r in rows if r["action"] == action]
        fail_if(len(group) != 12, "calibration does not contain 12 windows per action")
        fail_if(any(any(value is None for value in r["X"]) for r in group), "undefined calibration metric")
        maximum = [max(r["X"][j] for r in group) for j in range(4)]
        fail_if(maximum[2] > 100, "raw reconstruction leaves the bounded CPU definition")
        U["reference"][action] = [maximum[0]+2, max(10, 1.5*maximum[1]+5), 100,
                                   0 if action == "a0" else max(.15, 1.5*maximum[3]+.02)]
    return U


def check_frozen(data, plan, source_hashes, dataset, rows, cycle):
    frozen = base.load_json(data/"forecasts.json")
    expected = {"cycle": cycle, "plan_sha256": base.sha(HERE/"plan.json"),
                "by_load": recompute_forecasts(rows, plan), "context": plan["forecast_context"],
                "calibration_episodes": 36, "source_hashes": dataset["hashes"], "code_sha256": source_hashes,
                "protocol_sha256": base.sha(HERE/"PROTOCOL_RU.md"),
                "registration_sha256": base.sha(HERE/"registration.json"),
                "calibration_manifest_sha256": dataset["manifest_sha256"], "rule": plan["forecast_rule"]}
    for key, value in expected.items():
        fail_if(frozen.get(key) != value, "frozen forecast differs from raw calibration/provenance: "+key)
    fail_if(time_value(dataset["manifest"]["finished_utc"]) > time_value(frozen["created_utc"]),
            "forecast predates complete calibration")
    return frozen


def recompute_qualification(rows, frozen):
    mask, details = {}, {}
    for action in ACTIONS:
        group = [row for row in rows if row["action"] == action]
        fail_if(len(group) != 6, "qualification does not have six windows per action")
        fail_if(Counter((r["dependency"], r["repeat"]) for r in group)
                != Counter((dep, rep) for dep in DEPENDENCIES for rep in range(2)),
                "qualification factor cells differ")
        checks = []
        for row in group:
            upper = frozen["by_load"][row["load"]][action]
            undefined = [value is None for value in row["X"]]
            exceeded = [None if missing else x > u for x, u, missing in zip(row["X"], upper, undefined)]
            context = row["context_match"] and row["spent_errors"] == 0
            passed = context and not any(undefined) and not any(v is True for v in exceeded)
            checks.append({"id": row["id"], "context_match": context, "spent_errors": row["spent_errors"],
                           "X": row["X"], "undefined_components": undefined,
                           "exceedance_components": exceeded, "passed": passed})
        mask[action] = all(item["passed"] for item in checks)
        details[action] = {"observations": 6, "passed_count": sum(item["passed"] for item in checks),
                           "qualified": mask[action], "checks": checks}
    return {"V_qualified": mask, "by_action": details}


def check_qualification(data, plan, source_hashes, dataset, rows, frozen, cycle):
    qualified = base.load_json(data/"qualification.json")
    expected = {**recompute_qualification(rows, frozen), "cycle": cycle,
                "context": plan["forecast_context"], "rule": plan["qualification_rule"],
                "plan_sha256": base.sha(HERE/"plan.json"), "code_sha256": source_hashes,
                "protocol_sha256": base.sha(HERE/"PROTOCOL_RU.md"),
                "forecast_sha256": base.sha(data/"forecasts.json"),
                "registration_sha256": base.sha(HERE/"registration.json"),
                "source_hashes": dataset["hashes"], "manifest_sha256": dataset["manifest_sha256"]}
    for key, value in expected.items():
        fail_if(qualified.get(key) != value, "qualification differs from six raw observations/provenance: "+key)
    fail_if(time_value(dataset["manifest"]["finished_utc"]) > time_value(qualified["created_utc"]),
            "qualification mask predates its complete measurement stage")
    return qualified


def check_histories(rows, qualified, manifest):
    keys = ["|".join((family, mode, policy)) for family in ("E_more", "S_more")
            for mode in ("nominal", "challenge") for policy in POLICIES]
    histories = {key: dict(qualified["V_qualified"]) for key in keys}
    previous, seen_failures = dict.fromkeys(keys, None), {key: set() for key in keys}
    trajectories, counts = [], Counter()
    for row in rows:
        key = "|".join((row["family"], row["mode"], row["policy"]))
        fail_if(row["history_key"] != key, "history key differs from the family/mode/policy")
        prior = previous[key]
        counts[key] += 1
        fail_if(row["V_before"] != histories[key], "foreign or lost historical state: "+row["id"])
        fail_if(row["trajectory_step"] != counts[key], "own trajectory step mismatch: "+row["id"])
        fail_if(row["previous_own_episode_id"] != (prior["id"] if prior else None)
                or row["previous_mask_update_ns"] != (prior["mask_update_ns"] if prior else None),
                "previous own observation link mismatch: "+row["id"])
        if prior:
            fail_if(prior["mask_update_ns"] > row["mask_before_ns"], "previous observation unavailable before decision")
        fail_if(any(not row["V_before"][a] and row["V_after"][a] for a in ACTIONS),
                "readmission without a separate new qualification")
        row["selected_active_after_own_exceedance"] = row["action"] in seen_failures[key] and row["action"] != "a0"
        row["follows_own_revocation"] = bool(prior and prior["mask_revoked"])
        row["action_changed_after_own_revocation"] = bool(prior and prior["mask_revoked"] and prior["action"] != row["action"])
        if row["context_match"] and row["forecast"] is not None and row["forecast_exceedance"]:
            seen_failures[key].add(row["action"])
        histories[key] = dict(row["V_after"])
        previous[key] = row
        fields = ("id", "trajectory_step", "block", "family", "dependency", "repeat", "action", "reason", "baseline",
                  "V_before", "V_effective", "V_after", "context_match", "context_mismatch_reasons",
                  "X", "limits", "forecast", "forecast_exceedance_components", "undefined_components",
                  "mask_update_reason", "mask_revoked", "quality_violation", "new_budget_violation",
                  "preexisting_budget_violation", "selected_model_coverage", "mask_before_ns",
                  "decision_ns", "observation_complete_ns", "mask_update_ns", "previous_own_episode_id",
                  "cycle", "mode", "target_action", "disturbance", "history_key",
                  "selected_active_after_own_exceedance", "follows_own_revocation", "action_changed_after_own_revocation")
        record = {field: row[field] for field in fields}
        record.update(episode_id=row["id"], step=row["trajectory_step"], regime=row["mode"],
                      c_before=row["V_before"], c_after=row["V_after"], U=row["forecast"],
                      revoked_actions=[row["action"]] if row["mask_revoked"] else [],
                      challenge_assigned=row["disturbance"]["assigned"],
                      challenge_applied=row["disturbance"]["applied"])
        trajectories.append(record)
    fail_if(set(counts) != set(keys) or any(count != 6 for count in counts.values()),
            "each of twelve own histories requires exactly six sequential steps")
    fail_if(manifest.get("final_historical_masks") != histories, "final manifest histories differ")
    return trajectories, histories


def summarize(rows):
    output = base.aggregate(rows)
    output.pop("reference_forecast_coverage", None)
    output["new_forecast_comparison_in_declared_context"] = base.rates([r for r in rows if r["context_match"]], "forecast")
    output["context_matches"] = sum(r["context_match"] for r in rows)
    output["context_mismatches"] = len(rows)-output["context_matches"]
    output["historical_revocations"] = sum(r["mask_revoked"] for r in rows)
    output["revoked_actions"] = dict(Counter(r["action"] for r in rows if r["mask_revoked"]))
    output["mask_update_reasons"] = dict(Counter(r["mask_update_reason"] for r in rows))
    output["selected_model_coverage"] = base.descriptive([r["selected_model_coverage"] for r in rows])
    output["challenge_assigned_windows"] = sum(r["disturbance"]["assigned"] for r in rows)
    output["challenge_applied_windows"] = sum(r["disturbance"]["applied"] for r in rows)
    output["actual_wait_seconds"] = base.descriptive([r["disturbance"]["actual_wait_s"] for r in rows
                                                      if r["disturbance"]["actual_wait_s"] is not None])
    output["successful_operations_fully_during_wait"] = sum(r["disturbance"]["successful_operations_fully_during_wait"] for r in rows)
    for key in ("selected_active_after_own_exceedance", "follows_own_revocation", "action_changed_after_own_revocation"):
        output[key] = sum(r.get(key, False) for r in rows)
    return output


def write_rows_csv(path, rows):
    keys = ["id", "cycle", "mode", "history_key", "policy", "trajectory_step", "block", "load", "family", "dependency", "repeat", "action", "reason",
            "baseline", "spent_errors", "total_errors", "residual_error_budget", "preexisting_budget_violation",
            "new_budget_violation", "total_budget_violation", "quality_violation", "forecast_exceedance",
            "context_match", "mask_revoked", "mask_update_reason", "selected_model_coverage", "valid_data",
            "target_action", "challenge_assigned", "challenge_applied", "prescribed_delay_s", "actual_wait_s",
            "successful_operations_fully_during_wait", "selected_active_after_own_exceedance",
            "follows_own_revocation", "action_changed_after_own_revocation"]
    keys += [prefix+"_"+a for prefix in ("V_before", "V_effective", "V_after") for a in ACTIONS]
    keys += [prefix+"_"+metric for prefix in ("X", "U") for metric in METRICS]
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=keys)
        writer.writeheader()
        for row in rows:
            flat = {key: row.get(key) for key in keys}
            for prefix in ("V_before", "V_effective", "V_after"):
                for action in ACTIONS:
                    flat[prefix+"_"+action] = row[prefix][action]
            for prefix, field in (("X", "X"), ("U", "forecast")):
                for j, metric in enumerate(METRICS):
                    flat[prefix+"_"+metric] = None if row[field] is None else row[field][j]
            for field in ("prescribed_delay_s", "actual_wait_s", "successful_operations_fully_during_wait"):
                flat[field] = row["disturbance"][field]
            flat["challenge_assigned"] = row["disturbance"]["assigned"]
            flat["challenge_applied"] = row["disturbance"]["applied"]
            writer.writerow(flat)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage", choices=STAGES, default="evaluation")
    parser.add_argument("--cycle", type=int, choices=(1, 2))
    parser.add_argument("--data", type=Path, default=HERE/"data")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args(argv)
    if args.stage == "pilot":
        fail_if(args.cycle is not None, "the shared pilot does not accept a cycle")
        cycle, data = 0, args.data
        default_out = HERE/"analysis"/"pilot"
    else:
        fail_if(args.cycle is None, "a non-pilot audit requires --cycle 1 or 2")
        cycle, data = args.cycle, args.data/f"cycle{args.cycle:02d}"
        default_out = HERE/"analysis"/f"cycle{cycle:02d}"/args.stage
    out = args.out or default_out
    out.mkdir(parents=True, exist_ok=True)
    try:
        plan = base.load_json(HERE/"plan.json")
        source_hashes, registration = check_plan_and_sources(plan)
        needed = ["pilot"] if args.stage == "pilot" else ["calibration"]
        if args.stage in ("qualification", "evaluation"):
            needed.append("qualification")
        if args.stage == "evaluation":
            needed.append("evaluation")
        if args.stage != "pilot":
            fail_if(not (args.data/"pilot/run_manifest.json").exists(), "shared pilot is absent")
            needed.insert(0, "pilot")
        datasets = {stage: checked_stage(args.data if stage == "pilot" else data, stage, plan, source_hashes,
                                        0 if stage == "pilot" else cycle, registration) for stage in needed}
        check_stage_separation(datasets)
        stage_pids = [dataset["service_pid"] for dataset in datasets.values()]
        fail_if(len(set(stage_pids)) != len(stage_pids), "a service process identity was reused between stages")
        if cycle == 2:
            prior_manifest = base.load_json(args.data/"cycle01/evaluation/run_manifest.json")
            fail_if(not prior_manifest.get("finished_utc") or prior_manifest.get("completed_episodes") != 72,
                    "second cycle started without a complete first evaluation")
            fail_if(time_value(prior_manifest["finished_utc"]) > time_value(datasets["calibration"]["manifest"]["started_utc"]),
                    "the two complete process cycles overlap or are reordered")
            prior_paths = sorted((args.data/"cycle01").glob("*/episode-*.json.gz"))
            prior_pids = {base.load_json(p)["metadata"]["pid"] for p in prior_paths}
            fail_if(any(dataset["service_pid"] in prior_pids for stage, dataset in datasets.items() if stage != "pilot"),
                    "second cycle reused a first-cycle service process identity")
        reconstructed, frozen, qualified = {}, None, None
        for stage in needed:
            dataset = datasets[stage]
            if stage in ("qualification", "evaluation") and frozen is None:
                frozen = check_frozen(data, plan, source_hashes, datasets["calibration"], reconstructed["calibration"], cycle)
            if stage == "evaluation":
                qualified = check_qualification(data, plan, source_hashes, datasets["qualification"],
                                                 reconstructed["qualification"], frozen, cycle)
            expected_forecast_sha = base.sha(data/"forecasts.json") if stage in ("qualification", "evaluation") else None
            expected_qualification_sha = base.sha(data/"qualification.json") if stage == "evaluation" else None
            fail_if(dataset["manifest"].get("forecast_sha256") != expected_forecast_sha
                    or dataset["manifest"].get("qualification_sha256") != expected_qualification_sha,
                    stage+": incorrect stage table/mask identity")
            if stage in ("qualification", "evaluation"):
                fail_if(time_value(frozen["created_utc"]) > time_value(dataset["manifest"]["started_utc"]),
                        stage+": data started before forecast freeze")
            if stage == "evaluation":
                fail_if(time_value(qualified["created_utc"]) > time_value(dataset["manifest"]["started_utc"]),
                        "evaluation started before qualification freeze")
            for row in dataset["records"]:
                fail_if(row.get("forecast_sha256") != expected_forecast_sha
                        or row.get("qualification_sha256") != expected_qualification_sha,
                        stage+": episode table/mask hash differs")
                if stage != "evaluation":
                    fail_if(row["V_before"] != empty_mask() or row["V_after"] != empty_mask()
                            or row["previous_own_episode_id"] is not None or row["previous_mask_update_ns"] is not None
                            or row["history_key"] is not None,
                            stage+": fixed action unexpectedly used carried historical state")
            reconstructed[stage] = reconstruct_stage(dataset, plan, frozen if stage in ("qualification", "evaluation") else None)
        rows = reconstructed[args.stage]
        trajectories, final_masks = None, None
        if args.stage == "evaluation":
            trajectories, final_masks = check_histories(rows, qualified, datasets["evaluation"]["manifest"])
        summary = {"stage": args.stage, "cycle": cycle, "audit_passed": True, "windows": len(rows),
                   "analysis_sha256": base.sha(Path(__file__)), "raw_analysis_sha256": base.sha(BASE_PATH),
                   "plan_sha256": base.sha(HERE/"plan.json"), "protocol_sha256": base.sha(HERE/"PROTOCOL_RU.md"),
                   "registration_sha256": base.sha(HERE/"registration.json"), "source_commit": registration["commit"],
                   "source_sha256": source_hashes, "stage_manifest_sha256": datasets[args.stage]["manifest_sha256"],
                   "episode_sha256": datasets[args.stage]["hashes"],
                   "forecast_sha256": base.sha(data/"forecasts.json") if frozen else None,
                   "qualification_sha256": base.sha(data/"qualification.json") if qualified else None,
                   "raw_reconstruction_matches": True, "data_stages_disjoint": True,
                   "service_pid_by_stage": {stage: dataset["service_pid"] for stage, dataset in datasets.items()},
                   "overall": summarize(rows),
                   "limitations": ["Six dependent own decisions per family/mode/policy; not six iid realizations.",
                                   "Two newly initialized complete cycles share one physical host.",
                                   "Physical service state resets every window; only its own information mask carries.",
                                   "Controlled postdecision wait tests a reaction, not natural failure frequencies.",
                                   "Observed predecision context is limited and does not guarantee postdecision invariance.",
                                   "CPU uses the bounded metric endpoint and does not discriminate actions in r04.",
                                   "Historical qualification is not a probability guarantee.",
                                   "Closed historical eligibility cannot reopen within a trajectory."],
                   "raw_checker_adapter": "Copied r02 policy/reference interface; unchanged raw HTTP/timing/budget checks; independent r04 context, choice, disturbance, qualification and own-history reconstruction."}
        if args.stage == "calibration":
            summary["prospective_forecasts_from_raw"] = recompute_forecasts(rows, plan)
        if args.stage == "qualification":
            summary["qualification_recomputed"] = recompute_qualification(rows, frozen)
            if (data/"qualification.json").exists():
                qualified = check_qualification(data, plan, source_hashes, datasets["qualification"], rows, frozen, cycle)
                summary["qualification_sha256"] = base.sha(data/"qualification.json")
                summary["frozen_qualification_matches"] = True
        if args.stage == "evaluation":
            summary.update(V_qualified=qualified["V_qualified"], final_historical_masks=final_masks,
                           qualification_recomputed=recompute_qualification(reconstructed["qualification"], frozen),
                           by_policy={policy: summarize([r for r in rows if r["policy"] == policy]) for policy in POLICIES},
                           by_mode={mode: summarize([r for r in rows if r["mode"] == mode]) for mode in ("nominal", "challenge")},
                           by_mode_policy={mode: {policy: summarize([r for r in rows if r["mode"] == mode and r["policy"] == policy])
                                                  for policy in POLICIES} for mode in ("nominal", "challenge")},
                           by_history={key: summarize([r for r in rows if r["history_key"] == key]) for key in final_masks})
            summary["monitor_live_revocation_observed"] = any(r["mask_revoked"] for r in rows if r["policy"] == "monitor")
            summary["monitor_post_revocation_decisions_observed"] = sum(r["follows_own_revocation"] for r in rows if r["policy"] == "monitor")
            base.write_json(out/"trajectories.json", trajectories)
        base.write_json(out/"episodes.json", rows)
        write_rows_csv(out/"episodes.csv", rows)
        base.write_json(out/"summary.json", summary)
        (out/"audit_failure.json").unlink(missing_ok=True)
        print(json.dumps({"audit_passed": True, "stage": args.stage, "cycle": cycle, "windows": len(rows),
                          "summary": str(out/"summary.json")}, ensure_ascii=False))
        return 0
    except Exception as error:
        failure = {"audit_passed": False, "stage": args.stage, "cycle": cycle,
                   "error": type(error).__name__+": "+str(error)}
        base.write_json(out/"audit_failure.json", failure)
        base.write_json(out/"summary.json", failure)
        print(json.dumps({"audit_passed": False, "stage": args.stage, "cycle": cycle, "error": str(error)}, ensure_ascii=False))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())


