"""Independent audit of r07 physical disturbances, qualification and histories.

No runner, measurement, service, selector or controller module is imported.
Only the independent raw-measurement checker from r02/analyze.py is reused.
The adapter changes a COPY of the old checker's policy/reference interface;
r07 decisions, contexts, qualification and histories are checked separately.
All outputs are written to analysis/, never to the source measurement data.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import datetime
from fractions import Fraction
import csv
import importlib.util
import hashlib
import json
import math
from pathlib import Path
import uuid
import random
import re

HERE = Path(__file__).resolve().parent
BASE_PATH = HERE.parent / "r02" / "analyze.py"
_spec = importlib.util.spec_from_file_location("r07_independent_r02_raw_analysis", BASE_PATH)
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)

ACTIONS = ("a0", "aE", "aS")
DEPENDENCIES = ("E", "S", "ES")
POLICIES = ("readmit", "no_readmit", "keep")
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
                delay = .4 if cycle == 1 and mode == "challenge" and step in (2, 3, 4) else 0.0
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
        spec["id"] = (f"r07-pilot-{i:03d}" if stage == "pilot"
                      else f"r07-c{cycle:02d}-{stage}-{i:03d}")
    fail_if(len(specs) != plan["stage_sizes"][stage], "unexpected complete stage size")
    return specs


def check_numeric_profile(plan):
    expected = {"strict": [20, 100, 100, .75], "loose": [20, 100, 100, .75]}
    fail_if(plan.get("limits") != expected or plan.get("evaluation_limits") != "strict",
            "r07 numerical profile must remain [20,100,100,0.75]")


def check_plan_and_sources(plan):
    check_numeric_profile(plan)
    required = {
        "loads": {"reference": 40}, "prefix_failure_targets": [0],
        "dependencies": list(DEPENDENCIES), "operations": 200, "prefix_operations": 40,
        "order_seed": 2026121401, "seed_offsets": dict(zip(STAGES, range(4))),
        "cycle_seed_stride": 3, "cycles": [1, 2],
        "stage_sizes": dict(zip(STAGES, (3, 36, 18, 72))),
        "evaluation_policies": list(POLICIES), "evaluation_families": ["E_more", "S_more"],
        "evaluation_modes": ["nominal", "challenge"], "evaluation_steps": 6,
        "evaluation_dependency": "ES", "evaluation_limits": "strict",
        "limits": {"strict": [20, 100, 100, .75], "loose": [20, 100, 100, .75]},
        "calibration_repeats": 4, "qualification_repeats": 2,
        "workers": 8, "cache_ttl_s": .25, "operation_timeout_s": .2,
        "request_iterations": 10000, "binding_iterations": 200000,
        "cpu_sampling_interval_s": .05, "post_decision_delay_s": .005,
        "readiness_successes": 3, "readiness_interval_s": .01,
        "readiness_timeout_s": 1.0, "probe_refresh_delay_s": .15,
        "scales": [1, 20, 10, .1],
    }
    for key, value in required.items():
        fail_if(plan.get(key) != value, "plan differs from the declared r07 design: "+key)
    for key, value in {"delay_s": .4, "active_steps": [2,3,4],
                       "target_by_family": {"E_more": "aE", "S_more": "aS"},
                       "active_versions": [1]}.items():
        fail_if(plan["challenge"].get(key) != value, "controlled disturbance plan differs: "+key)
    fail_if(plan["forecast_context"].get("prefix_errors") !=
            {"kind": "integer_range", "minimum": 0, "maximum": 20},
            "the single declared prefix-error domain differs")
    fail_if(plan["forecast_context"].get("rate_ops_s") != 40,
            "context load differs from the fixed load")
    fail_if(plan["forecast_context"].get("mutation_delay_hook_version") != "r04-post-decision-wait-v1",
            "unchanged service hook version differs")
    fail_if(plan["lifecycle_rule"].get("terminal_counts") != {
        "calibration_U1": {"observed": 39, "unexecuted_conditional": 216},
        "calibration_U2": {"observed": 165, "unexecuted_conditional": 90},
        "complete": {"observed": 255, "unexecuted_conditional": 0}}, "linked-series terminal counts differ")
    fail_if(plan["admission_rule"].get("schema") != "r07-admission-v1"
            or plan["admission_rule"].get("version_ids") != {"1": "U1", "2": "U2"},
            "version admission schema differs")
    hashes = {name: base.sha(HERE/name) for name in SOURCE_NAMES}
    fail_if(hashes["selector.py"] != plan["source_origin"]["selector.py_r04_sha256"],
            "the original multicriteria selector was changed")
    fail_if(hashes["service.py"] != plan["source_origin"]["service.py_r04_sha256"],
            "the original service implementation was changed")
    fail_if(base.sha(BASE_PATH) != plan["source_origin"]["analyzer_r02_sha256"],
            "independent raw measurement checker changed")
    for name in ("measurement.py", "service.py", "selector.py"):
        fail_if(base.sha(HERE/name) != plan["source_origin"]["r06_preserved_sha256"][name],
                "preserved r06 source differs: "+name)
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
    dataset = {"records": records, "manifest": manifest, "service_pid": next(iter(pids)),
               "hashes": {p.name: base.sha(p) for p in paths},
               "manifest_sha256": base.sha(folder/"run_manifest.json")}
    dataset["process_run_evidence"] = audit_process_lifecycle(dataset)
    return dataset


def process_identity_tuple(value):
    fields = ("boot_id", "pid_namespace_inode", "pid", "start_ticks")
    fail_if(not isinstance(value, dict) or set(value) != set(fields),
            "process identity has missing or extra components")
    try:
        parsed = uuid.UUID(value["boot_id"])
    except (ValueError, TypeError, AttributeError) as error:
        raise ValueError("invalid recorded boot ID") from error
    fail_if(str(parsed) != value["boot_id"], "boot ID is not canonical")
    fail_if(any(type(value[key]) is not int or value[key] <= 0 for key in fields[1:]),
            "process identity requires positive integer namespace/PID/start ticks")
    return tuple(value[key] for key in fields)


def audit_process_lifecycle(dataset):
    manifest, rows = dataset["manifest"], dataset["records"]
    fail_if(manifest.get("run_status") != "completed", "measured stage is not marked completed")
    stage_id = manifest.get("stage_instance_id")
    try:
        parsed = uuid.UUID(stage_id)
    except (ValueError, TypeError, AttributeError) as error:
        raise ValueError("invalid measured-stage UUID") from error
    fail_if(str(parsed) != stage_id, "stage UUID is not canonical")
    first = process_identity_tuple(manifest.get("process_identity_start"))
    last = process_identity_tuple(manifest.get("process_identity_end"))
    fail_if(first != last, "service process identity changed within a measured stage")
    fail_if(manifest.get("process_start_method") != "spawn", "service start method differs")
    life = manifest.get("process_lifecycle")
    fail_if(not isinstance(life, dict), "missing process lifecycle evidence")
    names = ("launch_requested", "ready", "identity_start_recorded",
             "identity_end_recorded", "stop_requested", "stopped")
    ns = [life.get(name+"_ns") for name in names]
    fail_if(any(type(value) is not int or value < 0 for value in ns), "missing monotonic lifecycle marker")
    fail_if(any(left > right for left, right in zip(ns, ns[1:])), "process lifecycle markers are reordered")
    times = [time_value(life[name+"_utc"]) for name in names]
    fail_if(any(left > right for left, right in zip(times, times[1:])), "process lifecycle UTC markers are reordered")
    fail_if(time_value(manifest["started_utc"]) > times[0]
            or times[-1] > time_value(manifest["finished_utc"]), "process lifecycle outside stage timestamps")
    fail_if(life.get("exitcode") != 0 or life.get("alive_after_stop") is not False,
            "measured service did not stop cleanly")
    fail_if(ns[2] > rows[0]["metadata"]["begin_ns"] or rows[-1]["mask_update_ns"] > ns[3],
            "physical windows are outside recorded process identity interval")
    markers = []
    for row in rows:
        fail_if(row.get("stage_instance_id") != stage_id
                or row.get("process_identity") != manifest["process_identity_start"],
                "episode process/stage identity differs from manifest")
        meta = row["metadata"]
        fail_if(meta.get("pid") != first[2] or row["server"]["metadata"].get("pid") != first[2],
                "service metadata PID differs from recorded compound identity")
        begins = [e for e in row["server"]["events"] if e["event"] == "episode_begin"]
        fail_if(len(begins) != 1, "episode must have exactly one server begin event")
        reset_ns = meta.get("begin_ns")
        fail_if(type(reset_ns) is not int or not (ns[2] <= reset_ns <= begins[0]["monotonic_ns"]
                                                <= row["start_ns"] <= row["mask_update_ns"] <= ns[3]),
                "episode reset/begin/window markers are out of order")
        fail_if(meta.get("generation") != 0 or meta.get("ready") is not True,
                "reset did not establish the fixed initial generation")
        fail_if(not (times[2] <= time_value(row["utc_completed"]) <= times[3]),
                "episode UTC completion outside process observation interval")
        markers.append({"episode_id": row["id"], "reset_marker_ns": reset_ns,
                        "server_episode_begin_ns": begins[0]["monotonic_ns"],
                        "scheduled_start_ns": row["start_ns"], "observation_end_ns": row["mask_update_ns"]})
    return {"stage_instance_id": stage_id, "process_identity": manifest["process_identity_start"],
            "process_lifecycle": life, "identity_unchanged_within_stage": True,
            "numeric_pid_alone_is_not_identity": True,
            "begin_ns_meaning": "episode reset marker; not OS process birth", "episode_markers": markers}


def check_stage_separation(datasets):
    """Ordered mapping may span the shared pilot and either full or terminal cycles."""
    seen_ids, seen_requests, seen_hashes, seen_identity, seen_stage_uuid = set(), set(), set(), set(), set()
    previous = None
    for key, dataset in datasets.items():
        manifest = dataset["manifest"]
        if previous is not None:
            fail_if(time_value(previous["finished_utc"]) >= time_value(manifest["started_utc"]),
                    "measured stages overlap or are reordered")
        previous = manifest
        compound = process_identity_tuple(manifest["process_identity_start"])
        fail_if(compound in seen_identity, "the same compound service process identity was reused")
        seen_identity.add(compound)
        stage_id = manifest["stage_instance_id"]
        fail_if(stage_id in seen_stage_uuid, "measured-stage UUID was reused")
        seen_stage_uuid.add(stage_id)
        ids = {row["id"] for row in dataset["records"]}
        fail_if(len(ids) != len(dataset["records"]) or bool(ids & seen_ids), "stage episode IDs intersect")
        seen_ids |= ids
        requests = set()
        for row in dataset["records"]:
            requests.update(e["request_id"] for e in row["server"]["events"] if "request_id" in e)
            requests.update(op["request_id"] for op in row["operations"])
            requests.update(call["request_id"] for op in row["operations"] for call in op["calls"] if "request_id" in call)
        fail_if(bool(requests & seen_requests), "request IDs intersect across data stages")
        seen_requests |= requests
        hashes = set(dataset["hashes"].values())
        fail_if(len(hashes) != len(dataset["hashes"]) or bool(hashes & seen_hashes), "episode archive reused across stages")
        seen_hashes |= hashes


def independent_context_match(expected, observed):
    """Only the named prefix_errors field accepts a range declaration."""
    fail_if(not isinstance(expected, dict) or not isinstance(observed, dict) or not expected,
            "expected and observed contexts must be mappings")
    reasons = []
    for key in sorted(set(expected) | set(observed)):
        if key not in expected or key not in observed:
            reasons.append(key)
        elif key == "prefix_errors":
            rule = expected[key]
            fail_if(rule != {"kind": "integer_range", "minimum": 0, "maximum": 20},
                    "unexpected prefix-error domain rule")
            if type(observed[key]) is not int or not 0 <= observed[key] <= 20:
                reasons.append(key)
        elif type(observed[key]) is not type(expected[key]) or observed[key] != expected[key]:
            reasons.append(key)
    return not reasons, reasons


class ForecastBuildIneligible(ValueError):
    """A complete valid calibration cannot form U; not a raw-audit failure."""


def calibration_assessment(rows):
    fail_if(len(rows) != 36, "calibration requires the complete 36-window schedule")
    fail_if(Counter((r["action"], r["dependency"], r["repeat"]) for r in rows)
            != Counter((a, dep, rep) for a in ACTIONS for dep in DEPENDENCIES for rep in range(4)),
            "calibration factor cells differ")
    issues = []
    for row in rows:
        fail_if(len(row["X"]) != 4, "calibration must have four metric components")
        if not row["context_match"]:
            issues.append({"kind": "context_outside_domain", "episode_id": row["id"],
                           "spent_errors": row["spent_errors"],
                           "context_mismatch_reasons": row["context_mismatch_reasons"]})
        undefined = [j for j, value in enumerate(row["X"])
                     if value is None or isinstance(value, bool) or not math.isfinite(value)]
        if undefined:
            issues.append({"kind": "undefined_metric", "episode_id": row["id"], "components": undefined})
        fail_if(any(value is not None and not isinstance(value, bool) and math.isfinite(value) and value < 0
                    for value in row["X"]), "negative reconstructed metric")
    return {"calibration_complete_windows": len(rows), "forecast_build_eligible": not issues,
            "terminal_calibration": bool(issues), "eligibility_issues": issues,
            "forecast_build_refusal": ("calibration contains out-of-domain context or undefined metric; no selective deletion or freeze"
                                       if issues else None)}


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
    if policy in ("readmit", "no_readmit"):
        if not comparable:
            reason = "context_mismatch_no_historical_update"
        elif any(undefined) or any(v is True for v in exceeds):
            after[action] = False
            revoked = before[action]
            reason = "selected_metric_undefined" if any(undefined) else "selected_forecast_exceeded"
        else:
            reason = "selected_forecast_not_exceeded"
    else:
        reason = {"keep": "fixed_preservation_no_mask_update",
                  "fixed": "fixed_action_no_mask_update"}[policy]
    return after, reason, revoked, undefined, exceeds


def reconstruct_episode(row, plan, frozen):
    # The old independent checker validates unchanged HTTP, timing, budget and
    # metric definitions. Only its archived policy/reference interface is adapted
    # in a COPY; r07 choice, context, disturbance and history are checked below.
    adapted = dict(row)
    adapted_spec = dict(row["spec"])
    if adapted_spec["policy"] in ("readmit", "no_readmit"):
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
    comparable, reasons = independent_context_match(expected_context, context)
    effective = {a: before[a] and comparable for a in ACTIONS}
    check(row["context_expected"] == expected_context, "forecast expected context differs from plan")
    check(row["context_observed"] == context, "observed context differs from raw prefix/service data")
    check(row["context_match"] is comparable and row["context_mismatch_reasons"] == reasons,
          "context comparison differs")
    check(row["forecast_check_comparable"] is comparable, "comparable forecast flag differs")
    check(row["V_effective"] == effective, "effective mask differs from historical mask and context gate")
    policy, action = result["policy"], result["action"]
    if policy in ("readmit", "no_readmit"):
        check(frozen is not None, "algorithmic policy without frozen forecast")
        expected_decision = independent_decision(frozen["by_load"][row["spec"]["load"]], result["limits"],
                                                 row["spec"]["family"], plan["scales"], effective)
        for key, value in expected_decision.items():
            check(row["decision"].get(key) == value, "independent r07 decision differs: "+key)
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
                  utc_completed=row["utc_completed"], forecast_version_id=row["forecast_version_id"],
                  admission_sha256=row["admission_sha256"],
                  parent_evaluation_manifest_sha256=row["parent_evaluation_manifest_sha256"],
                  parent_admission_sha256=row["parent_admission_sha256"],
                  parent_snapshot_sha256=row["parent_snapshot_sha256"],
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
    expected_request = (.4 if spec["cycle"] == 1 and spec["mode"] == "challenge" and spec.get("trajectory_step") in (2,3,4) else 0.0)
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
    eligibility = calibration_assessment(rows)
    if not eligibility["forecast_build_eligible"]:
        raise ForecastBuildIneligible(eligibility["forecast_build_refusal"])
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


def check_frozen(data, plan, source_hashes, dataset, rows, cycle, prior=None):
    frozen = base.load_json(data/"forecasts.json")
    expected = {"cycle": cycle, **version_metadata(data, cycle, prior), "plan_sha256": base.sha(HERE/"plan.json"),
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
            context = row["context_match"]
            passed = context and not any(undefined) and not any(v is True for v in exceeded)
            checks.append({"id": row["id"], "context_match": context, "spent_errors": row["spent_errors"],
                           "X": row["X"], "undefined_components": undefined,
                           "exceedance_components": exceeded, "passed": passed})
        mask[action] = all(item["passed"] for item in checks)
        details[action] = {"observations": 6, "passed_count": sum(item["passed"] for item in checks),
                           "qualified": mask[action], "checks": checks}
    return {"V_qualified": mask, "by_action": details}


def check_qualification(data, plan, source_hashes, dataset, rows, frozen, cycle, prior=None):
    qualified = base.load_json(data/"qualification.json")
    expected = {**recompute_qualification(rows, frozen), "cycle": cycle, **version_metadata(data, cycle, prior),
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


def history_keys():
    return ["|".join((family, mode, policy)) for family in ("E_more", "S_more")
            for mode in ("nominal", "challenge") for policy in POLICIES]


def version_metadata(data, cycle, prior=None):
    """Version identity includes parent provenance even before new calibration."""
    result = {"forecast_version_id": None if cycle == 0 else f"U{cycle}",
              "parent_evaluation_manifest_sha256": None, "parent_admission_sha256": None, "parent_snapshot_sha256": None}
    if cycle == 2:
        fail_if(prior is None or prior.get("status") != "evaluation_complete",
                "U2 requires a completely audited U1 evaluation")
        parent = data.parent/"cycle01"
        result.update(parent_evaluation_manifest_sha256=base.sha(parent/"evaluation"/"run_manifest.json"),
                      parent_admission_sha256=base.sha(parent/"admission.json"))
        result["parent_snapshot_sha256"] = hashlib.sha256(json.dumps(parent_snapshot(data, prior),
            sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest()
        fail_if(result["parent_evaluation_manifest_sha256"] != prior["datasets"]["cycle01/evaluation"]["manifest_sha256"],
                "parent evaluation changed after its independent audit")
    return result


def parent_snapshot(data, prior):
    """Receipt values come from the already reconstructed parent, never a new fit."""
    fail_if(prior is None or prior.get("status") != "evaluation_complete", "missing complete parent history")
    parent = data.parent/"cycle01"
    dataset = prior["datasets"]["cycle01/evaluation"]
    manifest = dataset["manifest"]
    frozen, qualified, admission = prior["frozen"], prior["qualified"], prior["admission"]
    fail_if(admission is None, "parent has no independently checked admission")
    return {"cycle": 1, "forecast_version_id": "U1",
            "forecast_sha256": base.sha(parent/"forecasts.json"), "forecast_created_utc": frozen["created_utc"],
            "qualification_sha256": base.sha(parent/"qualification.json"), "qualification_created_utc": qualified["created_utc"],
            "admission_sha256": base.sha(parent/"admission.json"), "admission_created_utc": admission["created_utc"],
            "evaluation_manifest_sha256": dataset["manifest_sha256"],
            "evaluation_started_utc": manifest["started_utc"], "evaluation_finished_utc": manifest["finished_utc"],
            "evaluation_episode_sha256": dataset["hashes"],
            "evaluation_episode_times": {r["id"]: {"utc_completed": r["utc_completed"], "mask_update_ns": r["mask_update_ns"]}
                                         for r in dataset["records"]},
            "final_historical_masks": prior["final_masks"]}


def expected_admission(data, plan, source_hashes, cycle, frozen, qualified, prior=None):
    fail_if(cycle not in (1, 2), "only U1 and U2 have admissions")
    q = qualified["V_qualified"]
    fail_if(not valid_mask(q), "qualification has invalid mask")
    parent = parent_snapshot(data, prior) if cycle == 2 else None
    histories = {}
    for key in history_keys():
        policy = key.split("|")[2]
        old_rows = ([] if prior is None else sorted(
            [r for r in prior["rows"]["cycle01/evaluation"] if r["history_key"] == key],
            key=lambda r: r["trajectory_step"]))
        if cycle == 2:
            fail_if(len(old_rows) != 6, "parent own history is incomplete: "+key)
        last = old_rows[-1] if old_rows else None
        terminal = dict(last["V_after"]) if last else None
        initial = ({a: q[a] and terminal[a] for a in ACTIONS}
                   if cycle == 2 and policy == "no_readmit" else dict(q))
        def revoked(kind):
            return {a: [r["id"] for r in old_rows if r["action"] == a and r["mask_revoked"]
                        and r["mask_update_reason"] == kind] for a in ACTIONS}
        histories[key] = {
            "V_initial": initial, "own_terminal_mask": terminal,
            "previous_own_episode_id": last["id"] if last else None,
            "previous_mask_update_ns": last["mask_update_ns"] if last else None,
            "previous_own_episode_completed_utc": last["utc_completed"] if last else None,
            "parent_qualification_mask": dict(prior["qualified"]["V_qualified"]) if last else None,
            "parent_numeric_revocation_episode_ids_by_action": revoked("selected_forecast_exceeded"),
            "parent_undefined_revocation_episode_ids_by_action": revoked("selected_metric_undefined"),
        }
    return {"schema": "r07-admission-v1", "cycle": cycle, "forecast_version_id": f"U{cycle}",
            "lineage_status": "initial_version" if cycle == 1 else "linked_prior_version",
            "plan_sha256": base.sha(HERE/"plan.json"), "protocol_sha256": base.sha(HERE/"PROTOCOL_RU.md"),
            "registration_sha256": base.sha(HERE/"registration.json"), "code_sha256": source_hashes,
            "forecast_sha256": base.sha(data/"forecasts.json"), "forecast_created_utc": frozen["created_utc"],
            "qualification_sha256": base.sha(data/"qualification.json"), "qualification_created_utc": qualified["created_utc"],
            "rule": plan["admission_rule"], "parent": parent, "histories": histories}


def validate_admission_payload(admission, expected, frozen, qualified):
    fail_if(set(admission) != set(expected) | {"created_utc"}, "admission fields differ from the registered schema")
    for key, value in expected.items():
        fail_if(admission.get(key) != value, "admission differs from new qualification or own immutable parent: "+key)
    created = time_value(admission["created_utc"])
    fail_if(created < time_value(frozen["created_utc"]) or created < time_value(qualified["created_utc"]),
            "admission predates new forecast or qualification")
    if admission["parent"]:
        fail_if(created <= time_value(admission["parent"]["evaluation_finished_utc"]),
                "new admission predates its parent evaluation")
    return admission


def check_admission(data, plan, source_hashes, cycle, frozen, qualified, prior=None):
    expected = expected_admission(data, plan, source_hashes, cycle, frozen, qualified, prior)
    return validate_admission_payload(base.load_json(data/"admission.json"), expected, frozen, qualified)


def old_cap_shadow(row, forecasts, plan, terminal):
    """This is a deterministic calculation on one factual U2 readmit input."""
    fail_if(row["cycle"] != 2 or row["policy"] != "readmit", "old-cap shadow is restricted to U2 readmit")
    fail_if(not valid_mask(terminal), "invalid own terminal U1 cap")
    historical = {a: row["V_before"][a] and terminal[a] for a in ACTIONS}
    effective = {a: historical[a] and row["context_match"] for a in ACTIONS}
    decision = independent_decision(forecasts, row["limits"], row["family"], plan["scales"], effective)
    return historical, effective, decision


def check_histories(rows, qualified, manifest, frozen, plan, admission, prior=None):
    keys = history_keys()
    fail_if(set(admission["histories"]) != set(keys), "admission history identities differ")
    histories = {key: dict(admission["histories"][key]["V_initial"]) for key in keys}
    previous = dict.fromkeys(keys, None)
    if prior is not None:
        for old in prior["rows"]["cycle01/evaluation"]:
            previous[old["history_key"]] = old
    seen_failures, seen_undefined = {key: set() for key in keys}, {key: set() for key in keys}
    trajectories, counts = [], Counter()
    for row in rows:
        key = "|".join((row["family"], row["mode"], row["policy"]))
        fail_if(row["history_key"] != key, "history key differs from family/mode/policy")
        prior_row = previous[key]
        counts[key] += 1
        fail_if(row["cycle"] != admission["cycle"] or row["forecast_version_id"] != admission["forecast_version_id"],
                "own history uses a different forecast version")
        initial = admission["histories"][key]["V_initial"]
        fail_if(row["V_before"] != histories[key], "foreign or lost historical state: "+row["id"])
        fail_if(row["trajectory_step"] != counts[key], "own trajectory step mismatch: "+row["id"])
        fail_if(row["previous_own_episode_id"] != (prior_row["id"] if prior_row else None)
                or row["previous_mask_update_ns"] != (prior_row["mask_update_ns"] if prior_row else None),
                "previous own observation link mismatch: "+row["id"])
        if prior_row:
            fail_if(prior_row["mask_update_ns"] > row["mask_before_ns"], "previous observation unavailable before decision")
            fail_if(time_value(prior_row["utc_completed"]) > time_value(row["utc_completed"]),
                    "own cross-version observations are reordered in UTC")
        fail_if(any(not row["V_before"][a] and row["V_after"][a] for a in ACTIONS),
                "readmission inside one version without a separate admission")
        row["version_transition"] = row["cycle"] == 2 and row["trajectory_step"] == 1
        shadow_effective = {a: initial[a] and row["context_match"] for a in ACTIONS}
        shadow = independent_decision(frozen["by_load"][row["load"]], row["limits"], row["family"], plan["scales"], shadow_effective)
        row["shadow_initial_mask_choice"] = shadow
        row["shadow_action"], row["shadow_reason"] = shadow["action"], shadow["reason"]
        algorithmic = row["policy"] in ("readmit", "no_readmit")
        row["shadow_action_differs"] = row["action"] != shadow["action"] if algorithmic else None
        row["shadow_reason_differs"] = row["reason"] != shadow["reason"] if algorithmic else None
        row["historical_mask_differs_from_initial"] = row["V_before"] != initial
        row["mask_effect_on_action_same_input"] = bool(algorithmic and row["shadow_action_differs"]
            and row["historical_mask_differs_from_initial"] and row["context_match"])
        if algorithmic and row["shadow_action_differs"]:
            fail_if(not row["mask_effect_on_action_same_input"], "initial-mask diagnostic changed without an in-domain mask change")
        for field in ("old_cap_mask", "old_cap_effective_mask", "old_cap_shadow_choice", "old_cap_shadow_action",
                      "old_cap_shadow_reason", "old_cap_shadow_action_differs", "old_cap_shadow_reason_differs"):
            row[field] = None
        row["old_cap_same_input_action_effect"] = False
        if row["cycle"] == 2 and row["policy"] == "readmit":
            terminal = admission["histories"][key]["own_terminal_mask"]
            cap, effective, choice = old_cap_shadow(row, frozen["by_load"][row["load"]], plan, terminal)
            row.update(old_cap_mask=cap, old_cap_effective_mask=effective, old_cap_shadow_choice=choice,
                       old_cap_shadow_action=choice["action"], old_cap_shadow_reason=choice["reason"],
                       old_cap_shadow_action_differs=row["action"] != choice["action"],
                       old_cap_shadow_reason_differs=row["reason"] != choice["reason"])
            row["old_cap_same_input_action_effect"] = bool(row["context_match"] and row["action"] != choice["action"]
                                                           and cap != row["V_before"])
            fail_if(row["old_cap_shadow_action_differs"] and not row["old_cap_same_input_action_effect"],
                    "old-cap action changed without a comparable mask change")
        row["selected_active_after_own_exceedance"] = row["action"] in seen_failures[key] and row["action"] != "a0"
        row["selected_active_after_own_undefined"] = row["action"] in seen_undefined[key] and row["action"] != "a0"
        own_prior_same_version = prior_row is not None and prior_row["cycle"] == row["cycle"]
        row["follows_own_revocation"] = bool(own_prior_same_version and prior_row["mask_revoked"])
        row["action_changed_after_own_revocation"] = bool(row["follows_own_revocation"] and prior_row["action"] != row["action"])
        if row["context_match"] and row["forecast"] is not None:
            if any(x is not None and x > u for x, u in zip(row["X"], row["forecast"])):
                seen_failures[key].add(row["action"])
            if any(row["undefined_components"]):
                seen_undefined[key].add(row["action"])
        histories[key] = dict(row["V_after"])
        previous[key] = row
        fields = ("id", "policy", "trajectory_step", "block", "family", "dependency", "repeat", "action", "reason", "baseline",
                  "V_before", "V_effective", "V_after", "context_match", "context_mismatch_reasons",
                  "X", "limits", "forecast", "forecast_exceedance_components", "undefined_components",
                  "mask_update_reason", "mask_revoked", "quality_violation", "new_budget_violation",
                  "preexisting_budget_violation", "selected_model_coverage", "mask_before_ns",
                  "decision_ns", "observation_complete_ns", "mask_update_ns", "previous_own_episode_id", "previous_mask_update_ns",
                  "cycle", "forecast_version_id", "admission_sha256", "utc_completed", "mode", "target_action", "disturbance", "history_key",
                  "selected_active_after_own_exceedance", "selected_active_after_own_undefined", "follows_own_revocation", "action_changed_after_own_revocation",
                  "spent_errors", "shadow_initial_mask_choice", "shadow_action", "shadow_reason", "shadow_action_differs",
                  "shadow_reason_differs", "historical_mask_differs_from_initial", "mask_effect_on_action_same_input", "version_transition",
                  "old_cap_mask", "old_cap_effective_mask", "old_cap_shadow_choice", "old_cap_shadow_action", "old_cap_shadow_reason",
                  "old_cap_shadow_action_differs", "old_cap_shadow_reason_differs", "old_cap_same_input_action_effect")
        record = {field: row[field] for field in fields}
        record.update(episode_id=row["id"], step=row["trajectory_step"], regime=row["mode"],
                      c_before=row["V_before"], c_after=row["V_after"], U=row["forecast"],
                      revoked_actions=[row["action"]] if row["mask_revoked"] else [],
                      challenge_assigned=row["disturbance"]["assigned"], challenge_applied=row["disturbance"]["applied"])
        trajectories.append(record)
    fail_if(set(counts) != set(keys) or any(count != 6 for count in counts.values()),
            "each of twelve own histories requires exactly six sequential steps per version")
    fail_if(manifest.get("final_historical_masks") != histories, "final manifest histories differ")
    return trajectories, histories


def summarize(rows):
    output = base.aggregate(rows)
    output.pop("reference_forecast_coverage", None)
    output["raw_forecast_comparison_diagnostic"] = output.pop("forecast_coverage")
    output["new_forecast_comparison_in_declared_context"] = base.rates([r for r in rows if r["context_match"]], "forecast")
    output["context_matches"] = sum(r["context_match"] for r in rows)
    output["context_mismatches"] = len(rows)-output["context_matches"]
    output["declared_prefix_error_domain"] = {"kind": "integer_range", "minimum": 0, "maximum": 20}
    output["observed_prefix_error_values"] = sorted(set(r["spent_errors"] for r in rows))
    output["positive_prefix_error_windows"] = sum(r["spent_errors"] > 0 for r in rows)
    output["outside_prefix_error_domain_windows"] = sum(not 0 <= r["spent_errors"] <= 20 for r in rows)
    output["observed_domain_is_not_uniform_coverage"] = True
    output["numerical_revocations"] = sum(r["mask_revoked"] and r["mask_update_reason"] == "selected_forecast_exceeded" for r in rows)
    output["undefined_revocations"] = sum(r["mask_revoked"] and r["mask_update_reason"] == "selected_metric_undefined" for r in rows)
    output["shadow_decision_calculations"] = sum("shadow_initial_mask_choice" in r for r in rows)
    output["shadow_action_differences_algorithmic_policies"] = sum(r.get("shadow_action_differs") is True for r in rows)
    output["same_input_within_version_mask_effect_on_action"] = sum(r.get("mask_effect_on_action_same_input", False) for r in rows)
    output["old_cap_shadow_calculations"] = sum(r.get("old_cap_shadow_choice") is not None for r in rows)
    output["old_cap_same_input_readmit_action_effects"] = sum(r.get("old_cap_same_input_action_effect", False) for r in rows)
    output["old_cap_first_own_U2_action_effects"] = sum(r.get("old_cap_same_input_action_effect", False) and r.get("trajectory_step") == 1 for r in rows)
    output["historical_revocations"] = sum(r["mask_revoked"] for r in rows)
    output["revoked_actions"] = dict(Counter(r["action"] for r in rows if r["mask_revoked"]))
    output["mask_update_reasons"] = dict(Counter(r["mask_update_reason"] for r in rows))
    output["selected_model_coverage"] = base.descriptive([r["selected_model_coverage"] for r in rows])
    output["challenge_assigned_windows"] = sum(r["disturbance"]["assigned"] for r in rows)
    output["challenge_applied_windows"] = sum(r["disturbance"]["applied"] for r in rows)
    output["actual_wait_seconds"] = base.descriptive([r["disturbance"]["actual_wait_s"] for r in rows
                                                      if r["disturbance"]["actual_wait_s"] is not None])
    output["successful_operations_fully_during_wait"] = sum(r["disturbance"]["successful_operations_fully_during_wait"] for r in rows)
    for key in ("selected_active_after_own_exceedance", "selected_active_after_own_undefined", "follows_own_revocation", "action_changed_after_own_revocation"):
        output[key] = sum(r.get(key, False) for r in rows)
    return output


def write_rows_csv(path, rows):
    keys = ["id", "cycle", "mode", "history_key", "policy", "trajectory_step", "block", "load", "family", "dependency", "repeat", "action", "reason",
            "baseline", "spent_errors", "total_errors", "residual_error_budget", "preexisting_budget_violation",
            "new_budget_violation", "total_budget_violation", "quality_violation", "forecast_exceedance",
            "context_match", "mask_revoked", "mask_update_reason", "selected_model_coverage", "valid_data",
            "target_action", "challenge_assigned", "challenge_applied", "prescribed_delay_s", "actual_wait_s",
            "successful_operations_fully_during_wait", "selected_active_after_own_exceedance", "selected_active_after_own_undefined",
            "follows_own_revocation", "action_changed_after_own_revocation", "shadow_action", "shadow_reason",
            "shadow_action_differs", "shadow_reason_differs", "historical_mask_differs_from_initial",
            "mask_effect_on_action_same_input", "forecast_version_id", "version_transition",
            "old_cap_shadow_action", "old_cap_shadow_reason", "old_cap_same_input_action_effect"]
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


def check_calibration_outcome(data, plan, source_hashes, dataset, rows, cycle, frozen, prior=None):
    outcome = base.load_json(data/"calibration_outcome.json")
    assessment = calibration_assessment(rows)
    expected = {**assessment, "cycle": cycle, **version_metadata(data, cycle, prior), "plan_sha256": base.sha(HERE/"plan.json"),
                "protocol_sha256": base.sha(HERE/"PROTOCOL_RU.md"),
                "registration_sha256": base.sha(HERE/"registration.json"),
                "code_sha256": source_hashes, "calibration_manifest_sha256": dataset["manifest_sha256"],
                "source_hashes": dataset["hashes"], "rule": plan["calibration_rule"],
                "lifecycle_status": "forecast_frozen" if assessment["forecast_build_eligible"] else "terminal_calibration_ineligible",
                "forecast_sha256": base.sha(data/"forecasts.json") if frozen is not None else None}
    for key, value in expected.items():
        fail_if(outcome.get(key) != value, "calibration outcome differs from independent complete-set assessment: "+key)
    created = time_value(outcome["created_utc"])
    fail_if(created < time_value(dataset["manifest"]["finished_utc"]), "calibration outcome predates its full data")
    if assessment["forecast_build_eligible"]:
        fail_if(frozen is None, "eligible calibration outcome lacks its frozen forecast")
        fail_if(time_value(frozen["created_utc"]) > created, "calibration outcome predates its frozen forecast")
    else:
        require_no_terminal_downstream(data)
    return outcome


def require_no_terminal_downstream(data):
    state = {name: (data/name).exists() for name in ("forecasts.json", "qualification.json", "admission.json", "qualification", "evaluation")}
    if data.name == "cycle01":
        state["whole_U2"] = (data.parent/"cycle02").exists()
    fail_if(any(state.values()), "terminal calibration has forbidden later outputs: "+str(state))
    return state


def audit_stage_payload(data, stage, plan, source_hashes, cycle, registration,
                        frozen=None, qualified=None, admission=None, prior=None):
    dataset = checked_stage(data, stage, plan, source_hashes, cycle, registration)
    forecast_hash = base.sha(data/"forecasts.json") if stage in ("qualification", "evaluation") else None
    qualification_hash = base.sha(data/"qualification.json") if stage == "evaluation" else None
    admission_hash = base.sha(data/"admission.json") if stage == "evaluation" else None
    metadata = {**version_metadata(data, cycle, prior), "forecast_sha256": forecast_hash,
                "qualification_sha256": qualification_hash, "admission_sha256": admission_hash}
    for key, value in metadata.items():
        fail_if(key not in dataset["manifest"] or dataset["manifest"][key] != value,
                stage+": stage forecast/qualification/admission/parent provenance differs: "+key)
    if stage in ("qualification", "evaluation"):
        fail_if(frozen is None or time_value(frozen["created_utc"]) > time_value(dataset["manifest"]["started_utc"]),
                stage+": stage began before its new forecast freeze")
    if stage == "evaluation":
        fail_if(qualified is None or time_value(qualified["created_utc"]) > time_value(dataset["manifest"]["started_utc"]),
                "evaluation began before separate new qualification freeze")
        fail_if(admission is None or time_value(admission["created_utc"]) > time_value(dataset["manifest"]["started_utc"]),
                "evaluation began before explicit immutable admission")
    for row in dataset["records"]:
        for key, value in metadata.items():
            fail_if(key not in row or row[key] != value, stage+": episode version provenance differs: "+key)
        if stage != "evaluation":
            fail_if(row["V_before"] != empty_mask() or row["V_after"] != empty_mask()
                    or row["history_key"] is not None or row["previous_own_episode_id"] is not None
                    or row["previous_mask_update_ns"] is not None,
                    stage+": fixed calibration/qualification episode unexpectedly carries policy history")
    rows = reconstruct_stage(dataset, plan, frozen)
    trajectories, final_masks = None, None
    if stage == "evaluation":
        trajectories, final_masks = check_histories(rows, qualified, dataset["manifest"], frozen, plan, admission, prior)
    return dataset, rows, trajectories, final_masks


def functional_history_outcomes(rows, initial_mask):
    """Finite observed chains; no unexecuted action is assigned a physical X."""
    ordered = sorted(rows, key=lambda row: row["trajectory_step"])
    fail_if(len(ordered) != 6, "functional history requires six recorded own decisions")
    chains = []
    for index, row in enumerate(ordered):
        if not row["mask_revoked"]:
            continue
        following = ordered[index+1:]
        trigger = ("undefined" if row["mask_update_reason"] == "selected_metric_undefined" else "numerical")
        numerical_components = [j for j, (value, upper) in enumerate(zip(row["X"], row["forecast"]))
                                if value is not None and value > upper]
        undefined_components = [j for j, flag in enumerate(row["undefined_components"]) if flag]
        qualified_before = initial_mask[row["action"]] and row["V_before"][row["action"]]
        chain = bool(qualified_before and row["context_match"] and following)
        controlled = row["disturbance"]["applied"] and row["action"] == row["target_action"]
        next_row = following[0] if following else None
        chains.append({
            "trigger_episode_id": row["id"], "trigger_step": row["trajectory_step"], "action": row["action"],
            "trigger_kind": trigger, "numerically_exceeded_components": numerical_components,
            "undefined_components": undefined_components, "qualified_before_trigger": bool(qualified_before),
            "context_match": row["context_match"], "active_action": row["action"] != "a0",
            "challenge_assigned": row["disturbance"]["assigned"], "challenge_applied": row["disturbance"]["applied"],
            "controlled_target_action": bool(controlled), "own_followup_present": bool(following),
            "full_observed_chain": chain,
            "next_own_episode_id": next_row["id"] if next_row else None,
            "next_own_action": next_row["action"] if next_row else None,
            "next_initial_mask_shadow_action": next_row["shadow_action"] if next_row else None,
            "next_initial_mask_shadow_reason": next_row["shadow_reason"] if next_row else None,
            "next_same_input_mask_effect_on_action": next_row["mask_effect_on_action_same_input"] if next_row else False,
            "later_same_input_mask_effect_episode_ids": [r["id"] for r in following if r["mask_effect_on_action_same_input"]],
            "later_executed_same_action": [r["id"] for r in following if r["action"] == row["action"]],
        })
    def chain_flag(kind, active=False, controlled=False):
        return any(c["full_observed_chain"] and c["trigger_kind"] == kind
                   and (not active or c["active_action"]) and (not controlled or c["controlled_target_action"])
                   for c in chains)
    return {
        "history_key": ordered[0]["history_key"], "cycle": ordered[0]["cycle"],
        "family": ordered[0]["family"], "mode": ordered[0]["mode"], "policy": ordered[0]["policy"],
        "initial_qualified_mask": initial_mask, "own_decisions": len(ordered),
        "planned_delay_opportunities": sum(r["disturbance"]["assigned"] for r in ordered),
        "actually_applied_delays": sum(r["disturbance"]["applied"] for r in ordered),
        "numerical_revocations": sum(c["trigger_kind"] == "numerical" for c in chains),
        "undefined_revocations": sum(c["trigger_kind"] == "undefined" for c in chains),
        "full_numerical_revocation_chain_observed": chain_flag("numerical"),
        "full_undefined_revocation_chain_observed": chain_flag("undefined"),
        "full_active_numerical_chain_observed": chain_flag("numerical", active=True),
        "full_controlled_target_numerical_chain_observed": chain_flag("numerical", active=True, controlled=True),
        "full_controlled_target_undefined_chain_observed": chain_flag("undefined", active=True, controlled=True),
        "same_input_mask_effect_on_action_observed": any(r["mask_effect_on_action_same_input"] for r in ordered),
        "subsequent_same_input_mask_effect_episode_ids": [r["id"] for r in ordered
                                                          if r["trajectory_step"] > 1 and r["mask_effect_on_action_same_input"]],
        "revocation_followup_chains": chains,
        "shadow_is_physical_observation": False,
        "interpretation": "same-input deterministic effect of historical eligibility, not counterfactual QoS or attacker outcome",
    }


def common_report(plan, source_hashes, registration):
    return {"audit_passed": True, "raw_audit_passed": True, "raw_reconstruction_matches": True,
            "analysis_sha256": base.sha(Path(__file__)), "raw_analysis_sha256": base.sha(BASE_PATH),
            "plan_sha256": base.sha(HERE/"plan.json"), "protocol_sha256": base.sha(HERE/"PROTOCOL_RU.md"),
            "registration_sha256": base.sha(HERE/"registration.json"), "source_commit": registration["commit"],
            "source_sha256": source_hashes, "post_outcome_accounting_correction": False,
            "limitations": ["Declared e domain is an application domain, not evidence of uniform forecast coverage.",
                            "Actual e changes both the residual budget and possibly queue/cache state; no conditional independence is asserted.",
                            "Six dependent own decisions per history are not six iid realizations.",
                            "Two linked forecast versions share one execution environment; they are not independent cycles or hardware.",
                            "Physical service state resets every window; only its own information mask carries.",
                            "Controlled postdecision wait tests a reaction, not natural failure frequencies.",
                            "Observed predecision context is limited and does not guarantee postdecision invariance.",
                            "Bounded CPU endpoint is non-discriminating.",
                            "Historical qualification is a finite check, not a probability guarantee.",
                            "Old-cap readmit shadow choices use the identical factual input and have no physical outcomes.",
                            "A changed shadow action is a whole-mask admission effect, not an isolated-bit or QoS causal claim.",
                            "Only first-own U2 choices enter the two-history primary readmission endpoint; later choices are secondary.",
                            "U2 has no prescribed waits; the challenge label records inherited U1 exposure only."],
            "raw_checker_adapter": "Copied r02 policy/reference interface; unchanged raw HTTP/timing/budget checks; independent r07 domain, choice, disturbance, qualification, lifecycle and history audit."}


def stage_report(common, stage, cycle, dataset, rows, frozen=None, qualified=None):
    return {**common, "stage": stage, "cycle": cycle, "windows": len(rows),
            "stage_manifest_sha256": dataset["manifest_sha256"], "episode_sha256": dataset["hashes"],
            "started_utc": dataset["manifest"]["started_utc"], "finished_utc": dataset["manifest"]["finished_utc"],
            "process_run_evidence": dataset["process_run_evidence"],
            "forecast_sha256": dataset["manifest"].get("forecast_sha256"),
            "qualification_sha256": dataset["manifest"].get("qualification_sha256"),
            "admission_sha256": dataset["manifest"].get("admission_sha256"),
            "forecast_version_id": dataset["manifest"].get("forecast_version_id"),
            "parent_evaluation_manifest_sha256": dataset["manifest"].get("parent_evaluation_manifest_sha256"),
            "parent_admission_sha256": dataset["manifest"].get("parent_admission_sha256"),
            "parent_snapshot_sha256": dataset["manifest"].get("parent_snapshot_sha256"),
            "overall": summarize(rows),
            "by_action": {a: summarize([r for r in rows if r["action"] == a]) for a in ACTIONS}}


def write_stage_report(root, key, report, rows, trajectories=None, histories=None):
    folder = root/key
    folder.mkdir(parents=True, exist_ok=True)
    base.write_json(folder/"episodes.json", rows)
    write_rows_csv(folder/"episodes.csv", rows)
    base.write_json(folder/"summary.json", report)
    if trajectories is not None:
        base.write_json(folder/"trajectories.json", trajectories)
    if histories is not None:
        base.write_json(folder/"history_outcomes.json", histories)


def evaluate_readmission_history(old_rows, new_rows, old_qualified, new_qualified, terminal):
    """Strict first-own U2 endpoint, plus explicitly separate secondary events."""
    old = sorted(old_rows, key=lambda r: r["trajectory_step"])
    new = sorted(new_rows, key=lambda r: r["trajectory_step"])
    fail_if(len(old) != 6 or len(new) != 6, "readmission endpoint needs both complete own histories")
    key, target = old[0]["history_key"], old[0]["target_action"]
    fail_if(any(r["history_key"] != key for r in old+new) or new[0]["policy"] != "readmit",
            "readmission endpoint mixes histories or uses the no-readmission control")
    fail_if([r["trajectory_step"] for r in old] != list(range(1,7))
            or [r["trajectory_step"] for r in new] != list(range(1,7))
            or any(r["cycle"] != 1 for r in old) or any(r["cycle"] != 2 for r in new),
            "readmission endpoint uses missing, duplicate or wrong-version steps")
    numeric = [r for r in old if r["action"] == target and r["mask_revoked"]
               and r["mask_update_reason"] == "selected_forecast_exceeded"]
    controlled = [r for r in numeric if old_qualified[target] and r["V_before"][target]
                  and not r["V_after"][target] and r["context_match"] and r["disturbance"]["applied"]
                  and r["disturbance"]["actual_wait_s"] is not None
                  and r["disturbance"]["actual_wait_s"] >= .4
                  and all(type(x) in (int, float) and math.isfinite(x) for x in r["X"])
                  and r["forecast"] is not None and r["X"][3] > r["forecast"][3]]
    first = new[0]
    conditions = {
        "old_target_initially_qualified": bool(old_qualified[target]),
        "own_controlled_X4_exceedance_with_all_metrics_defined": bool(controlled),
        "own_target_terminal_U1_bit_closed": terminal[target] is False,
        "new_target_separately_qualified": bool(new_qualified[target]),
        "new_baseline_separately_qualified": bool(new_qualified["a0"]),
        "new_target_admitted_at_first_own_U2_decision": first["V_before"][target] is True,
        "new_baseline_admitted_at_first_own_U2_decision": first["V_before"]["a0"] is True,
        "first_own_U2_context_matches": first["context_match"] is True,
        "first_own_U2_physically_executes_old_target": first["action"] == target,
        "same_input_old_cap_excludes_target": first["old_cap_mask"][target] is False,
        "same_input_old_cap_changes_first_action": first["old_cap_same_input_action_effect"] is True,
    }
    strict = all(conditions.values())
    reopened = [a for a in ACTIONS if not terminal[a] and first["V_before"][a]]
    primary = old[0]["mode"] == "challenge"
    def trigger_record(row):
        return {"episode_id": row["id"], "step": row["trajectory_step"], "X": row["X"], "U": row["forecast"],
                "X4": row["X"][3], "U4": row["forecast"][3],
                "actual_wait_s": row["disturbance"]["actual_wait_s"], "utc_completed": row["utc_completed"]}
    late = [r["id"] for r in new[1:] if r["action"] == target and r["context_match"]]
    return {"history_key": key, "family": old[0]["family"], "inherited_mode": old[0]["mode"],
            "policy": "readmit", "primary_history": primary, "target_action": target,
            "strict_primary_positive": bool(primary and strict), "all_strict_chain_conditions_met": strict,
            "conditions": conditions, "unmet_conditions": [key for key, value in conditions.items() if not value],
            "own_controlled_X4_trigger_observations": [trigger_record(r) for r in controlled],
            "own_other_numeric_target_revocation_episode_ids": [r["id"] for r in numeric if r not in controlled],
            "own_undefined_target_revocation_episode_ids": [r["id"] for r in old if r["action"] == target
                and r["mask_revoked"] and r["mask_update_reason"] == "selected_metric_undefined"],
            "old_qualified_mask": old_qualified, "own_terminal_U1_mask": terminal, "new_qualified_mask": new_qualified,
            "new_initial_mask": first["V_before"], "reopened_actions_in_new_version": reopened,
            "openings_after_old_negative_qualification": [a for a in reopened if not old_qualified[a]],
            "first_own_U2_episode_id": first["id"], "first_own_U2_action": first["action"],
            "first_own_U2_reason": first["reason"], "first_own_U2_actual_e": first["spent_errors"],
            "first_own_U2_limits": first["limits"], "first_own_U2_old_cap_mask": first["old_cap_mask"],
            "first_own_U2_old_cap_choice": first["old_cap_shadow_choice"],
            "late_U2_target_selection_episode_ids": late,
            "late_readmission_after_controlled_revocation_episode_ids": late if controlled and not terminal[target]
                and new_qualified[target] else [],
            "all_U2_old_cap_action_effect_episode_ids": [r["id"] for r in new if r["old_cap_same_input_action_effect"]],
            "mask_effect_attribution": "whole newly admitted mask; not an isolated target bit",
            "counterfactual_QoS_observed": False}


def readmission_report(cycles, fully_accounted):
    prior, current = cycles.get(1), cycles.get(2)
    complete = bool(prior and current and prior["status"] == current["status"] == "evaluation_complete")
    report = {"primary_planned_histories": 2, "primary_denominator": "two inherited challenge/readmit histories",
              "primary_endpoint": "first own U2 physical target choice after own controlled defined X4>U4 revocation, with same-input old-cap action difference",
              "both_version_evaluations_complete": complete, "assigned_lifecycle_fully_accounted": fully_accounted,
              "strict_primary_positive_histories": 0 if complete or fully_accounted else None,
              "primary_outcomes_observed_or_terminal": 2 if complete or fully_accounted else 0,
              "secondary_histories": {}, "primary_histories": {},
              "shadow_has_physical_outcomes": False,
              "interpretation": "finite observed version-admission functionality; no statistical superiority, unmeasured QoS, natural fault rate or production guarantee"}
    if not complete:
        terminal = next((number for number, result in cycles.items() if result["terminal_calibration"]), None)
        state = "terminal_calibration_U"+str(terminal) if terminal else "pending_complete_linked_evaluation"
        for family in ("E_more", "S_more"):
            key = family+"|challenge|readmit"
            report["primary_histories"][key] = {"history_key": key, "status": state,
                "strict_primary_positive": False if fully_accounted else None,
                "physical_first_U2_target_choice_observed": False}
        return report
    old_rows, new_rows = prior["rows"]["cycle01/evaluation"], current["rows"]["cycle02/evaluation"]
    for key in history_keys():
        if not key.endswith("|readmit"):
            continue
        history = evaluate_readmission_history([r for r in old_rows if r["history_key"] == key],
            [r for r in new_rows if r["history_key"] == key], prior["qualified"]["V_qualified"],
            current["qualified"]["V_qualified"], prior["final_masks"][key])
        target = "primary_histories" if history["primary_history"] else "secondary_histories"
        report[target][key] = history
    report["strict_primary_positive_histories"] = sum(h["strict_primary_positive"] for h in report["primary_histories"].values())
    report["primary_negative_histories"] = 2-report["strict_primary_positive_histories"]
    report["late_primary_target_selection_episodes"] = sum(len(h["late_readmission_after_controlled_revocation_episode_ids"])
        for h in report["primary_histories"].values())
    return report


def verify_cycle_transition(prior, next_calibration):
    fail_if(prior.get("status") != "evaluation_complete" or prior.get("terminal_calibration"),
            "U2 cannot start without complete U1 evaluation; terminal U1 ends the whole linked series")
    fail_if(time_value(prior["closed_utc"]) >= time_value(next_calibration["manifest"]["started_utc"]),
            "new U2 calibration started before complete parent evaluation")


def audit_cycle(data_root, cycle, limit, plan, hashes, registration, common, prior=None):
    data = data_root/f"cycle{cycle:02d}"
    allowed = {"calibration", "qualification", "evaluation", "forecasts.json", "qualification.json", "calibration_outcome.json", "admission.json"}
    if data.exists():
        fail_if(any(path.name not in allowed for path in data.iterdir()), "unexpected version artifact")
    result = {"cycle": cycle, "status": "not_started", "terminal_calibration": False,
              "outcome_recorded": False, "closed_utc": None, "datasets": {}, "reports": {}, "rows": {},
              "trajectories": {}, "history_outcomes": {}, "frozen": None, "qualified": None,
              "admission": None, "final_masks": None}
    if cycle == 2 and prior and prior["terminal_calibration"]:
        fail_if(data.exists(), "terminal U1 forbids every U2 artifact, including an empty directory")
        result["status"] = "not_started_due_to_terminal_parent_calibration"
        return result
    if not (data/"calibration").exists():
        fail_if(data.exists() and any(data.iterdir()), "version has artifacts without its calibration")
        return result
    dataset, rows, _, _ = audit_stage_payload(data, "calibration", plan, hashes, cycle, registration, prior=prior)
    if cycle == 2:
        verify_cycle_transition(prior, dataset)
    key = f"cycle{cycle:02d}/calibration"
    result["datasets"][key], result["rows"][key] = dataset, rows
    assessment = calibration_assessment(rows)
    frozen = qualified = outcome = admission = None
    if assessment["forecast_build_eligible"]:
        forecasts = recompute_forecasts(rows, plan)
        if (data/"forecasts.json").exists():
            frozen = check_frozen(data, plan, hashes, dataset, rows, cycle, prior)
            fail_if(not (data/"calibration_outcome.json").exists(), "forecast lacks immutable calibration outcome")
    else:
        forecasts = None
        require_no_terminal_downstream(data)
    if (data/"calibration_outcome.json").exists():
        outcome = check_calibration_outcome(data, plan, hashes, dataset, rows, cycle, frozen, prior)
        result["outcome_recorded"] = True
    result["frozen"] = frozen
    report = stage_report(common, "calibration", cycle, dataset, rows)
    report.update(assessment)
    report.update(calibration_outcome_recorded=outcome is not None,
                  calibration_outcome_sha256=base.sha(data/"calibration_outcome.json") if outcome else None,
                  calibration_outcome=outcome, prospective_forecasts_from_raw=forecasts,
                  frozen_forecast_present=frozen is not None,
                  frozen_forecast_sha256=base.sha(data/"forecasts.json") if frozen else None,
                  forecast_comparison_interpretation="Calibration maxima are prospective construction inputs, not validation outcomes.")
    result["reports"][key] = report
    if not assessment["forecast_build_eligible"]:
        result.update(status="terminal_calibration_ineligible", terminal_calibration=True,
                      closed_utc=outcome["created_utc"] if outcome else None)
        report.update(lifecycle_status="terminal_calibration_ineligible", later_stages_absent_after_terminal=require_no_terminal_downstream(data))
        return result
    result["status"] = "forecast_frozen" if frozen else "calibration_eligible_pending_freeze"
    report["lifecycle_status"] = result["status"]
    fail_if(frozen is None and any((data/name).exists() for name in ("qualification", "qualification.json", "admission.json", "evaluation")),
            "downstream artifacts without a frozen forecast")
    fail_if((data/"evaluation").exists() and not (data/"admission.json").exists(), "evaluation artifacts without an immutable admission")
    fail_if((data/"admission.json").exists() and not (data/"qualification.json").exists(), "admission without frozen separate qualification")
    if limit == "calibration":
        return result
    if not (data/"qualification").exists():
        fail_if(any((data/name).exists() for name in ("qualification.json", "admission.json", "evaluation")),
                "qualification/admission/evaluation outcome without measured qualification")
        return result
    fail_if(frozen is None or outcome is None, "qualification exists without a complete eligible freeze")
    qset, qrows, _, _ = audit_stage_payload(data, "qualification", plan, hashes, cycle, registration, frozen, prior=prior)
    fail_if(time_value(outcome["created_utc"]) > time_value(qset["manifest"]["started_utc"]), "qualification started before calibration outcome receipt")
    qkey = f"cycle{cycle:02d}/qualification"
    result["datasets"][qkey], result["rows"][qkey] = qset, qrows
    qreport = stage_report(common, "qualification", cycle, qset, qrows, frozen)
    qreport["qualification_recomputed"] = recompute_qualification(qrows, frozen)
    if (data/"qualification.json").exists():
        qualified = check_qualification(data, plan, hashes, qset, qrows, frozen, cycle, prior)
        qreport.update(frozen_qualification_matches=True, qualification_sha256=base.sha(data/"qualification.json"))
    result["qualified"] = qualified
    result["status"] = "qualification_frozen" if qualified else "qualification_complete_pending_freeze"
    qreport["lifecycle_status"] = result["status"]
    result["reports"][qkey] = qreport
    if limit == "qualification":
        return result
    if (data/"admission.json").exists():
        fail_if(qualified is None, "admission exists without an independently frozen qualification")
        admission = check_admission(data, plan, hashes, cycle, frozen, qualified, prior)
        result["admission"] = admission
        result["status"] = "admission_frozen"
        akey = f"cycle{cycle:02d}/admission"
        result["reports"][akey] = {**common, "stage": "admission", "cycle": cycle, "windows": 0,
            "lifecycle_status": "admission_frozen", "admission_matches": True,
            "admission_sha256": base.sha(data/"admission.json"), "admission": admission,
            "V_qualified": qualified["V_qualified"], "new_physical_windows": 0}
        result["rows"][akey] = []
    if limit == "admission" or not (data/"evaluation").exists():
        return result
    fail_if(admission is None, "evaluation exists without independently verified admission")
    eset, erows, trajectories, final_masks = audit_stage_payload(data, "evaluation", plan, hashes, cycle, registration,
                                                               frozen, qualified, admission, prior)
    ekey = f"cycle{cycle:02d}/evaluation"
    result["datasets"][ekey], result["rows"][ekey] = eset, erows
    histories = {key: functional_history_outcomes([r for r in erows if r["history_key"] == key], admission["histories"][key]["V_initial"])
                 for key in final_masks}
    ereport = stage_report(common, "evaluation", cycle, eset, erows, frozen, qualified)
    ereport.update(lifecycle_status="evaluation_complete", V_qualified=qualified["V_qualified"],
                   initial_masks_by_history={key: admission["histories"][key]["V_initial"] for key in history_keys()},
                   final_historical_masks=final_masks, qualification_recomputed=recompute_qualification(qrows, frozen),
                   by_policy={policy: summarize([r for r in erows if r["policy"] == policy]) for policy in POLICIES},
                   by_mode={mode: summarize([r for r in erows if r["mode"] == mode]) for mode in ("nominal", "challenge")},
                   by_mode_policy={mode: {policy: summarize([r for r in erows if r["mode"] == mode and r["policy"] == policy])
                                          for policy in POLICIES} for mode in ("nominal", "challenge")},
                   by_history={key: summarize([r for r in erows if r["history_key"] == key]) for key in final_masks},
                   functional_history_outcomes=histories,
                   live_revocation_observed=any(r["mask_revoked"] for r in erows),
                   within_version_post_revocation_decisions=sum(r["follows_own_revocation"] for r in erows))
    result["reports"][ekey] = ereport
    result["trajectories"][ekey], result["history_outcomes"][ekey] = trajectories, histories
    result.update(status="evaluation_complete", closed_utc=eset["manifest"]["finished_utc"], final_masks=final_masks)
    return result


def audit_available(data, stage, cycle, plan, hashes, registration):
    fail_if(not data.exists(), "measurement data directory does not exist")
    fail_if(any(path.name not in {"pilot", "cycle01", "cycle02"} for path in data.iterdir()), "unexpected root data artifact or extra version")
    common = common_report(plan, hashes, registration)
    datasets, reports, rows_by_stage, trajectories, history_outcomes = {}, {}, {}, {}, {}
    pilot, prows, _, _ = audit_stage_payload(data, "pilot", plan, hashes, 0, registration)
    datasets["pilot"], rows_by_stage["pilot"] = pilot, prows
    reports["pilot"] = stage_report(common, "pilot", 0, pilot, prows)
    reports["pilot"]["lifecycle_status"] = "technical_pilot_complete"
    cycles = {}
    if stage != "pilot":
        last_cycle = 2 if stage == "all" else cycle
        for number in range(1, last_cycle+1):
            limit = "evaluation" if stage == "all" or number < last_cycle else stage
            result = audit_cycle(data, number, limit, plan, hashes, registration, common, cycles.get(number-1))
            cycles[number] = result
            datasets.update(result["datasets"]); reports.update(result["reports"]); rows_by_stage.update(result["rows"])
            trajectories.update(result["trajectories"]); history_outcomes.update(result["history_outcomes"])
    check_stage_separation(datasets)
    requested_key = "pilot" if stage == "pilot" else f"cycle{cycle:02d}/{stage}" if stage != "all" else None
    fail_if(requested_key is not None and requested_key not in reports,
            "requested stage/admission does not exist; its unstarted status is available with --stage all")
    stage_status = {"pilot": {"planned": 3, "observed": len(prows), "status": "completed"}}
    for number in (1, 2):
        result = cycles.get(number)
        for name in ("calibration", "qualification", "evaluation"):
            key = f"cycle{number:02d}/{name}"
            observed = len(rows_by_stage.get(key, []))
            if key in reports:
                status = reports[key]["lifecycle_status"]
            elif result and result["terminal_calibration"]:
                status = "not_started_due_to_terminal_calibration"
            elif result and result["status"] == "not_started_due_to_terminal_parent_calibration":
                status = result["status"]
            elif result:
                status = "not_started_or_outside_requested_audit_scope"
            else:
                status = "outside_requested_audit_scope" if stage != "all" else "not_started"
            stage_status[key] = {"planned": plan["stage_sizes"][name], "observed": observed, "status": status}
    all_rows = [row for rows in rows_by_stage.values() for row in rows]
    cycle_states = {str(number): {key: result[key] for key in ("cycle", "status", "terminal_calibration", "outcome_recorded", "closed_utc")}
                    for number, result in cycles.items()}
    first, second = cycles.get(1), cycles.get(2)
    closed = lambda r: bool(r and (r["status"] == "evaluation_complete" or
                                  r["status"] == "terminal_calibration_ineligible" and r["outcome_recorded"]))
    terminal_first = bool(first and first["terminal_calibration"] and first["outcome_recorded"])
    fully_accounted = bool(stage == "all" and len(cycles) == 2 and
        (terminal_first or first["status"] == "evaluation_complete" and closed(second)))
    if fully_accounted:
        expected_count = 39 if terminal_first else 165 if second["terminal_calibration"] else 255
        fail_if(len(all_rows) != expected_count, "linked-series terminal/completion window count differs")
    evaluation_rows = [r for key, rs in rows_by_stage.items() if key.endswith('/evaluation') for r in rs]
    summary = {**common, "stage": stage, "cycle": cycle, "planned_windows": 255,
               "audited_observed_windows": len(all_rows), "unexecuted_or_unaudited_windows": 255-len(all_rows),
               "assigned_lifecycle_fully_accounted": fully_accounted, "stage_status": stage_status, "cycle_states": cycle_states,
               "all_stage_archives_disjoint": True, "compound_process_identities_distinct": True,
               "numeric_pid_uniqueness_required": False,
               "process_identities_by_stage": {key: ds["manifest"]["process_identity_start"] for key, ds in datasets.items()},
               "overall_actual_measurements": summarize(all_rows),
               "calibration_measurements_only": summarize([r for key, rs in rows_by_stage.items() if key.endswith('/calibration') for r in rs]),
               "qualification_measurements_only": summarize([r for key, rs in rows_by_stage.items() if key.endswith('/qualification') for r in rs]),
               "evaluation_measurements_only": summarize(evaluation_rows),
               "evaluation_by_policy": {p: summarize([r for r in evaluation_rows if r["policy"] == p]) for p in POLICIES},
               "physical_measurements_not_shadow_choices": True,
               "version_readmission_outcomes": readmission_report(cycles, fully_accounted)}
    if fully_accounted:
        summary["observed_windows"] = len(all_rows)
        summary["unexecuted_conditional_windows"] = 255-len(all_rows)
    return {"summary": summary, "reports": reports, "rows": rows_by_stage, "cycles": cycles,
            "trajectories": trajectories, "history_outcomes": history_outcomes, "requested_key": requested_key}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage", choices=(*STAGES, "admission", "all"), default="all")
    parser.add_argument("--cycle", type=int, choices=(1, 2))
    parser.add_argument("--data", type=Path, default=HERE/"data")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args(argv)
    if args.stage in ("pilot", "all"):
        fail_if(args.cycle is not None, "shared pilot/all audit does not accept a cycle")
        cycle = 0 if args.stage == "pilot" else None
    else:
        fail_if(args.cycle is None, "a cycle-stage audit requires --cycle 1 or 2")
        cycle = args.cycle
    default = HERE/"analysis" if args.stage == "all" else HERE/"analysis"/("pilot" if args.stage == "pilot" else f"cycle{cycle:02d}/{args.stage}")
    out = args.out or default
    fail_if(out.resolve().is_relative_to(args.data.resolve()), "analysis output must not overwrite raw measurements")
    out.mkdir(parents=True, exist_ok=True)
    try:
        plan = base.load_json(HERE/"plan.json")
        hashes, registration = check_plan_and_sources(plan)
        audit = audit_available(args.data, args.stage, cycle, plan, hashes, registration)
        if args.stage == "all":
            for key, report in audit["reports"].items():
                write_stage_report(out, key, report, audit["rows"][key],
                                   audit["trajectories"].get(key), audit["history_outcomes"].get(key))
            base.write_json(out/"summary.json", audit["summary"])
            base.write_json(out/"version_readmission_outcomes.json", audit["summary"]["version_readmission_outcomes"])
            shown = audit["summary"]
        else:
            key = audit["requested_key"]
            shown = audit["reports"][key]
            write_stage_report(out, Path('.'), shown, audit["rows"][key],
                               audit["trajectories"].get(key), audit["history_outcomes"].get(key))
            base.write_json(out/"predecessor_lifecycle_audit.json", audit["summary"])
        print(json.dumps({"audit_passed": True, "stage": args.stage, "cycle": cycle,
                          "windows": shown.get("windows", shown.get("audited_observed_windows")),
                          "forecast_build_eligible": shown.get("forecast_build_eligible"),
                          "lifecycle_status": shown.get("lifecycle_status"),
                          "summary": str(out/"summary.json")}, ensure_ascii=False))
        return 0
    except Exception as error:
        failure = {"audit_passed": False, "raw_audit_passed": False, "stage": args.stage, "cycle": cycle,
                   "error": type(error).__name__+": "+str(error),
                   "classification": "audit_or_provenance_failure; not a valid terminal-calibration conclusion"}
        base.write_json(out/"audit_failure.json", failure)
        base.write_json(out/"summary.json", failure)
        print(json.dumps(failure, ensure_ascii=False))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
