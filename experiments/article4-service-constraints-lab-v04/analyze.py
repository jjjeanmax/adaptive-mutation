"""Independent, read-only reanalysis of the frozen local fixture experiment.

No runner, service or selector functions are imported. Raw request outcomes,
timestamps, server events and process-CPU counters are the measurement inputs.
Failed or undefined observations remain in their original denominators.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
from fractions import Fraction
import csv
import gzip
import hashlib
import json
import math
from pathlib import Path
import random
import statistics
import sys

HERE = Path(__file__).resolve().parent
FIXTURE = "lab04-fixture-v1"
HOSTS = {"127.0.0.1", "127.0.0.2", "127.0.0.3"}
METRICS = ("new_errors", "latency_p95_ms", "sampled_cpu_pct", "readiness_s")
POLICIES = ("full", "no_limits", "keep")


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def load_json(path):
    opener = gzip.open if str(path).endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8") as source:
        return json.load(source, parse_constant=lambda value: (_ for _ in ()).throw(
            ValueError("non-finite JSON constant: " + value)))


def write_json(path, value):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False)+"\n")


def finite_tree(value, where="root"):
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError(f"non-finite number at {where}")
    if isinstance(value, dict):
        for key, child in value.items():
            finite_tree(child, f"{where}.{key}")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            finite_tree(child, f"{where}[{index}]")


def close(a, b):
    if a is None or b is None:
        return a is b
    if isinstance(a, bool) or isinstance(b, bool):
        return a is b
    return math.isclose(a, b, rel_tol=1e-12, abs_tol=1e-10)


def expected_schedule(stage, plan):
    # Independent materialization of the declared factor structure and ordering.
    specs = []
    if stage == "calibration":
        for load in plan["loads"]:
            for action in ("a0", "aE", "aS"):
                for dep in ("E", "S", "ES"):
                    for rep in range(plan["calibration_repeats_per_dependency"]):
                        specs.append(dict(load=load, action=action, dependency=dep,
                                          repeat=rep, policy="fixed", limits="loose", family="equal"))
        random.Random(plan["order_seed"]+2).shuffle(specs)
    elif stage == "evaluation":
        blocks = [dict(load=load, limits=limit, family=family, repeat=rep,
                       dependency=("E", "S", "ES")[rep % 3])
                  for load in plan["loads"] for limit in plan["limits"]
                  for family in ("E_more", "S_more")
                  for rep in range(plan["evaluation_repeats"])]
        rng = random.Random(plan["order_seed"]+1)
        rng.shuffle(blocks)
        for index, block in enumerate(blocks):
            policies = list(POLICIES)
            rng.shuffle(policies)
            for policy in policies:
                specs.append(dict(block, block=index, policy=policy, action="a0"))
    else:
        raise ValueError("stage must be calibration or evaluation")
    for index, spec in enumerate(specs):
        spec["id"] = f"{stage}-{index:03d}"
    return specs


def checked_dataset(data, stage, plan, plan_hash, code_hashes):
    folder = data / stage
    manifest_path = folder / "run_manifest.json"
    manifest = load_json(manifest_path)
    expected = expected_schedule(stage, plan)
    if manifest.get("stage") != stage or manifest.get("schedule") != expected:
        raise ValueError(f"{stage}: manifest schedule mismatch")
    if not manifest.get("finished_utc") or manifest.get("completed_episodes") != len(expected):
        raise ValueError(f"{stage}: incomplete manifest")
    if manifest.get("plan_sha256") != plan_hash:
        raise ValueError(f"{stage}: different plan fingerprint")
    if manifest.get("source_sha256") != code_hashes:
        raise ValueError(f"{stage}: code fingerprint differs from the frozen source")
    paths = sorted(folder.glob("episode-*.json.gz"))
    expected_names = [f"episode-{index:03d}.json.gz" for index in range(len(expected))]
    if [p.name for p in paths] != expected_names:
        raise ValueError(f"{stage}: missing, extra or noncanonical episode files")
    records = []
    for path, spec in zip(paths, expected):
        row = load_json(path)
        finite_tree(row, path.name)
        if row.get("spec") != spec or row.get("id") != spec["id"]:
            raise ValueError(f"{path.name}: episode/schedule mismatch")
        if row.get("plan_sha256") != plan_hash:
            raise ValueError(f"{path.name}: episode plan fingerprint differs")
        records.append(row)
    return records, manifest, {p.name: sha(p) for p in paths}


def document_ok(call, episode_id, deadline_ns, generation=None):
    if not isinstance(call, dict):
        return False
    body = call.get("body")
    return bool(isinstance(body, dict) and call.get("status") == 200
                and call.get("end_ns", deadline_ns+1) <= deadline_ns
                and body.get("payload") == FIXTURE
                and body.get("episode_id") == episode_id
                and (generation is None or body.get("generation") == generation))


def directory_ok(call, episode_id, deadline_ns):
    if not isinstance(call, dict):
        return False
    body = call.get("body")
    return bool(isinstance(body, dict) and call.get("status") == 200
                and call.get("end_ns", deadline_ns+1) <= deadline_ns
                and body.get("episode_id") == episode_id
                and body.get("host") in HOSTS and isinstance(body.get("port"), int)
                and isinstance(body.get("descriptor"), str))


def independent_choice(forecasts, bounds, family, scales, numeric_checks):
    cover = {"E_more": (Fraction(3, 4), Fraction(1, 2)),
             "S_more": (Fraction(1, 2), Fraction(3, 4)),
             "equal": (Fraction(1, 2), Fraction(1, 2))}[family]
    U = {a: tuple(Fraction(str(v)) for v in vector) for a, vector in forecasts.items()}
    b = tuple(Fraction(str(v)) for v in bounds)
    s = tuple(Fraction(str(v)) for v in scales)
    baseline = "violation" if any(u > limit for u, limit in zip(U["a0"], b)) else "within_forecast_limits"
    G = dict(zip(("aE", "aS"), cover))
    eligible = [a for a in ("aE", "aS") if not numeric_checks or all(u <= limit for u, limit in zip(U[a], b))]
    if not eligible:
        return "a0", "no_feasible", baseline
    front = []
    for a in eligible:
        better = False
        for other in eligible:
            if other == a:
                continue
            if (G[other] >= G[a] and all(x <= y for x, y in zip(U[other], U[a]))
                    and (G[other] > G[a] or any(x < y for x, y in zip(U[other], U[a])))):
                better = True
        if not better:
            front.append(a)
    costs = {a: max(max(Fraction(0), U[a][j]-U["a0"][j])/s[j] for j in range(4)) for a in front}
    # Pairwise preference, with literal E before S only for the final tie.
    winner = front[0]
    for a in front[1:]:
        if G[a] > G[winner] or (G[a] == G[winner] and costs[a] < costs[winner]):
            winner = a
    return winner, "selected", baseline


def analyze_episode(row, plan, frozen):
    errors = []
    def check(condition, message):
        if not condition:
            errors.append(message)
    episode_id = row["id"]
    spec, action = row["spec"], row["action"]
    n, prefix = plan["operations"], plan["prefix_operations"]
    rate = plan["loads"][spec["load"]]
    timeout_ns = round(plan["operation_timeout_s"]*1e9)
    operations = row["operations"]
    check(len(operations) == n, "planned operation count differs")
    check(sorted(op["index"] for op in operations) == list(range(n)), "indices are not exactly 0..N-1")
    check(len({op["request_id"] for op in operations}) == n, "operation request IDs are not unique")
    check(row["metadata"].get("affinity_applied") and len(row["metadata"].get("affinity", [])) == 1,
          "one-core affinity was not established")
    check(row["metadata"].get("request_iterations") == plan["request_iterations"], "request workload differs")
    check(row["metadata"].get("binding_iterations") == plan["binding_iterations"], "binding workload differs")
    check(row["metadata"].get("fixture") == FIXTURE, "fixture differs")
    events = row["server"]["events"]
    check([event["seq"] for event in events] == list(range(1, len(events)+1)), "server sequence has gaps/duplicates")
    check(all(event.get("episode_id") == episode_id for event in events), "foreign episode server event")
    check(all(a["monotonic_ns"] <= b["monotonic_ns"] for a, b in zip(events, events[1:])), "server clock order differs")
    responses = defaultdict(list)
    issued = defaultdict(list)
    for event in events:
        if event["event"] == "response_sent":
            responses[event["request_id"]].append(event)
            if event.get("fixture_issued"):
                issued[event["request_id"]].append(event)
    def server_confirm(call, require_issued=True):
        if not call:
            return False
        candidates = (issued if require_issued else responses).get(call["request_id"], [])
        if not candidates:
            return False
        check(len(candidates) == 1, "duplicate server response for " + call["request_id"])
        event = candidates[-1]
        check(event.get("status") == call.get("status"), "server/client status mismatch: " + call["request_id"])
        check(event.get("path") == call.get("path"), "server/client path mismatch: " + call["request_id"])
        check([event.get("listener_host"), event.get("listener_port")] == call.get("endpoint"),
              "server/client endpoint mismatch: " + call["request_id"])
        check(event.get("role") == call.get("role"), "server/client role mismatch: " + call["request_id"])
        if require_issued:
            body = call.get("body") or {}
            check(event.get("response_generation") == body.get("generation"), "response generation mismatch: " + call["request_id"])
            check(event.get("request_descriptor") == call.get("descriptor"), "descriptor mismatch: " + call["request_id"])
        check(event.get("receipt_ns", 0) >= call["start_ns"], "server received before client start")
        return True

    reconstructed = []
    failures_with_issued_response = 0
    for op in operations:
        index = op["index"]
        expected_schedule_ns = (row["start_ns"]+round(index/rate*1e9) if index < prefix
                                else row["decision_ns"]+5_000_000+round((index-prefix)/rate*1e9))
        check(op["scheduled_ns"] == expected_schedule_ns, f"operation {index}: planned timestamp differs")
        check(op["request_id"] == f"{episode_id}:L:{index}", f"operation {index}: noncanonical request ID")
        check(op["scheduled_ns"] <= op["start_ns"] <= op["end_ns"], f"operation {index}: invalid timestamps")
        deadline = op["scheduled_ns"]+timeout_ns
        calls = op["calls"]
        docs = [call for call in calls if call["path"] == "/document"]
        check(len(docs) <= 1, f"operation {index}: multiple document attempts")
        for call in calls:
            check(call["start_ns"] <= call["end_ns"], f"operation {index}: inverted call")
            check(call["within_deadline"] == (call["end_ns"] <= deadline), f"operation {index}: deadline flag differs")
            check(call["role"] == "legitimate", f"operation {index}: non-legitimate call")
        success = bool(docs and document_ok(docs[-1], episode_id, deadline))
        latency = (op["end_ns"]-op["scheduled_ns"])/1e6
        check(op["success"] == success, f"operation {index}: success flag differs from raw call")
        check(close(op["latency_ms"], latency), f"operation {index}: latency differs")
        if docs:
            check(op["end_ns"] == docs[-1]["end_ns"], f"operation {index}: end differs from last call")
        if success:
            check(server_confirm(docs[-1]), f"operation {index}: successful document lacks server confirmation")
        elif op["request_id"] in issued:
            failures_with_issued_response += 1
        reconstructed.append(dict(index=index, success=success, latency_ms=latency))
    spent = sum(not op["success"] for op in reconstructed if op["index"] < prefix)
    post_errors = sum(not op["success"] for op in reconstructed if op["index"] >= prefix)
    latencies = sorted(op["latency_ms"] for op in reconstructed if op["success"])
    p95 = latencies[math.ceil(.95*len(latencies))-1] if latencies else None
    expected_end = row["decision_ns"]+5_000_000+round((n-prefix-1)/rate*1e9)+timeout_ns
    check(row["window_end_ns"] == expected_end, "window end differs from fixed schedule")
    cpu_values, raw_values = [], []
    for sample in row["server"]["cpu_samples"]:
        check(sample["episode_id"] == episode_id, "foreign CPU sample")
        elapsed = sample["monotonic_ns"]-sample["start_ns"]
        check(elapsed == sample["elapsed_ns"] and elapsed > 0, "CPU interval mismatch")
        check(sample["cpu_ns"] >= 0, "negative process CPU increment")
        raw = 100.0*sample["cpu_ns"]/elapsed
        bounded = min(100.0, max(0.0, raw))
        check(close(sample["raw_pct"], raw) and close(sample["bounded_pct"], bounded), "CPU counter conversion mismatch")
        if sample["start_ns"] >= row["start_ns"] and sample["monotonic_ns"] <= row["window_end_ns"]:
            cpu_values.append(bounded)
            raw_values.append(raw)
    peak = max(cpu_values) if cpu_values else None
    raw_peak = max(raw_values) if raw_values else None
    check(row["cpu_samples_used"] == len(cpu_values), "CPU sample selection differs")
    check(close(row["raw_cpu_peak"], raw_peak), "raw CPU peak differs")

    mutation = row["mutation"]
    starts = [event for event in events if event["event"] == "mutation_start"]
    ends = [event for event in events if event["event"] == "mutation_end"]
    check(len(starts) == len(ends) == 1, "mutation event count differs")
    if len(starts) == len(ends) == 1:
        check(starts[0]["action"] == ends[0]["action"] == action, "mutation action differs")
        check(mutation["mutation_start_ns"] == starts[0]["monotonic_ns"], "mutation start differs")
        check(mutation["mutation_end_ns"] == ends[0]["monotonic_ns"], "mutation end differs")
    check(row["decision_ns"] <= mutation["mutation_start_ns"] <= mutation["mutation_end_ns"], "mutation timestamp order differs")
    readiness = row["readiness"]
    ready_ok = action == "a0"
    readiness_reached_ns = None
    ready_cycles = 0
    if action == "a0":
        check(readiness["success"] and readiness["ready_ns"] is None and not readiness["calls"], "a0 readiness record differs")
        recovery = 0.0
    else:
        calls = readiness["calls"]
        position, consecutive = 0, 0
        outer_deadline = row["decision_ns"]+round(plan["readiness_timeout_s"]*1e9)
        while position < len(calls):
            discover = calls[position]
            position += 1
            ready_cycles += 1
            check(discover["path"] == "/directory", "readiness cycle lacks directory call")
            ceiling = min(outer_deadline, discover["start_ns"]+200_000_000)
            if discover["within_deadline"]:
                check(discover["end_ns"] <= ceiling, "readiness directory exceeded deadline ceiling")
            body = discover.get("body") or {}
            valid_dir = (directory_ok(discover, episode_id, ceiling) and discover["within_deadline"]
                         and body.get("generation") == 1 and body.get("ready"))
            good = False
            if position < len(calls) and calls[position]["path"] == "/document":
                call = calls[position]
                position += 1
                check(valid_dir, "readiness document followed an invalid directory state")
                ceiling = min(outer_deadline, call["start_ns"]+200_000_000)
                if call["within_deadline"]:
                    check(call["end_ns"] <= ceiling, "readiness response exceeded deadline ceiling")
                good = bool(call["within_deadline"] and document_ok(call, episode_id, ceiling, generation=1))
                if good:
                    check(server_confirm(call), "readiness success lacks server event")
                if valid_dir:
                    check(call["endpoint"] == [body["host"], body["port"]]
                          and call["descriptor"] == body["descriptor"], "readiness did not use returned directory fields")
            consecutive = consecutive+1 if good else 0
            if consecutive >= plan["readiness_successes"]:
                ready_ok = True
                readiness_reached_ns = call["end_ns"]
                check(position == len(calls), "readiness kept testing after its first sufficient streak")
                break
        check(readiness["success"] == ready_ok, "readiness success differs from consecutive replies")
        if ready_ok:
            check(readiness["ready_ns"] is not None and readiness["ready_ns"] >= readiness_reached_ns,
                  "ready_ns is earlier than the final successful response")
            recovery = (readiness["ready_ns"]-mutation["mutation_start_ns"])/1e9
            check(recovery >= 0, "negative readiness interval")
        else:
            check(readiness["ready_ns"] is None, "failed readiness has a finite timestamp")
            recovery = None

    initial = row["initial_directory"]
    initial_deadline = initial["start_ns"]+500_000_000
    check(directory_ok(initial, episode_id, initial_deadline), "invalid initial HTTP directory")
    old_meta = initial.get("body") or {}
    check(old_meta.get("generation") == 0 and old_meta.get("ready"), "initial configuration not ready at generation zero")
    check(server_confirm(initial, require_issued=False), "initial directory lacks server response")
    probe = row["probe"]
    expected_invalid = ((action == "aE" and "E" in spec["dependency"])
                        or (action == "aS" and "S" in spec["dependency"]))
    check(row["expected_old_information_invalid"] == expected_invalid, "expected invalidation flag differs")
    old_success = new_success = old_issued = new_issued = None
    semantic_match = None
    probe_error = probe.get("error")
    resume_ms = refresh_ms = None
    if "old" in probe:
        old, new, refresh = probe["old"], probe["new"], probe["refresh"]
        fresh_call = probe["calls"][0]
        fresh = fresh_call.get("body") or {}
        check(directory_ok(fresh_call, episode_id, fresh_call["start_ns"]+500_000_000), "invalid probe fresh-field lookup")
        check(probe["dependency"] == spec["dependency"], "probe dependency differs")
        expected_endpoint = [old_meta["host"], old_meta["port"]] if "E" in spec["dependency"] else [fresh["host"], fresh["port"]]
        expected_descriptor = old_meta["descriptor"] if "S" in spec["dependency"] else fresh["descriptor"]
        check(old["endpoint"] == expected_endpoint and old["descriptor"] == expected_descriptor, "old probe did not use prescribed cached/fresh fields")
        check(old["start_ns"] >= mutation["mutation_end_ns"], "old probe preceded mutation completion")
        if action != "a0" and ready_ok:
            check(old["start_ns"] >= readiness["ready_ns"], "old probe preceded confirmed readiness")
        old_success = document_ok(old, episode_id, old["start_ns"]+500_000_000)
        check(old["within_deadline"] == (old["end_ns"] <= old["start_ns"]+500_000_000), "old probe deadline differs")
        old_issued = old["request_id"] in issued
        if old_success:
            check(server_confirm(old), "successful old probe lacks server issuance")
        check(probe["old_success"] == old_success, "old probe success flag differs")
        check(probe["old_server_confirmed"] == old_issued, "old server confirmation flag differs")
        check(refresh["start_ns"] >= old["end_ns"]+round(plan["probe_refresh_delay_s"]*1e9), "probe refresh began before prescribed wait")
        refresh_ms = (refresh["end_ns"]-refresh["start_ns"])/1e6
        check(close(probe["refresh_duration_ms"], refresh_ms), "probe refresh duration differs")
        if new:
            new_meta = refresh.get("body") or {}
            check(directory_ok(refresh, episode_id, refresh["start_ns"]+500_000_000), "new probe used an invalid refreshed directory")
            check(new["endpoint"] == [new_meta["host"], new_meta["port"]] and new["descriptor"] == new_meta["descriptor"], "new probe did not use refreshed fields")
            new_success = document_ok(new, episode_id, new["start_ns"]+500_000_000)
            check(new["within_deadline"] == (new["end_ns"] <= new["start_ns"]+500_000_000), "new probe deadline differs")
            new_issued = new["request_id"] in issued
            if new_success:
                check(server_confirm(new), "successful new probe lacks server issuance")
            resume_ms = (new["end_ns"]-old["start_ns"])/1e6
        else:
            new_success = new_issued = False
        check(probe["new_success"] == new_success, "new probe success flag differs")
        check(probe["new_server_confirmed"] == new_issued, "new server confirmation flag differs")
        check(close(probe["resume_from_first_ms"], resume_ms), "probe resumption interval differs")
        if ready_ok:
            semantic_match = ((not old_success and not old_issued) if expected_invalid else (old_success and old_issued))

    X = [post_errors, p95, peak, recovery]
    limits = list(plan["limits"][spec["limits"]])
    limits[0] -= spent
    check(row["spent_errors"] == spent, "prefix errors differ")
    check(row["limits"] == limits, "residual limits differ")
    check(row["successful_operations"] == len(latencies), "successful operation count differs")
    check(row["total_errors"] == spent+post_errors, "total operation errors differ")
    check(row["planned_operations"] == n, "declared operation count differs")
    check(all(close(actual, stored) for actual, stored in zip(X, row["X"])), "X differs from reconstructed metrics")
    check(not row["legitimate_success_without_server_event"], "runner recorded unconfirmed client success")
    quality = [value is None or value > bound for value, bound in zip(X, limits)]
    check(row["quality_violation_components"] == quality, "QoS violation flags differ")
    upper = None if frozen is None else frozen["by_load"][spec["load"]][action]
    check(row["forecast"] == upper, "selected forecast differs from frozen values")
    exceed = None if upper is None else [value is None or value > bound for value, bound in zip(X, upper)]
    check(row["forecast_exceedance_components"] == exceed, "forecast exceedance flags differ")
    if spec["policy"] in ("full", "no_limits"):
        expected = independent_choice(frozen["by_load"][spec["load"]], limits, spec["family"], plan["scales"], spec["policy"] == "full")
        check((action, row["decision"]["reason"], row["decision"]["baseline"]) == expected, "selector differs from independent pairwise decision")
    else:
        check(action == spec.get("action", "a0"), "fixed action differs")
    return {
        "id": episode_id, "policy": spec["policy"], "load": spec["load"],
        "limits_profile": spec["limits"], "family": spec["family"], "dependency": spec["dependency"],
        "repeat": spec["repeat"], "block": spec.get("block"), "action": action,
        "reason": row["decision"]["reason"], "baseline": row["decision"].get("baseline"),
        "valid_data": not errors, "validation_errors": errors,
        "planned_operations": n, "successful_operations": len(latencies),
        "spent_errors": spent, "total_errors": spent+post_errors,
        "X": X, "limits": limits, "forecast": upper,
        "quality_violation_components": quality, "quality_violation": any(quality),
        "forecast_exceedance_components": exceed,
        "forecast_exceedance": any(exceed) if exceed is not None else None,
        "selected_forecast_violates_limits": any(u > b for u, b in zip(upper, limits)) if upper is not None else None,
        "undefined_components": [v is None for v in X],
        "raw_cpu_peak": raw_peak, "cpu_samples_used": len(cpu_values),
        "failed_client_operations_with_server_issuance": failures_with_issued_response,
        "ready": ready_ok, "readiness_cycles": ready_cycles,
        "expected_old_information_invalid": expected_invalid,
        "old_success": old_success, "old_server_issued": old_issued,
        "new_success": new_success, "new_server_issued": new_issued,
        "invalidation_semantics_match": semantic_match, "probe_error": probe_error,
        "probe_refresh_duration_ms": refresh_ms, "probe_resume_from_first_ms": resume_ms,
        "selector_duration_ms": row["selector_duration_ms"],
    }


def descriptive(values):
    usable = [value for value in values if value is not None]
    return {"n": len(usable), "undefined": len(values)-len(usable),
            "min": min(usable) if usable else None,
            "median": statistics.median(usable) if usable else None,
            "max": max(usable) if usable else None}


def rates(rows, name):
    key = "quality_violation_components" if name == "quality" else "forecast_exceedance_components"
    available = [row for row in rows if row[key] is not None]
    return {"denominator_windows": len(rows), "assessable_windows": len(available),
            "unavailable_windows": len(rows)-len(available),
            "any": sum(any(row[key]) for row in available),
            "per_metric": {metric: sum(row[key][i] for row in available) for i, metric in enumerate(METRICS)}}


def aggregate(rows):
    active = [row for row in rows if row["action"] != "a0"]
    dependent = [row for row in rows if row["expected_old_information_invalid"]]
    unaffected = [row for row in rows if not row["expected_old_information_invalid"]]
    return {
        "windows": len(rows), "valid_data_windows": sum(row["valid_data"] for row in rows),
        "actions": {a: sum(row["action"] == a for row in rows) for a in ("a0", "aE", "aS")},
        "reasons": dict(Counter(row["reason"] for row in rows)),
        "planned_operations": sum(row["planned_operations"] for row in rows),
        "successful_operations": sum(row["successful_operations"] for row in rows),
        "total_errors": sum(row["total_errors"] for row in rows),
        "prefix_errors": sum(row["spent_errors"] for row in rows),
        "post_errors": sum(row["X"][0] for row in rows),
        "quality": {"all_windows": rates(rows, "quality"), "active_assignments": rates(active, "quality")},
        "forecast_coverage": {"all_windows": rates(rows, "forecast"), "active_assignments": rates(active, "forecast")},
        "metrics": {metric: descriptive([row["X"][i] for row in rows]) for i, metric in enumerate(METRICS)},
        "invalidation": {
            "expected_dependent": len(dependent),
            "dependent_old_success": sum(row["old_success"] is True for row in dependent),
            "dependent_old_server_issued": sum(row["old_server_issued"] is True for row in dependent),
            "expected_unaffected": len(unaffected),
            "unaffected_old_success": sum(row["old_success"] is True for row in unaffected),
            "unaffected_old_server_issued": sum(row["old_server_issued"] is True for row in unaffected),
            "semantics_matched": sum(row["invalidation_semantics_match"] is True for row in rows),
            "semantics_mismatch": sum(row["invalidation_semantics_match"] is False for row in rows),
            "semantics_indeterminate": sum(row["invalidation_semantics_match"] is None for row in rows),
            "updated_success": sum(row["new_success"] is True for row in rows),
            "updated_server_issued": sum(row["new_server_issued"] is True for row in rows),
            "probe_missing": sum(row["old_success"] is None for row in rows),
        },
        "raw_cpu_peak": descriptive([row["raw_cpu_peak"] for row in rows]),
        "probe_resume_from_first_ms": descriptive([row["probe_resume_from_first_ms"] for row in rows]),
        "selector_duration_ms": descriptive([row["selector_duration_ms"] for row in rows]),
    }


def paired_results(rows):
    by_block = defaultdict(dict)
    for row in rows:
        if row["policy"] in by_block[row["block"]]:
            raise ValueError("duplicate policy within a paired block")
        by_block[row["block"]][row["policy"]] = row
    pairs = []
    for index, group in sorted(by_block.items()):
        if set(group) != set(POLICIES):
            raise ValueError("incomplete paired block")
        full, control, keep = (group[p] for p in POLICIES)
        factors = [(r["load"], r["limits_profile"], r["family"], r["dependency"], r["repeat"]) for r in group.values()]
        if len(set(factors)) != 1:
            raise ValueError("paired block factors differ")
        pairs.append({"block": index, "load": full["load"], "limits_profile": full["limits_profile"],
                      "family": full["family"], "dependency": full["dependency"],
                      "ids": {p: group[p]["id"] for p in POLICIES},
                      "actions": {p: group[p]["action"] for p in POLICIES},
                      "spent_errors": {p: group[p]["spent_errors"] for p in POLICIES},
                      "limits": {p: group[p]["limits"] for p in POLICIES},
                      "X": {p: group[p]["X"] for p in POLICIES},
                      "quality_violation": {p: group[p]["quality_violation"] for p in POLICIES},
                      "full_control_selector_inputs_match": full["limits"] == control["limits"],
                      "all_three_spent_errors_equal": len({r["spent_errors"] for r in group.values()}) == 1,
                      "prefix_error_range": max(r["spent_errors"] for r in group.values())-min(r["spent_errors"] for r in group.values()),
                      "same_full_control_action": full["action"] == control["action"]})
    matrix = {a: {b: sum(p["actions"]["full"] == a and p["actions"]["no_limits"] == b for p in pairs)
                  for b in ("a0", "aE", "aS")} for a in ("a0", "aE", "aS")}
    return {"blocks": len(pairs), "action_matrix_full_rows_control_columns": matrix,
            "same_action": sum(p["same_full_control_action"] for p in pairs),
            "active_to_preserve": sum(p["actions"]["full"] == "a0" and p["actions"]["no_limits"] != "a0" for p in pairs),
            "active_to_different_active": sum(p["actions"]["full"] != "a0" and p["actions"]["no_limits"] != "a0"
                                                and not p["same_full_control_action"] for p in pairs),
            "full_control_matching_selector_inputs": sum(p["full_control_selector_inputs_match"] for p in pairs),
            "full_control_different_spent_errors": sum(not p["full_control_selector_inputs_match"] for p in pairs),
            "blocks_with_any_spent_variation": sum(not p["all_three_spent_errors_equal"] for p in pairs),
            "prefix_error_range": descriptive([p["prefix_error_range"] for p in pairs]),
            "quality_pairs": {
                "full_ok_control_violation": sum(not p["quality_violation"]["full"] and p["quality_violation"]["no_limits"] for p in pairs),
                "full_violation_control_ok": sum(p["quality_violation"]["full"] and not p["quality_violation"]["no_limits"] for p in pairs),
                "both_violate": sum(p["quality_violation"]["full"] and p["quality_violation"]["no_limits"] for p in pairs),
                "both_ok": sum(not p["quality_violation"]["full"] and not p["quality_violation"]["no_limits"] for p in pairs),
            }, "rows": pairs}


def save_csv(path, rows):
    fields = ["id", "policy", "load", "limits_profile", "family", "dependency", "repeat", "block", "action", "reason", "baseline",
              "valid_data", "validation_errors", "planned_operations", "successful_operations", "spent_errors", "total_errors",
              *["X_"+m for m in METRICS], *["limit_"+m for m in METRICS], *["U_"+m for m in METRICS],
              "quality_violation", *["quality_violation_"+m for m in METRICS], "forecast_exceedance", *["forecast_exceedance_"+m for m in METRICS],
              "selected_forecast_violates_limits", "cpu_samples_used", "raw_cpu_peak", "ready", "readiness_cycles",
              "expected_old_information_invalid", "old_success", "old_server_issued", "new_success", "new_server_issued",
              "invalidation_semantics_match", "probe_error", "probe_refresh_duration_ms", "probe_resume_from_first_ms", "selector_duration_ms",
              "failed_client_operations_with_server_issuance"]
    with Path(path).open("w", newline="", encoding="utf-8") as dest:
        writer = csv.DictWriter(dest, fieldnames=fields)
        writer.writeheader()
        for row in rows:
            flat = {key: row.get(key) for key in fields}
            flat["validation_errors"] = json.dumps(row["validation_errors"], ensure_ascii=False)
            for prefix, key in [("X", "X"), ("limit", "limits"), ("U", "forecast"),
                                ("quality_violation", "quality_violation_components"), ("forecast_exceedance", "forecast_exceedance_components")]:
                values = row[key]
                for i, metric in enumerate(METRICS):
                    flat[prefix+"_"+metric] = values[i] if values is not None else None
            writer.writerow(flat)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--stage", choices=("calibration", "evaluation"), required=True)
    parser.add_argument("--out", "--output", dest="output", type=Path, required=True)
    args = parser.parse_args(argv)
    args.output.mkdir(parents=True, exist_ok=True)
    try:
        plan = load_json(HERE/"plan.json")
        plan_hash = sha(HERE/"plan.json")
        for label, target in plan["availability_targets"].items():
            total_budget = math.floor(plan["operations"]*(1-Fraction(target)))
            if plan["limits"][label][0] != total_budget:
                raise ValueError(f"{label}: total error budget differs from N and availability target")
        code = {name: sha(HERE/name) for name in ("runner.py", "service.py", "selector.py")}
        records, manifest, fingerprints = checked_dataset(args.data, args.stage, plan, plan_hash, code)
        frozen = None
        if args.stage == "evaluation":
            calibration, calibration_manifest, calibration_hashes = checked_dataset(args.data, "calibration", plan, plan_hash, code)
            frozen = load_json(args.data/"forecasts.json")
            if frozen["plan_sha256"] != plan_hash or frozen["code_sha256"] != code:
                raise ValueError("forecast plan/source identity differs")
            if frozen["source_hashes"] != calibration_hashes or frozen["calibration_episodes"] != len(calibration):
                raise ValueError("forecast calibration identities differ")
            if frozen["calibration_manifest_sha256"] != sha(args.data/"calibration/run_manifest.json"):
                raise ValueError("calibration manifest differs from forecast freeze")
            if manifest["forecast_sha256"] != sha(args.data/"forecasts.json"):
                raise ValueError("evaluation forecast hash differs")
            if not (calibration_manifest["finished_utc"] <= frozen["created_utc"] <= manifest["started_utc"]):
                raise ValueError("calibration/freeze/evaluation chronology differs")
            if frozen["rule"] != plan["forecast_rule"]:
                raise ValueError("forecast rule differs from the predeclared plan")
            reconstructed_calibration = [analyze_episode(row, plan, None) for row in calibration]
            if not all(row["valid_data"] for row in reconstructed_calibration):
                raise ValueError("calibration fails independent raw-data reconstruction")
            for load in plan["loads"]:
                for action in ("a0", "aE", "aS"):
                    group = [row for row in reconstructed_calibration if row["load"] == load and row["action"] == action]
                    if any(value is None for row in group for value in row["X"]):
                        raise ValueError("undefined calibration metric in forecast reconstruction")
                    maxima = [max(row["X"][i] for row in group) for i in range(4)]
                    expected_upper = [maxima[0]+1, 1.25*maxima[1]+2,
                                      min(100, maxima[2]+5), 0 if action == "a0" else 1.25*maxima[3]+.01]
                    if not all(close(a, b) for a, b in zip(expected_upper, frozen["by_load"][load][action])):
                        raise ValueError(f"{load}/{action}: frozen envelope differs from reconstructed calibration maxima")
        rows = [analyze_episode(row, plan, frozen) for row in records]
        groups = []
        grouped = defaultdict(list)
        for row in rows:
            grouped[(row["policy"], row["load"], row["limits_profile"], row["family"])].append(row)
        for (policy, load, limits, family), group in sorted(grouped.items()):
            groups.append(dict(policy=policy, load=load, limits_profile=limits, family=family, summary=aggregate(group)))
        summary = {"stage": args.stage, "analyzed_utc": datetime.now(timezone.utc).isoformat(),
                   "status": "valid" if all(row["valid_data"] for row in rows) else "measurement_validation_failed",
                   "independent_analysis": "No runner/service/selector function imported; raw outcomes and timestamps recomputed.",
                   "plan_sha256": plan_hash, "code_sha256": code, "analyzer_sha256": sha(__file__),
                   "manifest_sha256": sha(args.data/args.stage/"run_manifest.json"), "episode_sha256": fingerprints,
                   "forecast_sha256": sha(args.data/"forecasts.json") if frozen else None,
                   "overall": aggregate(rows), "groups": groups,
                   "by_policy": {key: aggregate([row for row in rows if row["policy"] == key]) for key in sorted({r["policy"] for r in rows})},
                   "by_load": {key: aggregate([row for row in rows if row["load"] == key]) for key in sorted({r["load"] for r in rows})},
                   "by_limits": {key: aggregate([row for row in rows if row["limits_profile"] == key]) for key in sorted({r["limits_profile"] for r in rows})},
                   "by_family": {key: aggregate([row for row in rows if row["family"] == key]) for key in sorted({r["family"] for r in rows})},
                   "validation_errors": {row["id"]: row["validation_errors"] for row in rows if row["validation_errors"]},
                   "limitations": [
                       "Descriptive counts on a local fixture; no binomial intervals or population generalization.",
                       "The refreshed probe is a permitted scripted client; document issuance is not an intrusion outcome.",
                       "Probe resumption includes the fixed protocol refresh wait and is not an estimated attacker rediscovery time.",
                       "CPU is the maximum of bounded one-core-equivalent full sampling intervals inside the window; raw peaks are retained.",
                       "Readiness has three consecutive generation-1 successes; exact individual call deadlines were not logged, so their recorded flags and independently checked outer ceilings are used.",
                       "selector_duration_ms is retained as a producer measurement; decision_start_ns was not logged, so that auxiliary timing is not independently recomputed.",
                       "Undefined metrics are counted as failures of the corresponding limit and are retained, not dropped.",
                   ]}
        if args.stage == "evaluation":
            summary["paired_full_no_limits"] = paired_results(rows)
            summary["frozen_forecast_recomputed_from_raw_calibration"] = True
            if not any(row["spent_errors"] for row in rows):
                summary["limitations"].append("All measured prefixes had zero errors; depletion of an already partly spent error budget was not exercised in this measured series.")
            if not any(row["policy"] == "full" and row["action"] == "a0" for row in rows):
                summary["limitations"].append("The full selector chose an active action in every evaluation window; its preservation gates were not exercised in the measured evaluation.")
        if sha(HERE/"plan.json") != plan_hash or any(sha(HERE/name) != digest for name, digest in code.items()):
            raise ValueError("plan or measured source changed during analysis")
        write_json(args.output/"summary.json", summary)
        save_csv(args.output/"episodes.csv", rows)
        print(json.dumps({"status": summary["status"], "stage": args.stage,
                          "windows": len(rows), "validation_failures": len(summary["validation_errors"]),
                          "summary": str(args.output/"summary.json"), "episodes": str(args.output/"episodes.csv")}, ensure_ascii=False))
        return 0 if summary["status"] == "valid" else 1
    except Exception as error:
        report = {"status": "analysis_failed", "stage": args.stage, "error": f"{type(error).__name__}: {error}",
                  "note": "No episode was silently discarded; no aggregate conclusion is produced for an incomplete or inconsistent dataset."}
        write_json(args.output/"analysis_error.json", report)
        print(json.dumps(report, ensure_ascii=False), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
