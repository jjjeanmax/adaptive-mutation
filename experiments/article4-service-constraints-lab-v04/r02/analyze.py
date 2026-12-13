"""Independent, read-only reanalysis of the r02 local fixture experiment.

No runner, service or selector functions are imported. Raw request outcomes,
timestamps, server events and process-CPU counters are the measurement inputs.
Failed or undefined observations remain in their original denominators.
Prefix failures, post-decision failures and existing budget breaches are kept
separate. Old r01 forecasts are diagnostic only and never drive selection.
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
PREFIX_TARGETS = (0, 2, 4, 5)
ACTIONS = ("a0", "aE", "aS")
DEPENDENCIES = ("E", "S", "ES")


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
    if stage == "pilot":
        for load in plan["loads"]:
            for target in plan["prefix_failure_targets"]:
                specs.append(dict(load=load, action=plan["pilot_actions_by_target"][str(target)],
                                  prefix_failure_target=target, dependency="ES", repeat=0,
                                  policy="fixed", limits="strict", family="equal"))
        random.Random(plan["order_seed"]).shuffle(specs)
    elif stage == "calibration":
        for load in plan["loads"]:
            for action in ACTIONS:
                for target in plan["prefix_failure_targets"]:
                    for dep in DEPENDENCIES:
                        specs.append(dict(load=load, action=action, dependency=dep,
                                          repeat=0, prefix_failure_target=target,
                                          policy="fixed", limits="loose", family="equal"))
        random.Random(plan["order_seed"]+2).shuffle(specs)
    elif stage == "evaluation":
        blocks = [dict(load=load, limits="strict", family=family, repeat=rep,
                       dependency=dep, prefix_failure_target=target)
                  for load in plan["loads"] for target in plan["prefix_failure_targets"]
                  for family in ("E_more", "S_more")
                  for rep, dep in enumerate(DEPENDENCIES)]
        rng = random.Random(plan["order_seed"]+1)
        rng.shuffle(blocks)
        for index, block in enumerate(blocks):
            policies = list(POLICIES)
            rng.shuffle(policies)
            for policy in policies:
                specs.append(dict(block, block=index, policy=policy, action="a0"))
    else:
        raise ValueError("stage must be pilot, calibration or evaluation")
    for index, spec in enumerate(specs):
        spec["id"] = f"r02-{stage}-{index:03d}"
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


def analyze_episode(row, plan, frozen, reference=None):
    errors = []
    def check(condition, message):
        if not condition:
            errors.append(message)
    episode_id = row["id"]
    spec, action = row["spec"], row["action"]
    n, prefix = plan["operations"], plan["prefix_operations"]
    rate = plan["loads"][spec["load"]]
    timeout_ns = round(plan["operation_timeout_s"]*1e9)
    target = spec["prefix_failure_target"]
    planned_prefix = row["planned_prefix_failure_indices"]
    check(target in plan["prefix_failure_targets"], "undeclared prefix failure target")
    check(planned_prefix == sorted(set(planned_prefix)) and len(planned_prefix) == target,
          "planned prefix failure indices do not match target")
    check(planned_prefix == sorted(plan["prefix_failure_order"][:target]), "prefix failure pattern differs from declared plan")
    check(all(isinstance(i, int) and not isinstance(i, bool) and 0 <= i < prefix for i in planned_prefix),
          "planned prefix failure index outside the prefix")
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
    begins = [event for event in events if event["event"] == "episode_begin"]
    check(len(begins) == 1 and begins[0]["prefix_operations"] == prefix
          and begins[0]["prefix_failure_indices"] == planned_prefix, "episode begin prefix plan differs")
    responses = defaultdict(list)
    issued = defaultdict(list)
    for event in events:
        if event["event"] == "response_sent":
            responses[event["request_id"]].append(event)
            if event.get("fixture_issued"):
                issued[event["request_id"]].append(event)

    def call_deadline(call, expected=None, outer=None, max_duration_ns=None):
        deadline = call["deadline_ns"]
        check(isinstance(deadline, int) and not isinstance(deadline, bool), "noninteger HTTP deadline")
        check(call["start_ns"] <= call["end_ns"], "inverted HTTP call timestamps")
        check(call["within_deadline"] == (call["end_ns"] <= deadline), "HTTP deadline flag differs: "+call["request_id"])
        if expected is not None:
            check(deadline == expected, "HTTP absolute deadline differs: "+call["request_id"])
        if outer is not None:
            check(deadline <= outer, "HTTP deadline exceeds outer deadline: "+call["request_id"])
        if max_duration_ns is not None:
            check(deadline <= call["start_ns"]+max_duration_ns, "HTTP deadline exceeds per-call ceiling")
        return deadline

    all_calls = [call for op in operations for call in op["calls"]]
    all_calls += [row["initial_directory"], *row["readiness"]["calls"]]
    all_calls += [call for call in row["probe"].get("calls", []) if call is not None]
    check(len({call["request_id"] for call in all_calls}) == len(all_calls), "duplicate HTTP call request ID")
    for call in all_calls:
        call_deadline(call)
        check(call["endpoint"][0] in HOSTS, "HTTP call is outside the declared loopback fixture")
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
    prefix_503_indices = []
    prescribed_client_503_indices = []
    post_503_indices = []
    prefix_failure_causes = Counter()
    post_failure_causes = Counter()
    for op in operations:
        index = op["index"]
        expected_schedule_ns = (row["start_ns"]+round(index/rate*1e9) if index < prefix
                                else row["decision_ns"]+5_000_000+round((index-prefix)/rate*1e9))
        check(op["scheduled_ns"] == expected_schedule_ns, f"operation {index}: planned timestamp differs")
        check(op["request_id"] == f"{episode_id}:L:{index}", f"operation {index}: noncanonical request ID")
        check(op["scheduled_ns"] <= op["start_ns"] <= op["end_ns"], f"operation {index}: invalid timestamps")
        deadline = op["scheduled_ns"]+timeout_ns
        check(op["deadline_ns"] == deadline, f"operation {index}: recorded deadline differs")
        calls = op["calls"]
        docs = [call for call in calls if call["path"] == "/document"]
        check(len(docs) <= 1, f"operation {index}: multiple document attempts")
        for call in calls:
            call_deadline(call, expected=deadline)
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
        if docs and docs[-1].get("status") == 503:
            call = docs[-1]
            body = call.get("body") or {}
            if index < prefix:
                prefix_503_indices.append(index)
            else:
                post_503_indices.append(index)
            if body.get("response_reason") == "prescribed_prefix_503":
                prescribed_client_503_indices.append(index)
                check(index in planned_prefix and index < prefix, "prescribed client 503 outside planned prefix")
                check(body.get("operation_index") == index, "prescribed client 503 operation index differs")
                check(server_confirm(call, require_issued=False), "prescribed client 503 lacks server response")
                check(op["request_id"] not in issued, "prescribed 503 also issued a document")
        if not success:
            last = calls[-1] if calls else None
            if last is None:
                cause = op.get("error") or "no_http_call"
            elif last.get("status") is not None:
                cause = "http_"+str(last["status"])
                if last["end_ns"] > deadline:
                    cause += "_late"
                elif last.get("status") == 200:
                    cause += "_invalid_document_or_directory"
            else:
                cause = "transport_or_deadline"
            (prefix_failure_causes if index < prefix else post_failure_causes)[cause] += 1
        reconstructed.append(dict(index=index, success=success, latency_ms=latency))
    spent = sum(not op["success"] for op in reconstructed if op["index"] < prefix)
    post_errors = sum(not op["success"] for op in reconstructed if op["index"] >= prefix)
    prefix_error_indices = [op["index"] for op in reconstructed if op["index"] < prefix and not op["success"]]
    evidence = row["prefix_evidence"]
    sealed_ns = evidence["sealed_ns"]
    sealed_events = [event for event in events if event["event"] == "prefix_sealed"]
    check(len(sealed_events) == 1, "prefix seal event count differs")
    check(evidence["active_documents"] == 0, "prefix sealed with active document requests")
    check(evidence["metadata"].get("prefix_open") is False, "prefix remains open after seal")
    check(evidence["metadata"].get("prefix_sealed_ns") == sealed_ns, "prefix seal metadata time differs")
    check(evidence["metadata"].get("prefix_operations") == prefix, "sealed prefix length differs")
    check(evidence["metadata"].get("prefix_failure_indices") == planned_prefix, "sealed prefix plan differs")
    check(evidence["metadata"].get("episode_id") == episode_id, "foreign sealed prefix metadata")
    prefix_events = evidence["events"]
    check(prefix_events == events[:len(prefix_events)], "prefix evidence is not the final journal prefix")
    check(bool(prefix_events) and prefix_events[-1].get("event") == "prefix_sealed", "prefix evidence lacks terminal seal event")
    if len(sealed_events) == 1:
        seal = sealed_events[0]
        check(seal["monotonic_ns"] == sealed_ns, "prefix seal timestamp differs")
        check(seal["prefix_operations"] == prefix and seal["prefix_failure_indices"] == planned_prefix,
              "prefix seal event plan differs")
    check(all(op["end_ns"] <= sealed_ns for op in operations if op["index"] < prefix),
          "prefix operation remained unfinished at seal")
    check(sealed_ns <= row["decision_start_ns"] <= row["decision_end_ns"] <= row["decision_ns"],
          "prefix/selector timestamp order differs")
    selector_ms = (row["decision_end_ns"]-row["decision_start_ns"])/1e6
    check(close(row["selector_duration_ms"], selector_ms), "selector duration differs from raw timestamps")
    prescribed_events = [event for event in events if event.get("prescribed_prefix_failure")]
    prescribed_server_indices = []
    prescribed_failed_response_indices = []
    for event in prescribed_events:
        index = event.get("operation_index")
        check(event["event"] in ("response_sent", "response_failed")
              and event.get("response_reason") == "prescribed_prefix_503", "invalid prescribed response event")
        if event["event"] == "response_sent":
            prescribed_server_indices.append(index)
            check(event.get("status") == 503 and event.get("fixture_issued") is False,
                  "prescribed server response is not a non-issuing 503")
        elif event["event"] == "response_failed":
            prescribed_failed_response_indices.append(index)
        check(event.get("role") == "legitimate" and event.get("path") == "/document"
              and index in planned_prefix and event.get("request_id") == f"{episode_id}:L:{index}",
              "prescribed failure applied to an unexpected request")
        check(event["monotonic_ns"] <= sealed_ns and event.get("generation") == 0,
              "prescribed failure occurred after prefix seal or mutation")
    check(len(prescribed_server_indices) == len(set(prescribed_server_indices)), "duplicate prescribed server failure")
    prefix_target_achieved = (spent == target and sorted(prescribed_client_503_indices) == planned_prefix
                              and sorted(prescribed_server_indices) == planned_prefix
                              and sorted(prefix_error_indices) == planned_prefix)
    delivery = []
    for index in planned_prefix:
        op = next(op for op in operations if op["index"] == index)
        docs = [call for call in op["calls"] if call["path"] == "/document"]
        response = responses.get(op["request_id"], [])
        confirmed = bool(len(docs) == len(response) == 1 and docs[0].get("status") == 503
                         and docs[0]["end_ns"] <= docs[0]["deadline_ns"]
                         and (docs[0].get("body") or {}).get("response_reason") == "prescribed_prefix_503"
                         and response[0].get("prescribed_prefix_failure") is True
                         and response[0].get("status") == 503 and response[0].get("fixture_issued") is False
                         and response[0].get("operation_index") == index)
        delivery.append({"operation_index": index, "confirmed": confirmed})
    check(row["prefix_failure_delivery"] == delivery, "prefix delivery confirmations differ")
    additional_prefix_errors = sorted(set(prefix_error_indices)-set(planned_prefix))
    check(row["additional_prefix_error_indices"] == additional_prefix_errors, "additional prefix errors differ")
    prefix_target_achieved = prefix_target_achieved and all(item["confirmed"] for item in delivery)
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
            deadline = call_deadline(discover, outer=outer_deadline, max_duration_ns=200_000_000)
            body = discover.get("body") or {}
            valid_dir = (directory_ok(discover, episode_id, deadline)
                         and body.get("generation") == 1 and body.get("ready"))
            good = False
            if position < len(calls) and calls[position]["path"] == "/document":
                call = calls[position]
                position += 1
                check(valid_dir, "readiness document followed an invalid directory state")
                deadline = call_deadline(call, outer=outer_deadline, max_duration_ns=200_000_000)
                good = document_ok(call, episode_id, deadline, generation=1)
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
    initial_deadline = call_deadline(initial, expected=initial["start_ns"]+500_000_000)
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
        fresh_deadline = call_deadline(fresh_call, expected=fresh_call["start_ns"]+500_000_000)
        check(directory_ok(fresh_call, episode_id, fresh_deadline), "invalid probe fresh-field lookup")
        check(probe["dependency"] == spec["dependency"], "probe dependency differs")
        expected_endpoint = [old_meta["host"], old_meta["port"]] if "E" in spec["dependency"] else [fresh["host"], fresh["port"]]
        expected_descriptor = old_meta["descriptor"] if "S" in spec["dependency"] else fresh["descriptor"]
        check(old["endpoint"] == expected_endpoint and old["descriptor"] == expected_descriptor, "old probe did not use prescribed cached/fresh fields")
        check(old["start_ns"] >= mutation["mutation_end_ns"], "old probe preceded mutation completion")
        if action != "a0" and ready_ok:
            check(old["start_ns"] >= readiness["ready_ns"], "old probe preceded confirmed readiness")
        old_deadline = call_deadline(old, expected=old["start_ns"]+500_000_000)
        old_success = document_ok(old, episode_id, old_deadline)
        old_issued = old["request_id"] in issued
        if old_success:
            check(server_confirm(old), "successful old probe lacks server issuance")
        check(probe["old_success"] == old_success, "old probe success flag differs")
        check(probe["old_server_confirmed"] == old_issued, "old server confirmation flag differs")
        check(refresh["start_ns"] >= old["end_ns"]+round(plan["probe_refresh_delay_s"]*1e9), "probe refresh began before prescribed wait")
        refresh_ms = (refresh["end_ns"]-refresh["start_ns"])/1e6
        refresh_deadline = call_deadline(refresh, expected=refresh["start_ns"]+500_000_000)
        check(close(probe["refresh_duration_ms"], refresh_ms), "probe refresh duration differs")
        if new:
            new_meta = refresh.get("body") or {}
            check(directory_ok(refresh, episode_id, refresh_deadline), "new probe used an invalid refreshed directory")
            check(new["endpoint"] == [new_meta["host"], new_meta["port"]] and new["descriptor"] == new_meta["descriptor"], "new probe did not use refreshed fields")
            new_deadline = call_deadline(new, expected=new["start_ns"]+500_000_000)
            new_success = document_ok(new, episode_id, new_deadline)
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
    total_budget = limits[0]
    limits[0] -= spent
    check(row["spent_errors"] == spent, "prefix errors differ")
    check(row["limits"] == limits, "residual limits differ")
    check(row["successful_operations"] == len(latencies), "successful operation count differs")
    check(row["total_errors"] == spent+post_errors, "total operation errors differ")
    preexisting_breach = spent > total_budget
    new_breach = spent <= total_budget and spent+post_errors > total_budget
    excess_before = max(0, spent-total_budget)
    excess_after = max(0, spent+post_errors-total_budget)
    excess_increment = excess_after-excess_before
    check(row["error_budget_total"] == total_budget, "total error budget differs")
    check(row["preexisting_budget_violation"] == preexisting_breach, "preexisting error-budget breach differs")
    check(row["new_budget_violation"] == new_breach, "new error-budget breach differs")
    check(row["error_excess_increment"] == excess_increment, "error-budget excess increment differs")
    check(row["planned_operations"] == n, "declared operation count differs")
    check(all(close(actual, stored) for actual, stored in zip(X, row["X"])), "X differs from reconstructed metrics")
    check(not row["legitimate_success_without_server_event"], "runner recorded unconfirmed client success")
    quality = [value is None or value > bound for value, bound in zip(X, limits)]
    check(quality[0] == (spent+post_errors > total_budget), "whole-window and residual error-budget tests disagree")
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
    legacy_upper = reference["by_load"]["higher"][action] if reference is not None else None
    legacy_exceed = ([value is None or value > bound for value, bound in zip(X, legacy_upper)]
                     if legacy_upper is not None else None)
    check(row["reference_forecast"] == legacy_upper, "reference forecast differs from the frozen r01 vector")
    check(row["reference_forecast_exceedance_components"] == legacy_exceed, "reference exceedance differs")
    check(row["reference_forecast_sha256"] == plan["reference_forecast_sha256"], "episode reference forecast identity differs")
    diagnostic_map = {(policy, family): expected_action
                      for policy, family, expected_action in plan["reference_diagnostic_subset"]}
    diagnostic_action = diagnostic_map.get((spec["policy"], spec["family"]))
    diagnostic_member = diagnostic_action is not None
    if diagnostic_member:
        check(action == diagnostic_action, "prescribed reference-diagnostic action differs")
    cache_meta = row["cache_at_decision"]
    if cache_meta is not None:
        check(cache_meta.get("generation") == 0 and cache_meta.get("ready")
              and cache_meta.get("host") == old_meta.get("host")
              and cache_meta.get("port") == old_meta.get("port")
              and cache_meta.get("descriptor") == old_meta.get("descriptor"),
              "cache at decision does not describe the initial configuration")
    return {
        "id": episode_id, "policy": spec["policy"], "load": spec["load"],
        "actual_rate": rate, "prefix_failure_target": target,
        "limits_profile": spec["limits"], "family": spec["family"], "dependency": spec["dependency"],
        "repeat": spec["repeat"], "block": spec.get("block"), "action": action,
        "reason": row["decision"]["reason"], "baseline": row["decision"].get("baseline"),
        "valid_data": not errors, "validation_errors": errors,
        "planned_operations": n, "successful_operations": len(latencies),
        "spent_errors": spent, "total_errors": spent+post_errors,
        "prefix_operations": prefix, "post_operations": n-prefix,
        "error_budget_total": total_budget, "residual_error_budget": limits[0],
        "preexisting_budget_violation": preexisting_breach, "new_budget_violation": new_breach,
        "total_budget_violation": spent+post_errors > total_budget,
        "preexisting_error_excess": excess_before, "total_error_excess": excess_after,
        "error_excess_increment": excess_increment,
        "planned_prefix_failure_indices": planned_prefix, "prefix_error_indices": prefix_error_indices,
        "prefix_503_indices": prefix_503_indices, "post_503_indices": post_503_indices,
        "prescribed_client_503_indices": prescribed_client_503_indices,
        "prescribed_server_503_indices": prescribed_server_indices,
        "prescribed_failed_response_indices": prescribed_failed_response_indices,
        "additional_prefix_error_indices": additional_prefix_errors,
        "prefix_failure_delivery": delivery, "prefix_target_achieved": prefix_target_achieved,
        "prefix_failure_causes": dict(prefix_failure_causes), "post_failure_causes": dict(post_failure_causes),
        "prefix_sealed_ns": sealed_ns, "cache_present_at_decision": cache_meta is not None,
        "X": X, "limits": limits, "forecast": upper,
        "quality_violation_components": quality, "quality_violation": any(quality),
        "forecast_exceedance_components": exceed,
        "forecast_exceedance": any(exceed) if exceed is not None else None,
        "reference_forecast": legacy_upper, "reference_forecast_exceedance_components": legacy_exceed,
        "reference_forecast_exceedance": any(legacy_exceed) if legacy_exceed is not None else None,
        "reference_diagnostic_member": diagnostic_member,
        "reference_diagnostic_expected_action": diagnostic_action,
        "reference_primary_K0_member": diagnostic_member and target == 0,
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
        "selector_duration_ms": selector_ms,
    }


def descriptive(values):
    usable = [value for value in values if value is not None]
    return {"n": len(usable), "undefined": len(values)-len(usable),
            "min": min(usable) if usable else None,
            "median": statistics.median(usable) if usable else None,
            "max": max(usable) if usable else None}


def rates(rows, name):
    key, upper_key = {
        "quality": ("quality_violation_components", "limits"),
        "forecast": ("forecast_exceedance_components", "forecast"),
        "reference": ("reference_forecast_exceedance_components", "reference_forecast"),
    }[name]
    available = [row for row in rows if row[key] is not None]
    numeric = [[value is not None and value > bound for value, bound in zip(row["X"], row[upper_key])]
               for row in available]
    return {"denominator_windows": len(rows), "assessable_windows": len(available),
            "unavailable_windows": len(rows)-len(available),
            "any": sum(any(row[key]) for row in available),
            "any_observed_exceedance": sum(any(flags) for flags in numeric),
            "any_undefined_metric": sum(any(value is None for value in row["X"]) for row in available),
            "per_metric": {metric: sum(row[key][i] for row in available) for i, metric in enumerate(METRICS)},
            "observed_exceedance_per_metric": {metric: sum(flags[i] for flags in numeric) for i, metric in enumerate(METRICS)},
            "undefined_per_metric": {metric: sum(row["X"][i] is None for row in available) for i, metric in enumerate(METRICS)}}


def known_sum(rows, key):
    return sum(row[key] for row in rows if row.get(key) is not None)


def merged_counts(rows, key):
    counts = Counter()
    for row in rows:
        counts.update(row.get(key) or {})
    return dict(counts)


def aggregate(rows):
    active = [row for row in rows if row["action"] in ("aE", "aS")]
    held = [row for row in rows if row["action"] == "a0"]
    initially_within = [row for row in rows if row["preexisting_budget_violation"] is False]
    initially_over = [row for row in rows if row["preexisting_budget_violation"] is True]
    dependent = [row for row in rows if row["expected_old_information_invalid"]]
    unaffected = [row for row in rows if row["expected_old_information_invalid"] is False]
    return {
        "windows": len(rows), "valid_data_windows": sum(row["valid_data"] for row in rows),
        "actions": {a: sum(row["action"] == a for row in rows) for a in ("a0", "aE", "aS")},
        "reasons": dict(Counter(row["reason"] for row in rows)),
        "baseline_status": dict(Counter(row["baseline"] or "not_reported" for row in rows)),
        "planned_operations": known_sum(rows, "planned_operations"),
        "operation_accounting_complete_windows": sum(row["total_errors"] is not None for row in rows),
        "successful_operations": known_sum(rows, "successful_operations"),
        "total_errors": known_sum(rows, "total_errors"),
        "prefix_errors": known_sum(rows, "spent_errors"),
        "post_errors": sum(row["X"][0] for row in rows if row["X"][0] is not None),
        "spent_errors": descriptive([row["spent_errors"] for row in rows]),
        "spent_errors_distribution": dict(Counter(str(row["spent_errors"]) for row in rows)),
        "prefix_controls": {
            "target_achieved": sum(row["prefix_target_achieved"] is True for row in rows),
            "target_deviation": sum(row["prefix_target_achieved"] is False for row in rows),
            "target_unavailable": sum(row["prefix_target_achieved"] is None for row in rows),
            "prescribed_client_503": sum(len(row["prescribed_client_503_indices"]) for row in rows),
            "prescribed_server_503": sum(len(row["prescribed_server_503_indices"]) for row in rows),
            "prescribed_failed_responses": sum(len(row["prescribed_failed_response_indices"]) for row in rows),
            "additional_prefix_errors": sum(len(row["additional_prefix_error_indices"]) for row in rows),
            "prefix_failure_causes": merged_counts(rows, "prefix_failure_causes"),
            "post_failure_causes": merged_counts(rows, "post_failure_causes"),
            "cache_present_at_decision": sum(row["cache_present_at_decision"] is True for row in rows),
        },
        "error_budget": {
            "denominator_windows": len(rows),
            "assessable_windows": len(initially_within)+len(initially_over),
            "preexisting_violation_windows": len(initially_over),
            "initially_within_budget_windows": len(initially_within),
            "whole_window_violation_windows": sum(row["total_budget_violation"] is True for row in rows),
            "new_violation_windows": sum(row["new_budget_violation"] is True for row in rows),
            "new_violation_denominator": len(initially_within),
            "excess_before": known_sum(rows, "preexisting_error_excess"),
            "excess_after": known_sum(rows, "total_error_excess"),
            "excess_increment": known_sum(rows, "error_excess_increment"),
            "post_errors_when_preexisting": sum(row["X"][0] for row in initially_over if row["X"][0] is not None),
        },
        "quality": {"all_windows": rates(rows, "quality"), "active_assignments": rates(active, "quality"),
                    "preserved_windows": rates(held, "quality"),
                    "without_preexisting_error_breach": rates(initially_within, "quality")},
        "forecast_coverage": {"all_windows": rates(rows, "forecast"), "active_assignments": rates(active, "forecast"),
                              "preserved_windows": rates(held, "forecast")},
        "reference_forecast_coverage": {"all_windows": rates(rows, "reference"),
                                        "active_assignments": rates(active, "reference"),
                                        "preserved_windows": rates(held, "reference")},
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


def paired_table(pairs, flag):
    assessed = [p for p in pairs if p[flag]["full"] is not None and p[flag]["no_limits"] is not None]
    result = {
        "denominator_blocks": len(pairs), "assessable_blocks": len(assessed),
        "unavailable_blocks": len(pairs)-len(assessed),
        "full_ok_control_violation": sum(p[flag]["full"] is False and p[flag]["no_limits"] is True for p in assessed),
        "full_violation_control_ok": sum(p[flag]["full"] is True and p[flag]["no_limits"] is False for p in assessed),
        "both_violate": sum(p[flag]["full"] is True and p[flag]["no_limits"] is True for p in assessed),
        "both_ok": sum(p[flag]["full"] is False and p[flag]["no_limits"] is False for p in assessed),
    }
    controls_bad = sum(p[flag]["no_limits"] is True for p in assessed)
    result["control_violation_denominator"] = controls_bad
    result["favorable_discordance_fraction_all_blocks"] = (result["full_ok_control_violation"]/len(pairs) if pairs else None)
    result["favorable_discordance_fraction_control_violations"] = (result["full_ok_control_violation"]/controls_bad if controls_bad else None)
    return result


def summarize_pairs(pairs):
    matching = [p for p in pairs if p["full_control_selector_inputs_match"]]
    strict = [p for p in pairs if p["strict_full_control_match"]]
    eligible = [p for p in strict if p["preexisting_budget_violation"]["full"] is False
                and p["preexisting_budget_violation"]["no_limits"] is False]
    initially_over = [p for p in strict if p["preexisting_budget_violation"]["full"] is True]
    all_three = [p for p in pairs if p["strict_all_three_match"]]
    return {
        "blocks": len(pairs),
        "action_matrix_full_rows_control_columns": {
            a: {b: sum(p["actions"]["full"] == a and p["actions"]["no_limits"] == b for p in pairs)
                for b in ACTIONS} for a in ACTIONS},
        "same_action": sum(p["same_full_control_action"] for p in pairs),
        "active_to_preserve": sum(p["actions"]["full"] == "a0" and p["actions"]["no_limits"] in ("aE", "aS") for p in pairs),
        "active_to_different_active": sum(p["actions"]["full"] in ("aE", "aS") and p["actions"]["no_limits"] in ("aE", "aS")
                                          and not p["same_full_control_action"] for p in pairs),
        "full_control_matching_selector_inputs": len(matching),
        "full_control_different_spent_errors": sum(not p["full_control_spent_errors_equal"] for p in pairs),
        "blocks_with_any_spent_variation": sum(not p["all_three_spent_errors_equal"] for p in pairs),
        "prefix_error_range": descriptive([p["prefix_error_range"] for p in pairs]),
        "strict_matched_full_control_blocks": len(strict),
        "strict_matched_all_three_blocks": len(all_three),
        "new_breach_eligible_matched_blocks": len(eligible),
        "preexisting_breach_matched_blocks": len(initially_over),
        "quality_pairs_all_observed": paired_table(pairs, "quality_violation"),
        "error_budget_pairs_all_observed": paired_table(pairs, "total_budget_violation"),
        "error_budget_pairs_matched_without_preexisting_breach": paired_table(eligible, "total_budget_violation"),
        "new_error_budget_pairs_matched_without_preexisting_breach": paired_table(eligible, "new_budget_violation"),
        "quality_pairs_matched_without_preexisting_error_breach": paired_table(eligible, "quality_violation"),
        "post_errors_control_minus_full_matched": descriptive([p["X"]["no_limits"][0]-p["X"]["full"][0] for p in strict]),
        "post_errors_full_minus_keep_matched_all_three": descriptive([p["X"]["full"][0]-p["X"]["keep"][0] for p in all_three]),
        "post_errors_control_minus_keep_matched_all_three": descriptive([p["X"]["no_limits"][0]-p["X"]["keep"][0] for p in all_three]),
        "interpretation": "Descriptive discordant outcomes in separate executions. Preexisting error-budget breaches are excluded only from the explicitly labelled new-breach denominator, not from all-window results.",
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
        factors = [(r["load"], r["limits_profile"], r["family"], r["dependency"], r["repeat"], r["prefix_failure_target"])
                   for r in group.values()]
        factors_match = len(set(factors)) == 1
        spent_known = all(r["spent_errors"] is not None for r in group.values())
        pair_spent_known = full["spent_errors"] is not None and control["spent_errors"] is not None
        pair_e_equal = pair_spent_known and full["spent_errors"] == control["spent_errors"]
        all_e_equal = spent_known and len({r["spent_errors"] for r in group.values()}) == 1
        selector_match = bool(factors_match and pair_e_equal and full["limits"] == control["limits"])
        prefix_pair_match = (full["planned_prefix_failure_indices"] == control["planned_prefix_failure_indices"]
                             and full["prefix_error_indices"] == control["prefix_error_indices"]
                             and full["prescribed_client_503_indices"] == control["prescribed_client_503_indices"])
        all_prefix_match = all(group[p]["planned_prefix_failure_indices"] == full["planned_prefix_failure_indices"]
                               and group[p]["prefix_error_indices"] == full["prefix_error_indices"]
                               and group[p]["prescribed_client_503_indices"] == full["prescribed_client_503_indices"] for p in POLICIES)
        strict_pair = selector_match and prefix_pair_match and full["valid_data"] and control["valid_data"]
        strict_all = strict_pair and all_e_equal and all_prefix_match and keep["valid_data"]
        pair = {
            "block": index, "load": full["load"], "actual_rate": full["actual_rate"],
            "limits_profile": full["limits_profile"], "family": full["family"],
            "dependency": full["dependency"], "prefix_failure_target": full["prefix_failure_target"],
            "ids": {p: group[p]["id"] for p in POLICIES},
            "actions": {p: group[p]["action"] for p in POLICIES},
            "reasons": {p: group[p]["reason"] for p in POLICIES},
            "baseline_status": {p: group[p]["baseline"] for p in POLICIES},
            "spent_errors": {p: group[p]["spent_errors"] for p in POLICIES},
            "limits": {p: group[p]["limits"] for p in POLICIES},
            "X": {p: group[p]["X"] for p in POLICIES},
            "total_errors": {p: group[p]["total_errors"] for p in POLICIES},
            "error_excess_increment": {p: group[p]["error_excess_increment"] for p in POLICIES},
            "prefix_target_achieved": {p: group[p]["prefix_target_achieved"] for p in POLICIES},
            "factors_match": factors_match,
            "full_control_selector_inputs_match": selector_match,
            "full_control_spent_errors_equal": pair_e_equal,
            "all_three_spent_errors_equal": all_e_equal,
            "full_control_prefix_pattern_matches": prefix_pair_match,
            "strict_full_control_match": strict_pair,
            "strict_all_three_match": strict_all,
            "prefix_error_range": max(r["spent_errors"] for r in group.values())-min(r["spent_errors"] for r in group.values()) if spent_known else None,
            "same_full_control_action": full["action"] == control["action"],
        }
        for flag in ("quality_violation", "preexisting_budget_violation", "total_budget_violation", "new_budget_violation"):
            pair[flag] = {p: group[p][flag] for p in POLICIES}
        pairs.append(pair)
    result = summarize_pairs(pairs)
    result["by_load"] = {key: summarize_pairs([p for p in pairs if p["load"] == key]) for key in sorted({p["load"] for p in pairs})}
    result["by_prefix_failure_target"] = {str(key): summarize_pairs([p for p in pairs if p["prefix_failure_target"] == key])
                                           for key in sorted({p["prefix_failure_target"] for p in pairs})}
    result["rows"] = pairs
    return result


def save_csv(path, rows):
    fields = ["id", "policy", "load", "actual_rate", "prefix_failure_target", "limits_profile", "family", "dependency", "repeat", "block", "action", "reason", "baseline",
              "valid_data", "validation_errors", "planned_operations", "successful_operations", "spent_errors", "total_errors",
              "prefix_operations", "post_operations", "error_budget_total", "residual_error_budget",
              "preexisting_budget_violation", "new_budget_violation", "total_budget_violation",
              "preexisting_error_excess", "total_error_excess", "error_excess_increment",
              "prefix_target_achieved", "planned_prefix_failure_indices", "prefix_error_indices",
              "prefix_503_indices", "post_503_indices", "prescribed_client_503_indices", "prescribed_server_503_indices",
              "prescribed_failed_response_indices", "additional_prefix_error_indices", "prefix_failure_delivery",
              "prefix_failure_causes", "post_failure_causes", "prefix_sealed_ns", "cache_present_at_decision",
              *["X_"+m for m in METRICS], *["limit_"+m for m in METRICS], *["U_"+m for m in METRICS],
              *["reference_U_"+m for m in METRICS],
              "quality_violation", *["quality_violation_"+m for m in METRICS], "forecast_exceedance", *["forecast_exceedance_"+m for m in METRICS],
              "reference_forecast_exceedance", *["reference_forecast_exceedance_"+m for m in METRICS],
              "reference_diagnostic_member", "reference_diagnostic_expected_action", "reference_primary_K0_member",
              "selected_forecast_violates_limits", "cpu_samples_used", "raw_cpu_peak", "ready", "readiness_cycles",
              "expected_old_information_invalid", "old_success", "old_server_issued", "new_success", "new_server_issued",
              "invalidation_semantics_match", "probe_error", "probe_refresh_duration_ms", "probe_resume_from_first_ms", "selector_duration_ms",
              "failed_client_operations_with_server_issuance"]
    with Path(path).open("w", newline="", encoding="utf-8") as dest:
        writer = csv.DictWriter(dest, fieldnames=fields)
        writer.writeheader()
        for row in rows:
            flat = {key: row.get(key) for key in fields}
            for key, value in list(flat.items()):
                if isinstance(value, (dict, list)):
                    flat[key] = json.dumps(value, ensure_ascii=False, allow_nan=False)
            for prefix, key in [("X", "X"), ("limit", "limits"), ("U", "forecast"),
                                ("reference_U", "reference_forecast"),
                                ("quality_violation", "quality_violation_components"), ("forecast_exceedance", "forecast_exceedance_components"),
                                ("reference_forecast_exceedance", "reference_forecast_exceedance_components")]:
                values = row[key]
                for i, metric in enumerate(METRICS):
                    flat[prefix+"_"+metric] = values[i] if values is not None else None
            writer.writerow(flat)


def load_reference(plan):
    path = HERE/"reference_v01_forecasts.json"
    reference = load_json(path)
    finite_tree(reference)
    digest = sha(path)
    if digest != plan["reference_forecast_sha256"]:
        raise ValueError("diagnostic r01 forecast differs from the predeclared fingerprint")
    origin = HERE.parent
    origin_forecast = origin/"data"/"forecasts.json"
    if sha(origin_forecast) != digest:
        raise ValueError("diagnostic forecast is not an exact copy of the archived r01 forecast")
    old_plan = load_json(origin/"plan.json")
    if sha(origin/"plan.json") != reference["plan_sha256"]:
        raise ValueError("r01 reference source plan differs")
    context = plan["reference_forecast_context"]
    if context["source_load"] != "higher" or context["source_rate"] != 160 or old_plan["loads"]["higher"] != 160:
        raise ValueError("r01 reference load mapping differs")
    for name, fingerprint in reference["code_sha256"].items():
        if sha(origin/name) != fingerprint:
            raise ValueError("r01 reference source code differs: "+name)
    old_manifest_path = origin/"data"/"calibration"/"run_manifest.json"
    if sha(old_manifest_path) != reference["calibration_manifest_sha256"]:
        raise ValueError("r01 reference calibration manifest differs")
    old_manifest = load_json(old_manifest_path)
    old_files = {p.name: sha(p) for p in (origin/"data"/"calibration").glob("episode-*.json.gz")}
    if old_files != reference["source_hashes"] or len(old_files) != reference["calibration_episodes"]:
        raise ValueError("r01 reference calibration archive differs")
    if old_manifest["source_sha256"] != reference["code_sha256"] or old_manifest["plan_sha256"] != reference["plan_sha256"]:
        raise ValueError("r01 reference manifest provenance differs")
    return reference, {"sha256": digest, "source_load": "higher", "source_rate": 160,
                       "role": "diagnostic_only", "copied_bytes_match_r01": True,
                       "source_plan_code_manifest_and_episode_hashes_verified": True,
                       "origin_calibration_episodes": len(old_files)}


def retained_unavailable_episode(raw, plan, error):
    """Keep a scheduled row when its raw structure cannot be reconstructed.

    Recorded counts are not substituted for unavailable measurements. The row
    remains in all-window denominators; strict comparisons require valid data.
    """
    spec = raw.get("spec", {})
    target = spec.get("prefix_failure_target")
    diagnostic_map = {(p, f): a for p, f, a in plan["reference_diagnostic_subset"]}
    expected_action = diagnostic_map.get((spec.get("policy"), spec.get("family")))
    row = {key: None for key in (
        "baseline", "successful_operations", "spent_errors", "total_errors", "residual_error_budget",
        "preexisting_budget_violation", "new_budget_violation", "total_budget_violation",
        "preexisting_error_excess", "total_error_excess", "error_excess_increment", "prefix_sealed_ns",
        "prefix_target_achieved", "cache_present_at_decision", "quality_violation_components", "quality_violation",
        "forecast", "forecast_exceedance_components", "forecast_exceedance", "reference_forecast",
        "reference_forecast_exceedance_components", "reference_forecast_exceedance", "selected_forecast_violates_limits",
        "raw_cpu_peak", "cpu_samples_used", "failed_client_operations_with_server_issuance", "ready", "readiness_cycles",
        "expected_old_information_invalid", "old_success", "old_server_issued", "new_success", "new_server_issued",
        "invalidation_semantics_match", "probe_error", "probe_refresh_duration_ms", "probe_resume_from_first_ms", "selector_duration_ms",
    )}
    row.update({"id": raw.get("id", spec.get("id")), "policy": spec.get("policy"), "load": spec.get("load"),
                "actual_rate": plan["loads"].get(spec.get("load")), "prefix_failure_target": target,
                "limits_profile": spec.get("limits"), "family": spec.get("family"), "dependency": spec.get("dependency"),
                "repeat": spec.get("repeat"), "block": spec.get("block"), "action": raw.get("action"),
                "reason": "measurement_unavailable", "valid_data": False,
                "validation_errors": [f"{type(error).__name__}: {error}"],
                "planned_operations": plan["operations"], "prefix_operations": plan["prefix_operations"],
                "post_operations": plan["operations"]-plan["prefix_operations"],
                "error_budget_total": plan["limits"][spec["limits"]][0],
                "X": [None]*4, "limits": [None]*4, "undefined_components": [True]*4,
                "reference_diagnostic_member": expected_action is not None,
                "reference_diagnostic_expected_action": expected_action,
                "reference_primary_K0_member": expected_action is not None and target == 0})
    for key in ("planned_prefix_failure_indices", "prefix_error_indices", "prefix_503_indices", "post_503_indices",
                "prescribed_client_503_indices", "prescribed_server_503_indices", "prescribed_failed_response_indices",
                "additional_prefix_error_indices", "prefix_failure_delivery"):
        row[key] = []
    row["planned_prefix_failure_indices"] = list(plan["prefix_failure_order"][:target])
    row["prefix_failure_causes"] = {}
    row["post_failure_causes"] = {}
    return row


def reconstruct_all(records, plan, frozen, reference):
    results = []
    for raw in records:
        try:
            results.append(analyze_episode(raw, plan, frozen, reference))
        except Exception as error:
            results.append(retained_unavailable_episode(raw, plan, error))
    return results


def exceedance_details(rows, upper_key, flag_key):
    details = []
    for row in rows:
        upper = row.get(upper_key)
        flags = row.get(flag_key)
        if upper is None or flags is None or not any(flags):
            continue
        components = []
        for i, flag in enumerate(flags):
            if flag:
                value = row["X"][i]
                components.append({"metric": METRICS[i], "X": value, "U": upper[i],
                                   "limit": row["limits"][i], "undefined": value is None,
                                   "difference": value-upper[i] if value is not None else None})
        details.append({"id": row["id"], "policy": row["policy"], "load": row["load"],
                        "prefix_failure_target": row["prefix_failure_target"], "spent_errors": row["spent_errors"],
                        "family": row["family"], "dependency": row["dependency"], "action": row["action"],
                        "quality_violation": row["quality_violation"], "components": components})
    return details


def diagnostic_summary(rows):
    groups = defaultdict(list)
    for row in rows:
        groups[(row["load"], row["reference_diagnostic_expected_action"] or row["action"])].append(row)
    return {
        "windows": len(rows), "valid_data_windows": sum(row["valid_data"] for row in rows),
        "ids": [row["id"] for row in rows],
        "action_counts": dict(Counter(row["action"] for row in rows)),
        "prefix_target_achieved": sum(row["prefix_target_achieved"] is True for row in rows),
        "actual_spent_errors": descriptive([row["spent_errors"] for row in rows]),
        "reference_coverage": rates(rows, "reference"), "current_coverage": rates(rows, "forecast"),
        "by_load": {key: {"reference": rates([r for r in rows if r["load"] == key], "reference"),
                          "current": rates([r for r in rows if r["load"] == key], "forecast")}
                    for key in sorted({r["load"] for r in rows})},
        "by_load_action": [{"load": load, "action": action, "windows": len(group),
                            "reference": rates(group, "reference"), "current": rates(group, "forecast"),
                            "metrics": {metric: descriptive([r["X"][i] for r in group]) for i, metric in enumerate(METRICS)}}
                           for (load, action), group in sorted(groups.items(), key=lambda item: (str(item[0][0]), str(item[0][1])))],
        "reference_exceedance_details": exceedance_details(rows, "reference_forecast", "reference_forecast_exceedance_components"),
    }


def reference_diagnostics(rows, plan):
    prescribed = [row for row in rows if row["reference_diagnostic_member"]]
    primary = [row for row in rows if row["reference_primary_K0_member"]]
    selected = [row for row in rows if row["policy"] == "full"]
    expected_total = len(plan["loads"])*len(plan["prefix_failure_targets"])*len(DEPENDENCIES)*len(plan["reference_diagnostic_subset"])
    expected_primary = len(plan["loads"])*len(DEPENDENCIES)*len(plan["reference_diagnostic_subset"])
    if len(prescribed) != expected_total or len(primary) != expected_primary:
        raise ValueError("predeclared reference-diagnostic subset cardinality differs")
    return {
        "origin": "r01/higher/160 operations per second, same archived vectors for both r02 loads",
        "selection_rule": "Membership is prescribed by policy and family, never by the measured outcome or observed action.",
        "prescribed_all_targets": diagnostic_summary(prescribed),
        "prescribed_target_zero_primary": diagnostic_summary(primary),
        "full_after_selection": diagnostic_summary(selected),
        "full_active_after_selection": diagnostic_summary([row for row in selected if row["action"] in ("aE", "aS")]),
        "full_preserved_after_selection": diagnostic_summary([row for row in selected if row["action"] == "a0"]),
        "limitation": "The target-zero primary subset tests the declared load/time transfer with no prescribed prefix errors. Other targets additionally change prefix outcomes. Actual additional errors, if any, are retained. The full-selector subset is reported separately after selection.",
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--stage", choices=("pilot", "calibration", "evaluation"), required=True)
    parser.add_argument("--out", "--output", dest="output", type=Path, required=True)
    args = parser.parse_args(argv)
    args.output.mkdir(parents=True, exist_ok=True)
    try:
        plan = load_json(HERE/"plan.json")
        plan_hash = sha(HERE/"plan.json")
        if (plan["loads"] != {"reference": 160, "shifted": 240}
                or plan["prefix_failure_targets"] != list(PREFIX_TARGETS)
                or plan["dependencies"] != list(DEPENDENCIES)
                or plan["evaluation_limits"] != "strict"
                or plan["limits"]["strict"] != [4, 25, 80, .1]):
            raise ValueError("r02 factor structure differs from this independent analysis specification")
        reference, reference_provenance = load_reference(plan)
        for label, target in plan["availability_targets"].items():
            total_budget = math.floor(plan["operations"]*(1-Fraction(target)))
            if plan["limits"][label][0] != total_budget:
                raise ValueError(f"{label}: total error budget differs from N and availability target")
        code = {name: sha(HERE/name) for name in ("runner.py", "service.py", "selector.py")}
        records, manifest, fingerprints = checked_dataset(args.data, args.stage, plan, plan_hash, code)
        if manifest["reference_forecast_sha256"] != reference_provenance["sha256"]:
            raise ValueError("manifest diagnostic reference forecast differs")
        frozen = None
        if args.stage == "evaluation":
            calibration, calibration_manifest, calibration_hashes = checked_dataset(args.data, "calibration", plan, plan_hash, code)
            frozen = load_json(args.data/"forecasts.json")
            if frozen["plan_sha256"] != plan_hash or frozen["code_sha256"] != code:
                raise ValueError("forecast plan/source identity differs")
            if frozen["reference_forecast_sha256"] != reference_provenance["sha256"]:
                raise ValueError("frozen r02 forecast records a different diagnostic reference")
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
            reconstructed_calibration = reconstruct_all(calibration, plan, None, reference)
            if not all(row["valid_data"] for row in reconstructed_calibration):
                raise ValueError("calibration fails independent raw-data reconstruction")
            for load in plan["loads"]:
                for action in ("a0", "aE", "aS"):
                    group = [row for row in reconstructed_calibration if row["load"] == load and row["action"] == action]
                    if len(group) != 12:
                        raise ValueError("r02 forecast is not based on 12 calibration windows per load/action")
                    if any(value is None for row in group for value in row["X"]):
                        raise ValueError("undefined calibration metric in forecast reconstruction")
                    maxima = [max(row["X"][i] for row in group) for i in range(4)]
                    expected_upper = [maxima[0]+1, 1.25*maxima[1]+2,
                                      min(100, maxima[2]+5), 0 if action == "a0" else 1.25*maxima[3]+.01]
                    if not all(close(a, b) for a, b in zip(expected_upper, frozen["by_load"][load][action])):
                        raise ValueError(f"{load}/{action}: frozen envelope differs from reconstructed calibration maxima")
        rows = reconstruct_all(records, plan, frozen, reference)
        groups = []
        grouped = defaultdict(list)
        for row in rows:
            grouped[(row["policy"], row["load"], row["prefix_failure_target"], row["limits_profile"], row["family"])].append(row)
        for (policy, load, target, limits, family), group in sorted(grouped.items()):
            groups.append(dict(policy=policy, load=load, prefix_failure_target=target,
                               limits_profile=limits, family=family, summary=aggregate(group)))
        summary = {"stage": args.stage, "analyzed_utc": datetime.now(timezone.utc).isoformat(),
                   "status": "valid" if all(row["valid_data"] for row in rows) else "measurement_validation_failed",
                   "independent_analysis": "No runner/service/selector function imported; raw outcomes and timestamps recomputed.",
                   "plan_sha256": plan_hash, "code_sha256": code, "analyzer_sha256": sha(__file__),
                   "manifest_sha256": sha(args.data/args.stage/"run_manifest.json"), "episode_sha256": fingerprints,
                   "forecast_sha256": sha(args.data/"forecasts.json") if frozen else None,
                   "reference_forecast_provenance": reference_provenance,
                   "overall": aggregate(rows), "groups": groups,
                   "by_policy": {key: aggregate([row for row in rows if row["policy"] == key]) for key in sorted({r["policy"] for r in rows})},
                   "by_load": {key: aggregate([row for row in rows if row["load"] == key]) for key in sorted({r["load"] for r in rows})},
                   "by_limits": {key: aggregate([row for row in rows if row["limits_profile"] == key]) for key in sorted({r["limits_profile"] for r in rows})},
                   "by_family": {key: aggregate([row for row in rows if row["family"] == key]) for key in sorted({r["family"] for r in rows})},
                   "by_action": {key: aggregate([row for row in rows if row["action"] == key]) for key in ACTIONS},
                   "by_prefix_failure_target": {str(key): aggregate([row for row in rows if row["prefix_failure_target"] == key])
                                                for key in sorted({r["prefix_failure_target"] for r in rows})},
                   "validation_errors": {row["id"]: row["validation_errors"] for row in rows if row["validation_errors"]},
                   "prefix_target_deviation_ids": [row["id"] for row in rows if row["prefix_target_achieved"] is not True],
                   "current_forecast_exceedance_details": exceedance_details(rows, "forecast", "forecast_exceedance_components"),
                   "limitations": [
                       "Descriptive counts on a local fixture; no binomial intervals or population generalization.",
                       "The refreshed probe is a permitted scripted client; document issuance is not an intrusion outcome.",
                       "Probe resumption includes the fixed protocol refresh wait and is not an estimated attacker rediscovery time.",
                       "CPU is the maximum of bounded one-core-equivalent full sampling intervals inside the window; raw peaks are retained.",
                       "Readiness requires three consecutive generation-1 successes; exact recorded HTTP deadlines and response timestamps are checked independently, including the decision-based outer deadline.",
                       "Selector duration is independently reconstructed from recorded decision start/end timestamps.",
                       "Prescribed prefix failure targets never replace actual failures; deviations remain in the data and are reported separately.",
                       "Whole-window error breaches include preexisting breaches; only explicitly labelled matched new-breach comparisons exclude e greater than the total error budget.",
                       "The archived r01 higher-load forecast is diagnostic only; r02 decisions are checked against the new r02 calibration forecast.",
                       "Undefined metrics are counted as failures of the corresponding limit and are retained, not dropped.",
                   ]}
        if args.stage == "evaluation":
            summary["paired_full_no_limits"] = paired_results(rows)
            summary["frozen_forecast_recomputed_from_raw_calibration"] = True
            summary["reference_diagnostics"] = reference_diagnostics(rows, plan)
            if not any(row["spent_errors"] for row in rows):
                summary["limitations"].append("All measured prefixes had zero errors; depletion of an already partly spent error budget was not exercised in this measured series.")
            if not any(row["policy"] == "full" and row["action"] == "a0" for row in rows):
                summary["limitations"].append("The full selector chose an active action in every evaluation window; its preservation gates were not exercised in the measured evaluation.")
        if sha(HERE/"plan.json") != plan_hash or any(sha(HERE/name) != digest for name, digest in code.items()):
            raise ValueError("plan or measured source changed during analysis")
        if sha(HERE/"reference_v01_forecasts.json") != reference_provenance["sha256"]:
            raise ValueError("diagnostic reference changed during analysis")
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
