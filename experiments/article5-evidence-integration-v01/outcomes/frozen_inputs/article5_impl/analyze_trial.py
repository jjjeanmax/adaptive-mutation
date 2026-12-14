#!/usr/bin/env python3
"""Independent, passive analysis of the fixed benign Article 5 trial.

Uses only the Python standard library and saved JSON/bytes. No coordinator,
adapter, selector, runner, service or observer code is imported or executed.
All assigned episodes and business-operation slots remain in denominators.
The named condition is a grouping label, never the admission oracle.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import random
import statistics
from collections import Counter
from fractions import Fraction
from pathlib import Path

CONDITIONS = ("unchanged", "relevant_task_finished", "unrelated_task_finished",
              "candidate_forecast_revoked", "budget_spent",
              "temporal_competitor_eligibility_changes")
PROTOCOLS = ("precheck_control", "atomic_revalidation")
DOCUMENT = b"article5 ordinary service document\nalpha\nbeta\ngamma\n"
DOCUMENT_HASH = hashlib.sha256(DOCUMENT).hexdigest()
PHASES = {f"q{i}" for i in range(6)}
ADAPTER_READS = {"source_mode", "fixture_note", "phase_set", "intervention_basis",
                 "source_contract_verified", "resource_mapping_verified", "hypotheses",
                 "selector_scales", "selector_order"}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def number(value):
    if isinstance(value, bool) or value is None:
        raise ValueError("a finite numeric value is required")
    return Fraction(str(value))


def exact_equal(actual, expected):
    if isinstance(expected, bool):
        return type(actual) is bool and actual is expected
    return actual is not None and canonical(actual) == canonical(expected)


def quantiles(values):
    values = sorted(values)
    if not values:
        return {"n": 0, "p50": None, "p95": None, "max": None}
    return {"n": len(values), "p50": statistics.median(values),
            "p95": values[math.ceil(.95 * len(values)) - 1], "max": values[-1]}


def time_checks(prefix, window, now):
    low, high = window.get("not_before_ns"), window.get("expires_ns")
    return {prefix + ":not_before": low is None or now >= low,
            prefix + ":not_after": high is None or now <= high}


def independent_state(facts, actions, now):
    """Recompute current gates and finite E/S selection with Fraction arithmetic."""
    budget, limits = facts["@budget"], facts["@limits"]
    allowance = number(budget["assigned"]) * (1 - number(budget["minimum_success"]))
    allowed = allowance.numerator // allowance.denominator
    remaining = allowed - budget["errors"]
    upper_limits = (Fraction(remaining), number(limits["latency_ms"]),
                    number(limits["cpu_percent"]), number(limits["readiness_s"]))
    signature, forecasts, forecast_valid = {}, {}, {}
    read_keys = ADAPTER_READS | {"@budget", "@limits", "@busy", "@catalogue", "@selector",
                               "context", "model.digest", "intervention_basis", "forecast.a0"}
    context = facts.get("context")
    for name, key in [("a0", "forecast.a0")] + [(a["name"], a["forecast_key"]) for a in actions]:
        read_keys.add(key)
        value = facts.get(key)
        if not isinstance(value, dict) or not isinstance(value.get("upper"), list) or len(value["upper"]) != 4:
            forecasts[name], forecast_valid[name] = None, False
            continue
        vector = tuple(number(x) for x in value["upper"])
        checks = time_checks("forecast:" + name, value, now)
        signature.update(checks)
        forecasts[name] = vector
        forecast_valid[name] = (value.get("qualified") is True
            and isinstance(value.get("epoch"), str) and bool(value["epoch"])
            and isinstance(context, str) and bool(context) and value.get("context") == context
            and all(checks.values()) and all(x >= 0 for x in vector)
            and (name != "a0" or vector[3] == 0))
    baseline = forecast_valid.get("a0", False)
    baseline_status = "unknown" if not baseline else (
        "violation" if any(x > y for x, y in zip(forecasts["a0"], upper_limits)) else "within_forecast_limits")
    detail, eligible = {}, []
    for action in actions:
        name = action["name"]
        checks = time_checks("action:" + name, action["time_window"], now)
        signature.update(checks)
        required = []
        for requirement in action["requirements"]:
            read_keys.add(requirement["key"])
            if not exact_equal(facts.get(requirement["key"]), requirement["expected"]):
                required.append(requirement["key"])
        read_keys.update((action["phase_key"], action["config_key"]))
        phases = facts.get(action["phase_key"])
        phase_valid = (isinstance(phases, list) and bool(phases) and
                       all(type(x) is str and x in PHASES for x in phases) and "q0" not in phases)
        config = facts.get(action["config_key"])
        semantic = (not required and phase_valid and type(config) is int and config >= 0
                    and facts.get("intervention_basis") is True
                    and isinstance(facts.get("model.digest"), str) and bool(facts["model.digest"])
                    and facts.get("@busy") is None)
        current = bool(semantic and baseline and forecast_valid[name] and all(checks.values()))
        vector = forecasts[name]
        numeric = vector is not None and all(x <= y for x, y in zip(vector, upper_limits))
        detail[name] = {"required_false": required, "phase_valid": phase_valid,
                        "forecast_valid": forecast_valid[name], "current": current,
                        "numeric_valid": numeric,
                        "budget_insufficient": vector is not None and vector[0] > upper_limits[0]}
        if current and numeric:
            eligible.append(name)
    phases = facts.get("phase_set")
    phase_adapter_ok = (isinstance(phases, list) and bool(phases) and
                        len(phases) == len(set(phases)) and set(phases) <= PHASES and "q0" not in phases)
    mode = facts.get("source_mode")
    source_ok = (mode == "declared_component_fixture" and isinstance(facts.get("fixture_note"), str)
                 and bool(facts["fixture_note"].strip())) or (
                    mode == "observed_phase_set" and facts.get("source_contract_verified") is True
                    and facts.get("resource_mapping_verified") is True)
    selected, coverage, cost = "a0", {}, {}
    if baseline and phase_adapter_ok and source_ok and facts.get("intervention_basis") is True:
        catalogue = facts.get("hypotheses")
        if not isinstance(catalogue, list) or not catalogue or any(not isinstance(h, list) or not h for h in catalogue):
            raise ValueError("unsupported or missing saved hypothesis catalogue")
        dependencies = {"E": {"E"}, "S": {"S"}, "ES": {"E", "S"}, "X": set()}
        if any(c not in dependencies for h in catalogue for c in h):
            raise ValueError("analysis supports only the preregistered compact E/S catalogue")
        mutations = {"aE": {"E"}, "aS": {"S"}}
        scales = tuple(number(x) for x in facts.get("selector_scales", [1, 20, 10, 4]))
        order = facts.get("selector_order", ["aE", "aS"])
        if len(scales) != 4 or any(x <= 0 for x in scales) or set(order) != set(mutations):
            raise ValueError("invalid saved selection parameters")
        for name in eligible:
            coverage[name] = min(Fraction(sum(bool(dependencies[c] & mutations[name]) for c in h), len(h)) for h in catalogue)
        positive = [a for a in eligible if coverage[a] > 0]
        for name in positive:
            cost[name] = max(max(Fraction(0), forecasts[name][j] - forecasts["a0"][j]) / scales[j] for j in range(4))
        def dominates(a, b):
            return (coverage[a] >= coverage[b] and all(x <= y for x, y in zip(forecasts[a], forecasts[b]))
                    and (coverage[a] > coverage[b] or any(x < y for x, y in zip(forecasts[a], forecasts[b]))))
        front = [a for a in positive if not any(b != a and dominates(b, a) for b in positive)]
        if front:
            selected = min(front, key=lambda a: (-coverage[a], cost[a], order.index(a)))
    return {"selected": selected, "eligible": eligible, "detail": detail, "baseline": baseline_status,
            "baseline_current": baseline, "remaining": remaining, "allowed_errors": allowed,
            "read_keys": sorted(read_keys), "time_signature": signature,
            "coverage": {k: str(v) for k, v in coverage.items()}, "cost": {k: str(v) for k, v in cost.items()}}


def decoded_reply(reply, issues, label):
    if not isinstance(reply, dict):
        return None
    if "body_hex" not in reply:
        return None
    try:
        body = bytes.fromhex(reply["body_hex"])
    except (ValueError, TypeError):
        issues.append(label + ":invalid_body_hex")
        return None
    if sha(body) != reply.get("body_sha256"):
        issues.append(label + ":body_digest_mismatch")
    if not (type(reply.get("started_ns")) is int and type(reply.get("returned_ns")) is int
            and reply["started_ns"] <= reply["returned_ns"]):
        issues.append(label + ":invalid_reply_time")
    return body


def wire_matches(reply, events, path, role, slot, issues, label):
    """Match one actual client reply with a server-side observation."""
    body = decoded_reply(reply, issues, label)
    matching = [e for e in events if e.get("path") == path and e.get("role") == role and e.get("slot") == slot]
    if body is None or len(matching) != 1:
        return False
    event = matching[0]
    valid = (event.get("status") == reply.get("status") and event.get("body_sha256") == sha(body)
             and event.get("sent") is True
             and reply["started_ns"] <= event.get("request_started_ns", -1)
             <= event.get("state_observed_ns", -1) <= reply["returned_ns"]
             and event.get("response_finished_ns", -1) >= event.get("state_observed_ns", 0))
    if not valid:
        issues.append(label + ":client_server_mismatch")
    return valid


def score_operations(record, plan, issues):
    schedule = plan["measurement"]["legitimate_schedule"]
    assigned, interval, deadline = schedule["assigned_slots"], schedule["slot_interval_ns"], schedule["request_deadline_ns"]
    origin = record.get("fixture", {}).get("origin_ns")
    listed = record.get("legitimate_requests", [])
    indexed = {}
    for row in listed:
        slot = row.get("slot")
        if type(slot) is not int or not 0 <= slot < assigned or slot in indexed:
            issues.append("invalid_or_duplicate_business_slot")
        else:
            indexed[slot] = row
    results, latencies, schedule_latencies = [], [], []
    wire_count = 0
    for slot in range(assigned):
        row = indexed.get(slot, {})
        scheduled = origin + slot * interval if type(origin) is int else None
        binding_reply, object_reply = row.get("binding_reply"), row.get("object_reply")
        wire_count += int(isinstance(binding_reply, dict)) + int(isinstance(object_reply, dict))
        binding_body = decoded_reply(binding_reply, issues, f"operation_{slot}_binding")
        object_body = decoded_reply(object_reply, issues, f"operation_{slot}_object")
        binding_ok = False
        if isinstance(binding_reply, dict) and binding_reply.get("status") == 200 and binding_body is not None:
            try:
                binding = json.loads(binding_body)
                binding_ok = type(binding.get("binding")) is int and type(binding.get("endpoint")) is int
            except (ValueError, AttributeError):
                issues.append(f"operation_{slot}_invalid_binding_body")
        correct = bool(binding_ok and isinstance(object_reply, dict) and object_reply.get("status") == 200 and object_body == DOCUMENT)
        returned = object_reply.get("returned_ns") if isinstance(object_reply, dict) else row.get("returned_ns")
        timely = bool(type(returned) is int and type(scheduled) is int and returned <= scheduled + deadline)
        success = correct and timely
        started = row.get("entered_ns")
        if row.get("scheduled_ns") is not None and row["scheduled_ns"] != scheduled:
            issues.append(f"operation_{slot}_scheduled_time_mismatch")
        if isinstance(object_reply, dict):
            if row.get("correct") is not correct or row.get("timely") is not timely or row.get("status") != object_reply.get("status"):
                issues.append(f"operation_{slot}_stored_flags_disagree")
            if type(started) is int and type(returned) is int and started <= returned and correct:
                latencies.append((returned - started) / 1e6)
                schedule_latencies.append((returned - scheduled) / 1e6)
        if "observer_error" in row:
            issues.append(f"operation_{slot}_budget_observer_error")
        wire_ok = True
        for reply, path in ((binding_reply, "/binding"), (object_reply, "/object")):
            if isinstance(reply, dict) and reply.get("status") is not None:
                wire_ok &= wire_matches(reply, record.get("http_server_events", []), path, "legitimate", str(slot), issues, f"operation_{slot}{path}")
        if (binding_reply or object_reply) and not wire_ok:
            issues.append(f"operation_{slot}_wire_evidence_incomplete")
        results.append({"slot": slot, "correct": correct, "timely": timely, "success": success,
                        "unknown_or_unstarted": not row or row.get("reason") == "unstarted_or_incomplete_episode_slot",
                        "returned_ns": returned, "observer_error": "observer_error" in row})
    return results, latencies, schedule_latencies, wire_count


def score_episode(record, spec, plan):
    issues = []
    out = dict(spec)
    out.update(raw_present=bool(record), technical_complete=record.get("technical_complete") is True,
               prepared=False, accepted=False, rejected=False, physically_confirmed_applied=False,
               physically_confirmed_unchanged=False, admission_oracle_complete=False,
               current_admission_valid=None, version_mismatch=None, time_signature_changed=None,
               false_required_fact=None, forecast_invalid=None, baseline_invalid=None,
               numeric_budget_insufficient=None, current_selection_changed=None,
               unknown_outcome=True, accepted_with_invalid_current_basis=False,
               validation_to_apply_ns=None, crossed_time_boundary_after_validation=None)
    for key in ("ordinal", "block", "condition", "protocol"):
        if record and record.get(key) != spec[key]:
            issues.append("assigned_identity_mismatch:" + key)
    operations, latencies, schedule_latencies, wires = score_operations(record, plan, issues)
    assigned = len(operations)
    successful = sum(x["success"] for x in operations)
    out.update(assigned_operations=assigned, correct_timely_operations=successful,
               correct_document_operations=sum(x["correct"] for x in operations),
               unsuccessful_operations=assigned-successful,
               unknown_or_unstarted_operations=sum(x["unknown_or_unstarted"] for x in operations),
               q_exact=str(Fraction(successful, assigned)), q=successful/assigned,
               successful_operation_p95_ms=quantiles(latencies)["p95"],
               operation_http_attempts=wires, server_http_events=len(record.get("http_server_events", [])))
    private = {"operation_latencies_ms": latencies, "schedule_latencies_ms": schedule_latencies}
    try:
        fixture, prepared = record["fixture"], record["prepared"]
        ticket = prepared.get("ticket")
        if ticket is None:
            raise ValueError("no active prepared ticket")
        out["prepared"] = True
        out["prepared_action"] = ticket["action"]
        actions, initial = fixture["actions"], record["prepared_snapshot"]
        initial_eval = independent_state(initial, actions, ticket["prepared_ns"])
        if initial_eval["selected"] != ticket["action"]:
            issues.append("initial_selection_disagrees_with_independent_arithmetic")
        if dict(ticket["time_signature"]) != initial_eval["time_signature"]:
            issues.append("prepared_time_signature_mismatch")
        reads = dict(ticket["read_versions"])
        if len(reads) != len(ticket["read_versions"]) or set(reads) != set(initial_eval["read_keys"]):
            issues.append("incomplete_or_duplicate_prepared_read_set")
        if any(record["prepared_versions"].get(k, 0) != version for k, version in reads.items()):
            issues.append("prepared_version_snapshot_mismatch")
        if sha(canonical({k: v for k, v in ticket.items() if k != "payload_digest"})) != ticket["payload_digest"]:
            issues.append("ticket_payload_digest_mismatch")
        if sha(canonical(prepared["selector_result"])) != ticket["selection_digest"]:
            issues.append("ticket_selection_digest_mismatch")
        before, after = record["reference_before_apply"], record["reference_after_apply"]
        receipt = record["receipt"]
        now = receipt["validated_ns"]
        if type(now) is not int:
            raise ValueError("no validation timestamp")
        state = independent_state(before, actions, now)
        private["independent_current_state"] = state
        selected = ticket["action"]
        detail = state["detail"][selected]
        mismatches = [k for k, version in reads.items() if record["reference_before_apply_versions"].get(k, 0) != version]
        time_changed = dict(ticket["time_signature"]) != state["time_signature"]
        expired = not ticket["prepared_ns"] <= now <= ticket["deadline_ns"]
        current_valid = (not mismatches and not time_changed and not expired
                         and state["selected"] == selected and selected in state["eligible"]
                         and set(reads) == set(state["read_keys"]))
        accepted = receipt.get("committed_ns") is not None and receipt.get("status") != "rejected"
        rejected = receipt.get("status") == "rejected" and receipt.get("committed_ns") is None
        out.update(admission_oracle_complete=True, current_admission_valid=current_valid,
                   version_mismatch=bool(mismatches), changed_relevant_versions=mismatches,
                   time_signature_changed=time_changed, false_required_fact=bool(detail["required_false"]),
                   false_required_keys=detail["required_false"], forecast_invalid=not detail["forecast_valid"],
                   baseline_invalid=not state["baseline_current"], numeric_budget_insufficient=detail["budget_insufficient"],
                   current_selection_changed=state["selected"] != selected,
                   independent_current_selection=state["selected"], remaining_budget=state["remaining"],
                   accepted=accepted, rejected=rejected, unknown_outcome=not (accepted or rejected),
                   accepted_with_invalid_current_basis=accepted and not current_valid)
        if not record["reference_before_apply_ns"] <= now <= record["reference_after_apply_ns"]:
            issues.append("validation_outside_reference_lock_bracket")
        if receipt["decision_id"] != ticket["decision_id"] or receipt["payload_digest"] != ticket["payload_digest"]:
            issues.append("receipt_ticket_identity_mismatch")
        if accepted:
            applied = receipt["applied_ns"]
            if not now <= receipt["mutation_started_ns"] <= applied <= record["reference_after_apply_ns"]:
                issues.append("invalid_apply_timestamp_order")
            applied_signature = independent_state(before, actions, applied)["time_signature"]
            crossed = (now <= ticket["deadline_ns"] < applied) or applied_signature != state["time_signature"]
            out["validation_to_apply_ns"] = applied - now
            out["crossed_time_boundary_after_validation"] = crossed
            if receipt.get("time_boundary_crossed_after_validation") != crossed:
                issues.append("stored_post_validation_crossing_flag_disagrees")
        # Physical result derives from pointer delta and three HTTP/server probes.
        original_b, original_e = initial["config.binding"], initial["config.endpoint"]
        before_b, after_b = before["config.binding"], after["config.binding"]
        endpoint_unchanged = before["config.endpoint"] == after["config.endpoint"] == original_e
        delta = after_b - before_b
        out["binding_delta"] = delta
        probes, events = record["probes"], record["http_server_events"]
        probe_roles = {"old_binding": "old-probe", "current_binding": "current-probe", "unapplied_next_binding": "next-probe"}
        probe_bodies = {key: decoded_reply(probes.get(key), issues, key) for key in probe_roles}
        probes_matched = all(wire_matches(probes.get(key), events, "/object", role, None, issues, key) for key, role in probe_roles.items())
        for event in events:
            path = event.get("path")
            if path == "/object":
                matches = event.get("supplied_binding") == str(event.get("binding")) and event.get("supplied_endpoint") == str(event.get("endpoint"))
                expected_status = 200 if matches else 409
                expected_body = DOCUMENT if matches else b"binding version changed\n"
                if event.get("status") != expected_status or event.get("body_sha256") != sha(expected_body):
                    issues.append("server_object_status_or_body_inconsistent_with_observed_pointer")
            if path in ("/binding", "/object"):
                observed = event.get("state_observed_ns")
                if accepted and type(observed) is int:
                    expected_b = before_b if observed < receipt["mutation_started_ns"] else after_b if observed >= receipt["applied_ns"] else None
                else:
                    expected_b = before_b
                if expected_b is not None and event.get("binding") != expected_b:
                    issues.append("server_pointer_inconsistent_with_apply_trace")
        status = {key: probes[key].get("status") for key in probe_roles}
        applied_observed = (selected == "aS" and original_b == before_b and delta == 1 and endpoint_unchanged and probes_matched
            and status == {"old_binding":409, "current_binding":200, "unapplied_next_binding":200}
            and probe_bodies["current_binding"] == DOCUMENT and probe_bodies["unapplied_next_binding"] == DOCUMENT)
        unchanged_observed = (original_b == before_b and delta == 0 and endpoint_unchanged and probes_matched
            and status == {"old_binding":200, "current_binding":200, "unapplied_next_binding":409}
            and probe_bodies["old_binding"] == DOCUMENT and probe_bodies["current_binding"] == DOCUMENT)
        out.update(physically_confirmed_applied=applied_observed, physically_confirmed_unchanged=unchanged_observed)
        if accepted and not applied_observed or rejected and not unchanged_observed:
            issues.append("decision_outcome_not_confirmed_by_physical_evidence")
        # Error consumption must match actual unsuccessful business slots, once.
        observations = record.get("budget_observations", [])
        counted = Counter(o["slot"] for o in observations)
        failed = {x["slot"] for x in operations if not x["success"] and not x["unknown_or_unstarted"]}
        budget_complete = set(counted) == failed and all(n == 1 for n in counted.values()) and not any(x["observer_error"] for x in operations)
        if not budget_complete:
            issues.append("incomplete_or_duplicate_budget_outcome_evidence")
        for label, snapshot, at in (("before", before, record["reference_before_apply_ns"]),
                                    ("after", after, record["reference_after_apply_ns"])):
            observed_count = sum(o["counted_ns"] <= at for o in observations)
            if snapshot["@budget"]["errors"] != observed_count:
                issues.append(label + "_budget_snapshot_disagrees_with_observed_operations")
        if record["final_snapshot"]["@budget"]["errors"] != len(observations):
            issues.append("final_budget_count_mismatch")
        out["budget_evidence_complete"] = budget_complete
        if accepted and (receipt["budget_before"] != state["remaining"] or receipt["budget_after"] != state["remaining"]):
            issues.append("forecast_bound_charged_as_observed_error_or_receipt_budget_mismatch")
        # Task completion is a recorded fact transition, not the condition name.
        for task in record.get("tasks", []):
            if task.get("content_sha256") != DOCUMENT_HASH or task.get("bytes") != len(DOCUMENT) or "error" in task:
                issues.append("task_read_or_content_incomplete:" + task.get("key", "unknown"))
            if task.get("finalized_ns", float("inf")) < record["reference_before_apply_ns"] and before.get(task["key"]) is not False:
                issues.append("finalized_task_still_open_in_reference")
    except (KeyError, TypeError, ValueError, IndexError, ZeroDivisionError) as error:
        issues.append("incomplete_or_invalid_evidence:" + type(error).__name__ + ":" + str(error))
    out["analysis_issues"] = sorted(set(issues))
    out["evidence_complete"] = out["technical_complete"] and not issues
    out["unknown_or_incomplete"] = out["unknown_outcome"] or not out["evidence_complete"]
    return out, private


def assigned_schedule(plan, primary):
    rng, sequence = random.Random(plan["design"]["order_seed"]), []
    for block in range(plan["design"]["blocks"] if primary else 1):
        conditions = list(CONDITIONS)
        rng.shuffle(conditions)
        for condition in conditions:
            protocols = list(PROTOCOLS)
            rng.shuffle(protocols)
            for protocol in protocols:
                sequence.append({"ordinal":len(sequence), "block":block, "condition":condition, "protocol":protocol})
    return sequence


def write_csv(path, rows):
    keys = list(dict.fromkeys(key for row in rows for key in row))
    with path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=keys)
        writer.writeheader()
        for row in rows:
            writer.writerow({k: json.dumps(v, ensure_ascii=False) if isinstance(v, (list, dict)) else v for k, v in row.items()})


def analyze(raw_dir, output_dir, source_dir):
    attempt = json.loads((raw_dir / "attempt.json").read_bytes())
    plan, primary = attempt["plan"], attempt["primary"] is True
    sequence = assigned_schedule(plan, primary)
    integrity, source_mismatches = [], []
    if sequence != attempt["schedule"]:
        integrity.append("assigned_schedule_does_not_match_registered_seed")
    if [x["id"] for x in plan["conditions"]] != list(CONDITIONS) or [x["id"] for x in plan["protocols"]] != list(PROTOCOLS):
        integrity.append("plan_ordering_catalogue_mismatch")
    expected_n = 144 if primary else 12
    if len(sequence) != expected_n or primary and (plan["design"]["planned_pairs"] != 72 or plan["design"]["planned_legitimate_requests_total"] != 2880):
        integrity.append("fixed_primary_or_smoke_denominator_mismatch")
    try:
        completion = json.loads((raw_dir / "completion.json").read_bytes())
        expected_files = {"attempt.json"} | {f"episode-{s['ordinal']:03}.json" for s in sequence}
        if set(completion["files"]) != expected_files or completion["planned"] != len(sequence):
            integrity.append("completion_file_inventory_mismatch")
        for name, digest in completion["files"].items():
            if Path(name).name != name or not (raw_dir / name).is_file() or sha((raw_dir / name).read_bytes()) != digest:
                integrity.append("completion_hash_mismatch:" + name)
    except (OSError, ValueError, KeyError) as error:
        integrity.append("completion_missing_or_invalid:" + str(error))
    for name, digest in attempt["source_sha256"].items():
        path = (source_dir / name).resolve()
        if not path.is_relative_to(source_dir.resolve()) or not path.is_file() or sha(path.read_bytes()) != digest:
            source_mismatches.append(name)
    if primary:
        if source_mismatches:
            integrity.append("primary_sources_do_not_match_preregistered_freeze")
        if "analyze_trial.py" not in attempt["source_sha256"]:
            integrity.append("analysis_program_missing_from_primary_freeze")
        if plan["status"] != "frozen-before-measurement":
            integrity.append("primary_plan_was_not_frozen")
        commit = attempt.get("registered_commit", "")
        if len(commit) != 40 or any(c not in "0123456789abcdef" for c in commit):
            integrity.append("primary_preregistration_commit_not_recorded")
    episodes, details = [], []
    for spec in sequence:
        path = raw_dir / f"episode-{spec['ordinal']:03}.json"
        try:
            record = json.loads(path.read_bytes())
        except (OSError, ValueError) as error:
            record = {}
            integrity.append(f"episode_missing_or_invalid:{spec['ordinal']}:{error}")
        if record and (record.get("registered_commit") != attempt["registered_commit"] or record.get("plan_sha256") != attempt["source_sha256"]["MEASUREMENT_PLAN.json"]):
            integrity.append(f"episode_registration_mismatch:{spec['ordinal']}")
        row, detail = score_episode(record, spec, plan)
        episodes.append(row)
        details.append(detail)
    counts = ("prepared", "accepted", "rejected", "physically_confirmed_applied", "physically_confirmed_unchanged",
              "accepted_with_invalid_current_basis", "unknown_or_incomplete", "technical_complete")
    violation_names = ("version_mismatch", "time_signature_changed", "false_required_fact", "forecast_invalid",
                       "baseline_invalid", "numeric_budget_insufficient", "current_selection_changed")
    groups = []
    for condition in CONDITIONS:
        for protocol in PROTOCOLS:
            indexes = [i for i, e in enumerate(episodes) if e["condition"] == condition and e["protocol"] == protocol]
            selected = [episodes[i] for i in indexes]
            group = {"condition":condition, "protocol":protocol, "assigned_episodes":len(selected)}
            group.update({key:sum(e[key] is True for e in selected) for key in counts})
            group.update({"accepted_with_" + key:sum(e["accepted"] and e[key] is True for e in selected) for key in violation_names})
            n = sum(e["assigned_operations"] for e in selected)
            good = sum(e["correct_timely_operations"] for e in selected)
            group.update(assigned_operations=n, correct_timely_operations=good, unsuccessful_operations=n-good,
                         q_exact=str(Fraction(good,n)), q=good/n,
                         operation_http_attempts=sum(e["operation_http_attempts"] for e in selected),
                         server_http_events=sum(e["server_http_events"] for e in selected),
                         successful_operation_p95_ms=quantiles([x for i in indexes for x in details[i]["operation_latencies_ms"]])["p95"])
            groups.append(group)
    pairs = []
    for block in range(plan["design"]["blocks"] if primary else 1):
        for condition in CONDITIONS:
            pair = {e["protocol"]: e for e in episodes if e["block"] == block and e["condition"] == condition}
            pairs.append({"block":block, "condition":condition,
                "precheck_accepted":pair[PROTOCOLS[0]]["accepted"], "atomic_accepted":pair[PROTOCOLS[1]]["accepted"],
                "precheck_invalid_accept":pair[PROTOCOLS[0]]["accepted_with_invalid_current_basis"],
                "atomic_invalid_accept":pair[PROTOCOLS[1]]["accepted_with_invalid_current_basis"],
                "both_evidence_complete":all(e["evidence_complete"] for e in pair.values())})
    summary = {
        "schema":"article5.independent-trial-analysis/1", "primary":primary,
        "study_label":"primary fixed benign mechanism series" if primary else "separate engineering smoke; not primary",
        "analysis_program_sha256":sha(Path(__file__).read_bytes()), "registered_commit":attempt["registered_commit"],
        "raw_attempt_sha256":sha((raw_dir/"attempt.json").read_bytes()),
        "raw_completion_sha256":sha((raw_dir/"completion.json").read_bytes()) if (raw_dir/"completion.json").exists() else None,
        "integrity_issues":sorted(set(integrity)), "current_source_mismatches":source_mismatches,
        "current_source_comparison_note":"Primary requires equality. A prior smoke may precede explicitly recorded source revisions.",
        "assigned_episodes":len(sequence), "assigned_pairs":len(pairs),
        "assigned_operations":sum(e["assigned_operations"] for e in episodes),
        "correct_timely_operations":sum(e["correct_timely_operations"] for e in episodes),
        "unsuccessful_operations":sum(e["unsuccessful_operations"] for e in episodes),
        "unknown_or_unstarted_operations":sum(e["unknown_or_unstarted_operations"] for e in episodes),
        "counts":{key:sum(e[key] is True for e in episodes) for key in counts},
        "accepted_violation_counts":{key:sum(e["accepted"] and e[key] is True for e in episodes) for key in violation_names},
        "violation_count_note":"R/J/semantic/forecast/budget categories overlap and must not be added together.",
        "operation_http_attempts":sum(e["operation_http_attempts"] for e in episodes),
        "server_http_events":sum(e["server_http_events"] for e in episodes),
        "successful_operation_latency_ms":quantiles([x for d in details for x in d["operation_latencies_ms"]]),
        "successful_schedule_to_return_ms":quantiles([x for d in details for x in d["schedule_latencies_ms"]]),
        "validation_to_apply_ns_by_protocol":{p:quantiles([e["validation_to_apply_ns"] for e in episodes if e["protocol"]==p and e["validation_to_apply_ns"] is not None]) for p in PROTOCOLS},
        "post_validation_time_boundary_crossings":sum(e["crossed_time_boundary_after_validation"] is True for e in episodes),
        "quantile_definition":"p50 median; p95 nearest rank ceil(0.95*n); latency success means correct complete document, with deadline quality Q reported separately.",
        "operation_latency_definition":"Client entered_ns to object returned_ns, covering binding lookup and document receipt; schedule-to-return is reported separately.",
        "validation_interval_definition":"Recorded final validation_ns to applied_ns; this is not the whole commit call latency.",
        "analysis_issue_counts":dict(Counter(issue for e in episodes for issue in e["analysis_issues"])),
        "groups":groups, "pairs":pairs,
        "limitations":["Declared phase, hypotheses and forecast fixtures; no attack recognition or prevention measured.",
            "No CPU or full readiness-bound calibration is inferred from these HTTP outcomes.",
            "A rejected decision is distinct from a technical failure; both stay in assigned denominators.",
            "Saved fact snapshots and HTTP traces are cross-checked; hashes do not independently establish original host integrity.",
            "No rerun, exclusion, p-value, universal probability bound or independence claim is introduced by this analysis."]}
    output_dir.mkdir(parents=True, exist_ok=True)
    write_csv(output_dir/"episodes.csv", episodes)
    write_csv(output_dir/"groups.csv", groups)
    (output_dir/"summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2)+"\n")
    lines = ["# Независимый разбор локальной серии", "", "Основная серия." if primary else "Отдельный smoke; не входит в основную серию.", "",
        f"Назначено {len(sequence)} эпизодов, {len(pairs)} пар и {summary['assigned_operations']} бизнес-операций. Каждая операция включает lookup /binding и запрос /object; HTTP-сообщения не являются дополнительными экспериментальными единицами.", "",
        f"Подготовлено {summary['counts']['prepared']}; принято {summary['counts']['accepted']}; отклонено {summary['counts']['rejected']}; физически подтверждено применений {summary['counts']['physically_confirmed_applied']}, неизменённых состояний {summary['counts']['physically_confirmed_unchanged']}. Неизвестных или неполных эпизодов: {summary['counts']['unknown_or_incomplete']}.", "",
        f"Корректных документов до назначенного дедлайна: {summary['correct_timely_operations']}/{summary['assigned_operations']}. Остальные назначенные операции сохранены в знаменателе.", "",
        "Ожидаемый допуск вычислен из реальных facts/versions/time, требований, контекстов, квалификации прогнозов, baseline и точного остатка бюджета. Название условия используется только для группировки. Исходные модули исполнения и выбора не импортируются.", "",
        "| Условие | Протокол | N | Принято | Отказ | Физ. применение | Принято с неверным текущим основанием | Q |",
        "|---|---|---:|---:|---:|---:|---:|---:|"]
    for g in groups:
        lines.append(f"| {g['condition']} | {g['protocol']} | {g['assigned_episodes']} | {g['accepted']} | {g['rejected']} | {g['physically_confirmed_applied']} | {g['accepted_with_invalid_current_basis']} | {g['q_exact']} |")
    lines += ["", "Версионные, временные, семантические, прогнозные и бюджетные нарушения могут пересекаться. Их количества нельзя складывать.", "",
        "## Целостность и ограничения", "", f"Ошибки целостности: {json.dumps(summary['integrity_issues'], ensure_ascii=False)}.",
        f"Несовпадения текущих исходников с данным freeze: {json.dumps(source_mismatches, ensure_ascii=False)}.",
        f"Замечания к полноте raw evidence: {json.dumps(summary['analysis_issue_counts'], ensure_ascii=False)}.", "",
        "Для более раннего smoke несовпадение текущих исходников указывает на последующую ревизию, а не изменяет сохранённые результаты. Основная серия требует совпадения исходников с зарегистрированными хешами.", "",
        "p95 вычисляется методом ближайшего ранга для корректно полученных документов; Q отдельно учитывает дедлайн. Интервал validated_ns–applied_ns не называется полной задержкой commit. Результат относится к согласованию на безвредной локальной службе и не измеряет обнаружение или предотвращение проникновений.", ""]
    (output_dir/"REVIEW_RESULT.md").write_text("\n".join(lines))
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("raw_dir", type=Path)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--source-dir", type=Path, default=Path(__file__).resolve().parent)
    args = parser.parse_args()
    result = analyze(args.raw_dir.resolve(), args.output_dir.resolve(), args.source_dir.resolve())
    print(json.dumps({key:result[key] for key in ("study_label", "assigned_episodes", "assigned_pairs", "assigned_operations",
        "correct_timely_operations", "counts", "accepted_violation_counts", "integrity_issues", "analysis_issue_counts")}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
