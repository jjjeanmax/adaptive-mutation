"""Recount of two existing archives from their primary records. Read-only.

Evidence kind of everything printed here: RECOUNT OF OLD LOGS. No new
measurement is made and no code of the measured systems is imported.

1. Article 5, series 1 (branch b27419b): 144 episode files inside
   article5_series1_evidence.zip.
2. closed_loop first pilot: measured/*.jsonl (160 episodes).

Definitions used for every interval summary (function ``summary``):
    median  the middle value for an odd number of values, the arithmetic mean
            of the two middle values for an even number;
    p95     nearest rank: the value number ceil(0.95 * n) of the sorted list.
All intervals are differences of two stamps of ONE clock and are stored as
exact integers of nanoseconds (a median of an even list may end in .5).

The stored file has one block that depends on where the recount was run
(``recount_run``: platform and Python version of this very run). Everything
else is a function of the archives only and is compared by the tests.

Usage:
    python -B recount_existing.py [--write recount.json]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
import sys
import zipfile
from collections import Counter, defaultdict
from fractions import Fraction
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from common import paths  # noqa: E402

STALE_CONDITIONS = ("relevant_task_finished", "candidate_forecast_revoked",
                    "budget_spent", "temporal_competitor_eligibility_changes")
VALID_CONDITIONS = ("unchanged", "unrelated_task_finished")


OUTCOME_WORDS = ("goal", "recipient", "receiver", "terminal")


def median(values):
    """Middle value (odd n) or mean of the two middle values (even n); exact."""
    ordered = sorted(values)
    half = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[half]
    total = ordered[half - 1] + ordered[half]
    return total // 2 if total % 2 == 0 else total / 2


def nearest_rank(values, share: Fraction):
    """The value number ceil(share * n) of the sorted list (1-based)."""
    ordered = sorted(values)
    rank = -((-share.numerator * len(ordered)) // share.denominator)
    return ordered[max(rank, 1) - 1]


def summary(values) -> dict:
    values = list(values)
    return {"n": len(values), "min": min(values), "median": median(values),
            "p95_nearest_rank": nearest_rank(values, Fraction(95, 100)), "max": max(values)}


def key_names(value, found=None) -> set:
    """Every dictionary key that occurs anywhere inside a JSON value."""
    found = set() if found is None else found
    if isinstance(value, dict):
        for key, inner in value.items():
            found.add(key)
            key_names(inner, found)
    elif isinstance(value, list):
        for inner in value:
            key_names(inner, found)
    return found


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


# --------------------------------------------------------------------------
# Article 5, series 1
# --------------------------------------------------------------------------

def stale_reasons(episode: dict) -> list[str]:
    """My own reading of 'the basis of the prepared decision is no longer valid'.

    Uses only the fact snapshot taken under the lock immediately before the
    commit call, the declared fixture and the recorded admission time. It does
    not use the coordinator's receipt reasons and does not re-run the selector.
    """
    snap = episode["reference_before_apply"]
    reasons = []
    if snap.get("task.required.open") is not True:
        reasons.append("required_task_not_open")
    forecast = snap.get("forecast.aS")
    if not isinstance(forecast, dict) or forecast.get("qualified") is not True:
        reasons.append("selected_forecast_not_qualified")
    budget = snap["@budget"]
    allowed = Fraction(budget["assigned"]) * (1 - Fraction(str(budget["minimum_success"])))
    remaining = allowed.numerator // allowed.denominator - budget["errors"]
    if isinstance(forecast, dict) and remaining < Fraction(str(forecast["upper"][0])):
        reasons.append("error_budget_below_forecast")
    ticket = episode["prepared"]["ticket"]
    validated = episode["receipt"].get("validated_ns")
    for action in episode["fixture"]["actions"]:
        not_before = action["time_window"]["not_before_ns"]
        if (not_before is not None and validated is not None
                and ticket["prepared_ns"] < not_before <= validated):
            reasons.append("time_window_of_" + action["name"] + "_opened_after_preparation")
    return reasons


def client_saw_new_binding(episode: dict) -> bool:
    """Did an ordinary client request receive the new binding number from the service?"""
    new = episode["bindings"]["current"]
    for row in episode["legitimate_requests"]:
        reply = row.get("binding_reply") or {}
        try:
            body = json.loads(bytes.fromhex(reply.get("body_hex", "")).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            continue
        if body.get("binding") == new and new != episode["bindings"]["original"]:
            return True
    return False


def recount_series1(zip_path: Path) -> dict:
    out: dict = {"archive": zip_path.name, "archive_sha256": sha256_file(zip_path),
                 "evidence_kind": "recount_of_old_logs"}
    manifest_path = zip_path.with_name("MANIFEST.json")
    if manifest_path.is_file():
        manifest_text = manifest_path.read_text(encoding="utf-8")
        out["archive_sha256_listed_in_MANIFEST"] = out["archive_sha256"] in manifest_text
    with zipfile.ZipFile(zip_path) as archive:
        names = sorted(n for n in archive.namelist()
                       if n.startswith("article5_primary_01/episode-"))
        listed = json.loads(archive.read("SHA256.json"))
        flat = json.dumps(listed)
        mismatched = [n for n in names
                      if hashlib.sha256(archive.read(n)).hexdigest() not in flat]
        out["episode_files"] = len(names)
        out["episode_files_with_sha256_not_in_SHA256_json"] = len(mismatched)
        attempt = json.loads(archive.read("article5_primary_01/attempt.json"))
        out["registered_commit"] = attempt["registered_commit"]
        # Where the SERIES was run, as its own attempt.json says. This is not the
        # machine of this recount; that one is written to "recount_run" by main().
        out["series_platform_copied_from_attempt_json"] = attempt["platform"]
        out["series_python_copied_from_attempt_json"] = attempt["python"].split()[0]
        out["planned_episodes"] = len(attempt["schedule"])
        declared = {row["id"]: row for row in attempt["plan"]["protocols"]}
        out["declared_common_controls_of_the_control_variant"] = declared["precheck_control"]["common_controls"]
        out["declared_common_controls_equal_in_both_variants"] = (
            declared["precheck_control"]["common_controls"]
            == declared["atomic_revalidation"]["common_controls"])
        episodes = [json.loads(archive.read(n)) for n in names]

    table: dict = defaultdict(Counter)
    totals = Counter()
    requests = defaultdict(Counter)
    durations = defaultdict(list)
    timing = defaultdict(list)
    order = Counter()
    rejection_reasons = Counter()
    outcome_words = Counter()
    for episode in episodes:
        key = (episode["condition"], episode["protocol"])
        cell = table[key]
        cell["assigned"] += 1
        if not episode.get("technical_complete"):
            cell["technically_incomplete"] += 1
        receipt = episode["receipt"]
        bindings = episode["bindings"]
        probes = episode["probes"]
        moved = bindings["current"] != bindings["original"]
        probe_says_moved = (probes["old_binding"]["status"] == 409
                            and probes["current_binding"]["status"] == 200)
        probe_says_same = (probes["old_binding"]["status"] == 200
                           and probes["unapplied_next_binding"]["status"] == 409)
        stale = bool(stale_reasons(episode))
        cell["stale_basis"] += stale
        cell["receipt_applied"] += receipt["status"] == "applied_pending_observation"
        cell["receipt_rejected"] += receipt["status"] == "rejected"
        cell["pointer_moved"] += moved
        cell["probes_confirm_moved"] += moved and probe_says_moved
        cell["probes_confirm_unmoved"] += (not moved) and probe_says_same
        cell["client_saw_new_binding"] += moved and client_saw_new_binding(episode)
        cell["stale_and_applied"] += stale and moved
        cell["stale_and_rejected"] += stale and not moved
        cell["valid_and_applied"] += (not stale) and moved
        cell["valid_and_rejected"] += (not stale) and not moved
        cell["expected_stale_by_design"] += episode["condition"] in STALE_CONDITIONS
        cell["my_stale_equals_design"] += stale == (episode["condition"] in STALE_CONDITIONS)
        observation = episode.get("postcondition_observation")
        cell["postcondition_confirmed"] += bool(observation and observation["status"] == "confirmed")
        for row in episode["legitimate_requests"]:
            requests[episode["protocol"]]["assigned"] += 1
            requests[episode["protocol"]]["correct_and_timely"] += bool(row.get("correct") and row.get("timely"))
            requests[episode["protocol"]]["missed"] += bool(row.get("missed"))
        if receipt.get("applied_ns") is not None:
            durations[episode["protocol"]].append(receipt["applied_ns"] - receipt["validated_ns"])
        # Order of the programmed events on the single monotonic clock of the series.
        prepared_ns = episode["prepared"]["ticket"]["prepared_ns"]
        change = episode["intervening_event"]
        read_ns = episode["reference_before_apply_ns"]
        validated_ns = receipt["validated_ns"]
        timing["prepared_to_validated"].append(validated_ns - prepared_ns)
        timing["prepared_to_change_started"].append(change["started_ns"] - prepared_ns)
        timing["prepared_to_change_completed"].append(change["completed_ns"] - prepared_ns)
        timing["change_started_to_change_completed"].append(change["completed_ns"] - change["started_ns"])
        timing["change_completed_to_reference_read"].append(read_ns - change["completed_ns"])
        timing["change_completed_to_validated"].append(validated_ns - change["completed_ns"])
        order["episodes"] += 1
        order["change_completed_before_reference_read_before_validation"] += (
            prepared_ns < change["started_ns"] <= change["completed_ns"] < read_ns < validated_ns)
        if receipt["status"] == "rejected":
            rejection_reasons["|".join(receipt["reasons"])
                              + " :: changed " + ",".join(receipt["changed_versions"])] += 1
        names = {name.lower() for name in key_names(episode)}
        text = json.dumps(episode).lower()
        outcome_words["episodes"] += 1
        outcome_words["with_a_key_naming_goal_or_recipient"] += any(
            word in name for word in OUTCOME_WORDS for name in names)
        outcome_words["with_such_a_word_anywhere_in_the_text"] += any(word in text for word in OUTCOME_WORDS)
    for (condition, protocol), cell in table.items():
        for name, value in cell.items():
            totals[protocol + "." + name] += value
    out["by_condition_and_protocol"] = {
        f"{condition}|{protocol}": dict(cell) for (condition, protocol), cell in sorted(table.items())}
    out["totals"] = dict(sorted(totals.items()))
    out["ordinary_requests"] = {k: dict(v) for k, v in requests.items()}
    out["validated_to_applied_ns"] = {k: summary(v) for k, v in sorted(durations.items())}
    out["timing_ns"] = {k: summary(v) for k, v in sorted(timing.items())}
    out["order_of_programmed_events"] = dict(sorted(order.items()))
    out["rejection_reasons_in_receipts"] = dict(sorted(rejection_reasons.items()))
    out["rejections_with_the_single_reason_read_versions_changed"] = sum(
        count for text, count in rejection_reasons.items()
        if text.split(" :: ")[0] == "read_versions_changed")
    out["goal_or_recipient_in_episode_files"] = dict(sorted(outcome_words.items()))
    control, method = "precheck_control", "atomic_revalidation"
    out["headline"] = {
        "stale_decisions_assigned_to_method": totals[method + ".stale_basis"],
        "stale_decisions_rejected_by_method": totals[method + ".stale_and_rejected"],
        "stale_decisions_applied_by_method": totals[method + ".stale_and_applied"],
        "stale_decisions_assigned_to_control": totals[control + ".stale_basis"],
        "stale_decisions_applied_by_control": totals[control + ".stale_and_applied"],
        "stale_decisions_rejected_by_control": totals[control + ".stale_and_rejected"],
        "valid_decisions_assigned_to_method": totals[method + ".assigned"] - totals[method + ".stale_basis"],
        "valid_decisions_rejected_by_method": totals[method + ".valid_and_rejected"],
        "valid_decisions_applied_by_method": totals[method + ".valid_and_applied"],
        "valid_decisions_applied_by_control": totals[control + ".valid_and_applied"],
    }
    out["limits"] = [
        "one process, one lock, one monotonic clock: no message between coordinator and executor exists",
        "declared fixture inputs; no estimator output, no attacker, no terminal outcome",
        "staleness of the temporal condition is read from the time window only; the selector was not re-run",
        "the control keeps the committed-id registry and the shared execution slot; the registered plan "
        "of the series declares both as common controls of the two variants",
        "the change of the basis is completed BEFORE the validation in every episode and the runner holds "
        "the coordinator's lock from the reference read to the end of commit: a sequential case, not a race",
        "the pause between preparation and validation is programmed by the runner, it is not a measured window",
    ]
    return out


# --------------------------------------------------------------------------
# closed_loop first pilot
# --------------------------------------------------------------------------

def read_jsonl(path: Path) -> list[dict]:
    with open(path, encoding="utf-8") as stream:
        return [json.loads(line) for line in stream if line.strip()]


def recount_pilot(folder: Path) -> dict:
    index = json.loads((folder / "index.json").read_text(encoding="utf-8"))
    out: dict = {"archive": "closed_loop/measured", "evidence_kind": "recount_of_old_logs",
                 "files_matching_index_sha256": sum(
                     sha256_file(folder / name) == digest for name, digest in index.items()),
                 "files_in_index": len(index)}
    truth = {row["identity"]["operation"]: row
             for row in read_jsonl(folder / "truth.jsonl") if "identity" in row}
    decisions = {row["identity"]["operation"]: row for row in read_jsonl(folder / "decisions.jsonl")}
    calls = read_jsonl(folder / "calls.jsonl")
    service_rows = read_jsonl(folder / "service.jsonl")
    applies = {row["identity"]["operation"]: row for row in service_rows if row["kind"] == "apply"}
    by_kind = {kind: {row["identity"]["operation"]: row for row in service_rows if row["kind"] == kind}
               for kind in ("prepare", "check")}
    service_calls = {kind: {row["reply"]["identity"]["operation"]: row for row in calls
                            if row["peer"] == "service" and row["reply"]["kind"] == kind}
                     for kind in ("prepare", "check", "apply")}
    apply_calls = service_calls["apply"]
    forecasts = {row["identity"]["operation"]: row for row in read_jsonl(folder / "forecasts.jsonl")}
    counts = Counter()
    refusal_reasons = Counter()
    hold_reasons = Counter()
    entry_reasons = Counter()
    executed_kinds = Counter()
    versions = {True: Counter(), False: Counter()}
    blocks = {"planned_version_change": Counter(), "permitted_but_not_executed": Counter()}
    timing = defaultdict(list)
    timing_of_refused = defaultdict(list)
    answer_keys = set()
    rejected_rows = []
    counts["assigned_episodes"] = len(truth)
    counts["decision_records"] = len(decisions)
    counts["service_apply_records"] = len(applies)
    for operation, plan in truth.items():
        decision = decisions.get(operation)
        applied = applies.get(operation)
        call = apply_calls.get(operation)
        if decision is None or applied is None or call is None:
            counts["episodes_with_missing_record"] += 1
            continue
        proposed = decision["action"] != "a0"
        permitted = decision["entry"]["action"] != "a0"
        done = applied["answer"]["applied"] != "a0"
        counts["proposed_changes"] += proposed
        counts["permitted_changes"] += permitted
        counts["executed_changes"] += done
        counts["executed_without_permission"] += done and not permitted
        counts["port_changes"] += applied["answer"]["port_changed"]
        counts["route_changes"] += applied["answer"]["route_changed"]
        entry_reasons[decision["entry"]["reason"]] += 1
        counts["proposed_and_refused_by_coordinator"] += proposed and not permitted
        answer_keys |= set(applied["answer"])
        if done:
            executed_kinds[applied["answer"]["applied"]
                           + (" port" if applied["answer"]["port_changed"] else "")
                           + (" route" if applied["answer"]["route_changed"] else "")] += 1
        triple = (by_kind["prepare"][operation]["answer"]["version"],
                  by_kind["check"][operation]["answer"]["version"], applied["answer"]["version"])
        versions[bool(plan["job"]["change"])]["%d,%d,%d" % triple] += 1
        # Intervals on the coordinator's own clock (calls.jsonl, forecasts.jsonl, decisions.jsonl).
        prepare_call = service_calls["prepare"][operation]
        forecast = forecasts[operation]
        timing["estimate_issued_to_apply_sent"].append(call["sent"] - forecast["issued"])
        timing["estimate_tick_to_apply_sent"].append(call["sent"] - forecast["tick"])
        timing["apply_sent_to_apply_arrived"].append(call["arrived"] - call["sent"])
        timing["prepare_sent_to_prepare_arrived"].append(prepare_call["arrived"] - prepare_call["sent"])
        timing["prepare_sent_to_decision_at__age_checked_by_coordinator"].append(
            decision["at"] - prepare_call["sent"])
        timing["prepare_sent_to_apply_sent"].append(call["sent"] - prepare_call["sent"])
        # The service's own age: its own clock, counted from the start of ITS preparation.
        timing["service_age_on_service_clock"].append(applied["answer"]["age"])
        if proposed and not permitted:
            hold_reasons[decision["entry"]["reason"]] += 1
        if done:
            counts["executed_and_service_checks_410_then_200"] += applied["answer"]["checks"] == [410, 200]
            counts["executed_and_sent_action_equals_applied"] += call["inputs"]["action"] == applied["answer"]["applied"]
        if permitted and not done:
            counts["permitted_but_refused_at_service"] += 1
            sent_version = call["inputs"]["version"]
            # The service journal has no reason field. The cause below is DERIVED here from
            # the two conditions of Service.apply (fixture.py): version differs, age >= 250 ms.
            version_differs = applied["answer"]["version"] != sent_version
            too_old = applied["answer"]["age"] >= 250_000_000
            reason = ("version_differs" if version_differs else "") + ("+age" if too_old else "")
            refusal_reasons[reason or "unexplained"] += 1
            counts["refused_and_plan_had_version_change"] += bool(plan["job"]["change"])
            blocks["permitted_but_not_executed"][str(plan["block"])] += 1
            timing_of_refused["service_age_on_service_clock"].append(applied["answer"]["age"])
            timing_of_refused["prepare_sent_to_decision_at__age_checked_by_coordinator"].append(
                decision["at"] - prepare_call["sent"])
            rejected_rows.append({"operation": operation, "block": plan["block"], "policy": plan["policy"],
                                  "sent_version": sent_version,
                                  "service_version": applied["answer"]["version"],
                                  "age_ns": applied["answer"]["age"]})
        if plan["job"]["change"]:
            counts["episodes_with_planned_version_change"] += 1
            blocks["planned_version_change"][str(plan["block"])] += 1
            counts["planned_version_change_and_second_read_still_old_version"] += (
                by_kind["check"][operation]["answer"]["version"]
                == by_kind["prepare"][operation]["answer"]["version"])
            counts["planned_version_change_and_permitted"] += permitted
            counts["planned_version_change_and_executed"] += done
    out["counts"] = dict(sorted(counts.items()))
    out["derived_cause_of_non_execution_at_service"] = dict(refusal_reasons)
    out["service_apply_answers_with_a_reason_field"] = int("reason" in answer_keys)
    out["keys_of_service_apply_answers"] = sorted(answer_keys)
    out["hold_reasons_at_coordinator"] = dict(hold_reasons)
    out["entry_reasons_at_coordinator"] = dict(sorted(entry_reasons.items()))
    out["executed_kinds"] = dict(sorted(executed_kinds.items()))
    out["versions_prepare_check_apply"] = {
        "planned_version_change": dict(sorted(versions[True].items())),
        "no_planned_version_change": dict(sorted(versions[False].items()))}
    out["blocks"] = {name: dict(sorted(counter.items())) for name, counter in blocks.items()}
    out["timing_ns"] = {name: summary(values) for name, values in sorted(timing.items())}
    out["timing_ns_of_the_permitted_but_not_executed"] = {
        name: summary(values) for name, values in sorted(timing_of_refused.items())}
    out["age_limit_ns"] = 250_000_000
    out["refused_rows"] = rejected_rows
    out["limits"] = [
        "the version change is a programmed flag of the fixture (job.change), applied inside Service.apply itself",
        "service, clients and the version check run in one guest process; the coordinator is a second process on another node",
        "no message loss, duplication or reordering was injected in this pilot",
        "the service journal has no reason field; the cause of the seven non-executions is derived here",
        "the coordinator's second read happens before apply, so it cannot see a version change made inside apply",
        "the two 250 ms ages are different intervals: the coordinator counts from sending 'prepare', "
        "the service from the start of its own preparation",
    ]
    return out


def compute() -> dict:
    result: dict = {"schema": "claude_validation.article5.recount/1"}
    zip_path = paths.series1_zip()
    if zip_path is None:
        result["article5_series1"] = {"unavailable": "branch b27419b work tree not found; set ARTICLE5_BRANCH_ROOT"}
    else:
        result["article5_series1"] = recount_series1(zip_path)
    result["closed_loop_pilot1"] = recount_pilot(paths.CLOSED_LOOP / "measured")
    return result


def run_environment() -> dict:
    """Where THIS recount is being run. Read from the interpreter, never a constant."""
    return {"platform_system": platform.system(), "platform": platform.platform(),
            "python": platform.python_version()}


def stored_form(result: dict) -> str:
    return json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", type=Path, help="also write the result as JSON")
    args = parser.parse_args(argv)
    result = compute()
    result["recount_run"] = run_environment()
    text = stored_form(result)
    if args.write:
        args.write.write_text(text, encoding="utf-8", newline="\n")
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
