"""Second recount of the two archives, written independently of recount/recount_existing.py.

EVIDENCE KIND: RECOUNT OF OLD LOGS. Read-only; no code of the measured systems
is imported; nothing is measured anew.

The two functions below are adapted from the blind recount scripts of the
cross-check (recount_s1.py, recount_p1.py): they were written without reading
recount_existing.py and without knowing its numbers. The logic is kept, only
the locations are resolved through common/paths.py. They differ from the first
recount in the way the same quantities are obtained:

* series 1: a decision is called stale from the requirements and the forecast
  key of the SELECTED action (read from the fixture), not from fixed fact
  names; a time window counts when its boundary is crossed between preparation
  and the reference read; "applied" needs five agreeing signs (receipt,
  bindings, final snapshot, probe of the old value, probe of the current value);
* pilot 1: the calls are grouped by the kind of the reply; the median is
  ``statistics.median``.

``compare`` then sets the headline quantities of both recounts side by side.
Agreement of two programs shows the absence of a counting error. It does not
make the series a test of anything it was not designed to test.

Usage:
    python -B second_recount.py [--write]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import statistics
import sys
import zipfile
from collections import Counter, defaultdict
from fractions import Fraction
from pathlib import Path

HERE = Path(__file__).resolve().parent
STORED = HERE / "second_recount.json"
sys.path.insert(0, str(HERE.parents[1]))
sys.path.insert(0, str(HERE.parent / "recount"))
from common import paths  # noqa: E402

STALE_BY_DESIGN = {"relevant_task_finished", "candidate_forecast_revoked", "budget_spent",
                   "temporal_competitor_eligibility_changes"}


def spread(values) -> dict:
    ordered = sorted(values)
    return {"n": len(ordered), "min": ordered[0], "median": statistics.median(ordered),
            "p95_nearest_rank": ordered[max(0, math.ceil(0.95 * len(ordered)) - 1)], "max": ordered[-1]}


# ---- series 1 of Article 5 ------------------------------------------------------

def series1(zip_path: Path) -> dict:
    out: dict = {}
    with zipfile.ZipFile(zip_path) as archive:
        listed = json.loads(archive.read("SHA256.json"))
        out["sha256_entries"] = len(listed)
        out["sha256_mismatches"] = sum(hashlib.sha256(archive.read(name)).hexdigest() != digest
                                       for name, digest in listed.items())
        names = sorted(n for n in archive.namelist() if n.startswith("article5_primary_01/episode-"))
        episodes = [json.loads(archive.read(name)) for name in names]
        plan = json.loads(archive.read("article5_primary_01/attempt.json"))["plan"]
    out["episodes"] = len(episodes)
    out["planned_episodes"] = plan["design"]["planned_episodes"]

    def remaining(budget):
        amount = budget["assigned"] * (1 - Fraction(budget["minimum_success"]))
        return amount.numerator // amount.denominator - budget["errors"]

    def stale(episode) -> bool:
        snapshot = episode["reference_before_apply"]
        chosen = episode["prepared"]["ticket"]["action"]
        spec = next(a for a in episode["fixture"]["actions"] if a["name"] == chosen)
        if any(snapshot.get(req["key"]) is not req["expected"] for req in spec["requirements"]):
            return True
        forecast = snapshot[spec["forecast_key"]]
        if forecast["qualified"] is not True or remaining(snapshot["@budget"]) < Fraction(forecast["upper"][0]):
            return True
        start, read = episode["prepared"]["ticket"]["prepared_ns"], episode["reference_before_apply_ns"]
        for action in episode["fixture"]["actions"]:
            opens, closes = action["time_window"]["not_before_ns"], action["time_window"]["expires_ns"]
            if (opens is not None and start < opens <= read) or (closes is not None and start <= closes < read):
                return True
        return False

    table, requests = Counter(), Counter()
    disagreeing_signs = design_mismatch = 0
    prepared_to_validated, prepared_to_change, change_to_validated = [], [], []
    for episode in episodes:
        receipt, bindings, probes = episode["receipt"], episode["bindings"], episode["probes"]
        signs = (receipt["status"] != "rejected" and receipt["applied_ns"] is not None,
                 bindings["current"] != bindings["original"],
                 episode["final_snapshot"]["config.binding"] != episode["prepared_snapshot"]["config.binding"],
                 probes["old_binding"]["status"] == 409)
        if len(set(signs)) != 1 or probes["current_binding"]["status"] != 200:
            disagreeing_signs += 1
        is_stale = stale(episode)
        design_mismatch += is_stale != (episode["condition"] in STALE_BY_DESIGN)
        table[(episode["protocol"], "stale" if is_stale else "valid", "applied" if signs[0] else "rejected")] += 1
        for request in episode["legitimate_requests"]:
            requests[(episode["protocol"], "assigned")] += 1
            requests[(episode["protocol"], "correct_and_timely")] += (
                request["correct"] is True and request["timely"] is True and request["missed"] is False)
        prepared = episode["prepared"]["ticket"]["prepared_ns"]
        change = episode["intervening_event"]
        prepared_to_validated.append(receipt["validated_ns"] - prepared)
        prepared_to_change.append(change["started_ns"] - prepared)
        change_to_validated.append(receipt["validated_ns"] - change["completed_ns"])
    out["table"] = {" / ".join(key): value for key, value in sorted(table.items())}
    out["ordinary_requests"] = {" / ".join(key): value for key, value in sorted(requests.items())}
    out["episodes_where_staleness_differs_from_the_design"] = design_mismatch
    out["episodes_with_disagreeing_signs_of_application"] = disagreeing_signs
    out["timing_ns"] = {"prepared_to_validated": spread(prepared_to_validated),
                        "prepared_to_change_started": spread(prepared_to_change),
                        "change_completed_to_validated": spread(change_to_validated)}
    return out


# ---- first pilot of closed_loop -------------------------------------------------

def pilot1(folder: Path) -> dict:
    def rows(name):
        return [json.loads(line) for line in (folder / name).read_text(encoding="utf-8").splitlines() if line.strip()]

    def operation(row):
        return row["identity"]["operation"]

    out: dict = {}
    index = json.loads((folder / "index.json").read_text(encoding="utf-8"))
    out["index_files"] = len(index)
    out["index_mismatches"] = sum(hashlib.sha256((folder / name).read_bytes()).hexdigest() != digest
                                  for name, digest in index.items())
    decisions, service, calls = rows("decisions.jsonl"), rows("service.jsonl"), rows("calls.jsonl")
    forecasts = {operation(row): row for row in rows("forecasts.jsonl")}
    truth = {operation(row): row for row in rows("truth.jsonl")[1:]}
    by_kind = {kind: {operation(row): row for row in service if row["kind"] == kind}
               for kind in ("prepare", "check", "apply")}
    call = defaultdict(dict)
    for row in calls:
        if row["reply"]["kind"] in ("prepare", "check", "apply"):
            call[row["reply"]["identity"]["operation"]][row["reply"]["kind"]] = row
    out["episodes"] = len(truth)
    counts, kinds, entry = Counter(), Counter(), Counter()
    refused_blocks, refused_ages, refused_coordinator_ages = Counter(), [], []
    timing = defaultdict(list)
    for decision in decisions:
        op = operation(decision)
        answer = by_kind["apply"][op]["answer"]
        proposed = decision["action"] != "a0"
        admitted = decision["entry"]["action"] != "a0"
        done = answer["applied"] != "a0"
        entry[decision["entry"]["reason"]] += 1
        counts["proposed"] += proposed
        counts["admitted"] += admitted
        counts["proposed_and_not_admitted"] += proposed and not admitted
        counts["executed"] += admitted and done
        counts["executed_without_admission"] += done and not admitted
        if admitted and done:
            kinds[answer["applied"] + (" port" if answer["port_changed"] else "")
                  + (" route" if answer["route_changed"] else "")] += 1
            counts["executed_with_checks_410_200"] += answer["checks"] == [410, 200]
        if admitted and not done:
            counts["admitted_not_executed"] += 1
            counts["admitted_not_executed_sent_1_service_2"] += (
                call[op]["apply"]["inputs"]["version"] == 1 and answer["version"] == 2)
            refused_blocks[str(truth[op]["block"])] += 1
            refused_ages.append(answer["age"])
            refused_coordinator_ages.append(decision["at"] - call[op]["prepare"]["sent"])
        forecast = forecasts[op]
        timing["estimate_issued_to_apply_sent"].append(call[op]["apply"]["sent"] - forecast["issued"])
        timing["apply_sent_to_apply_arrived"].append(call[op]["apply"]["arrived"] - call[op]["apply"]["sent"])
        timing["prepare_sent_to_decision_at"].append(decision["at"] - call[op]["prepare"]["sent"])
        timing["service_age"].append(answer["age"])
    planned = [op for op, row in truth.items() if row["job"]["change"]]
    counts["planned_version_change"] = len(planned)
    counts["planned_version_change_with_versions_1_1_2"] = sum(
        (by_kind["prepare"][op]["answer"]["version"], by_kind["check"][op]["answer"]["version"],
         by_kind["apply"][op]["answer"]["version"]) == (1, 1, 2) for op in planned)
    out["counts"] = dict(sorted(counts.items()))
    out["executed_kinds"] = dict(sorted(kinds.items()))
    out["entry_reasons"] = dict(sorted(entry.items()))
    out["blocks_of_planned_version_change"] = dict(Counter(str(truth[op]["block"]) for op in planned))
    out["blocks_of_admitted_not_executed"] = dict(refused_blocks)
    out["timing_ns"] = {name: spread(values) for name, values in sorted(timing.items())}
    out["admitted_not_executed_service_age_ns"] = [min(refused_ages), max(refused_ages)]
    out["admitted_not_executed_coordinator_age_ns"] = [min(refused_coordinator_ages), max(refused_coordinator_ages)]
    return out


# ---- the two recounts side by side ---------------------------------------------

def compare(second: dict, first: dict) -> list[dict]:
    """Headline quantities: value of the first recount, value of the second one."""
    rows = []

    def row(name, first_value, second_value):
        rows.append({"quantity": name, "first_recount": first_value, "second_recount": second_value,
                     "equal": first_value == second_value})

    if "series1" in second and "headline" in first["article5_series1"]:
        f, s = first["article5_series1"], second["series1"]
        head, table = f["headline"], s["table"]
        row("series 1: episodes", f["episode_files"], s["episodes"])
        row("series 1: stale, method, rejected", head["stale_decisions_rejected_by_method"],
            table.get("atomic_revalidation / stale / rejected", 0))
        row("series 1: stale, method, applied", head["stale_decisions_applied_by_method"],
            table.get("atomic_revalidation / stale / applied", 0))
        row("series 1: stale, control, applied", head["stale_decisions_applied_by_control"],
            table.get("precheck_control / stale / applied", 0))
        row("series 1: valid, method, applied", head["valid_decisions_applied_by_method"],
            table.get("atomic_revalidation / valid / applied", 0))
        row("series 1: valid, method, rejected", head["valid_decisions_rejected_by_method"],
            table.get("atomic_revalidation / valid / rejected", 0))
        row("series 1: valid, control, applied", head["valid_decisions_applied_by_control"],
            table.get("precheck_control / valid / applied", 0))
        for protocol in ("atomic_revalidation", "precheck_control"):
            for key in ("assigned", "correct_and_timely"):
                row(f"series 1: ordinary requests, {protocol}, {key}", f["ordinary_requests"][protocol][key],
                    s["ordinary_requests"][f"{protocol} / {key}"])
        row("series 1: episodes where staleness differs from the design",
            sum(c["assigned"] - c["my_stale_equals_design"] for c in f["by_condition_and_protocol"].values()),
            s["episodes_where_staleness_differs_from_the_design"])
        for name in ("prepared_to_validated", "prepared_to_change_started", "change_completed_to_validated"):
            for key in ("min", "median", "max"):
                row(f"series 1: {name}, {key}, ns", f["timing_ns"][name][key], s["timing_ns"][name][key])
    f, s = first["closed_loop_pilot1"], second["pilot1"]
    fc, sc = f["counts"], s["counts"]
    for name, first_key, second_key in (
            ("episodes", "assigned_episodes", None), ("proposed", "proposed_changes", "proposed"),
            ("admitted by the coordinator", "permitted_changes", "admitted"),
            ("proposed and refused by the coordinator", "proposed_and_refused_by_coordinator", "proposed_and_not_admitted"),
            ("executed", "executed_changes", "executed"),
            ("admitted and not executed", "permitted_but_refused_at_service", "admitted_not_executed"),
            ("executed without admission", "executed_without_permission", "executed_without_admission"),
            ("episodes with the planned version change", "episodes_with_planned_version_change", "planned_version_change")):
        row("pilot 1: " + name, fc[first_key], s["episodes"] if second_key is None else sc[second_key])
    row("pilot 1: executed kinds", f["executed_kinds"], s["executed_kinds"])
    row("pilot 1: entry reasons", f["entry_reasons_at_coordinator"], s["entry_reasons"])
    row("pilot 1: blocks of admitted and not executed", f["blocks"]["permitted_but_not_executed"],
        s["blocks_of_admitted_not_executed"])
    row("pilot 1: versions (1,1,2) with the planned change",
        f["versions_prepare_check_apply"]["planned_version_change"].get("1,1,2", 0),
        sc["planned_version_change_with_versions_1_1_2"])
    for first_name, second_name in (
            ("estimate_issued_to_apply_sent", "estimate_issued_to_apply_sent"),
            ("apply_sent_to_apply_arrived", "apply_sent_to_apply_arrived"),
            ("prepare_sent_to_decision_at__age_checked_by_coordinator", "prepare_sent_to_decision_at"),
            ("service_age_on_service_clock", "service_age")):
        for key in ("median", "p95_nearest_rank", "max"):
            row(f"pilot 1: {second_name}, {key}, ns", f["timing_ns"][first_name][key], s["timing_ns"][second_name][key])
    seven = f["timing_ns_of_the_permitted_but_not_executed"]["service_age_on_service_clock"]
    row("pilot 1: service age of the seven, min and max, ns", [seven["min"], seven["max"]],
        s["admitted_not_executed_service_age_ns"])
    seven = f["timing_ns_of_the_permitted_but_not_executed"]["prepare_sent_to_decision_at__age_checked_by_coordinator"]
    row("pilot 1: coordinator age of the seven, min and max, ns", [seven["min"], seven["max"]],
        s["admitted_not_executed_coordinator_age_ns"])
    return rows


def compute() -> dict:
    import recount_existing
    result: dict = {"schema": "claude_validation.article5.second_recount/1",
                    "evidence_kind": "recount_of_old_logs"}
    zip_path = paths.series1_zip()
    if zip_path is None:
        result["series1_unavailable"] = "branch b27419b work tree not found; set ARTICLE5_BRANCH_ROOT"
    else:
        result["series1"] = series1(zip_path)
    result["pilot1"] = pilot1(paths.CLOSED_LOOP / "measured")
    rows = compare(result, recount_existing.compute())
    result["comparison"] = rows
    result["quantities_compared"] = len(rows)
    result["quantities_equal"] = sum(row["equal"] for row in rows)
    result["limits"] = [
        "both recounts read the same archives; agreement excludes a counting error, not an error in the archives",
        "both programs were written by the same checking side (two separate passes); the second was written "
        "without the code and the numbers of the first",
        "the selector of the temporal condition was re-run by neither recount",
    ]
    return result


def stored_form(result: dict) -> str:
    return json.dumps(result, ensure_ascii=False, indent=1, sort_keys=True) + "\n"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="rewrite second_recount.json")
    args = parser.parse_args(argv)
    result = compute()
    if args.write:
        STORED.write_text(stored_form(result), encoding="utf-8", newline="\n")
    for row in result["comparison"]:
        print(("equal    " if row["equal"] else "DIFFERENT"), row["quantity"], row["first_recount"], row["second_recount"])
    print("quantities equal:", result["quantities_equal"], "of", result["quantities_compared"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
