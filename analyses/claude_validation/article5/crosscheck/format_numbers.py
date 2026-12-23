"""Numbers of README.md and CLAIMS.md that come through the common record format.

EVIDENCE KIND: RECOUNT OF OLD LOGS. The read-only adapters of ``common/`` are
called here as a library (nothing is written, no code of the measured systems
is imported), and the numbers quoted in this directory are stored next to this
program, so that every number of the documents has a program in ``article5/``.

For each archive: number of records, violations found by ``validate_stream``,
assigned episodes, the three-valued outcomes, and which of the eight
identifiers of the record format the archive does not carry.

Usage:
    python -B format_numbers.py [--write]
"""
from __future__ import annotations

import argparse
import copy
import json
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
STORED = HERE / "format_numbers.json"
sys.path.insert(0, str(HERE.parents[1]))
from common import paths, records as R  # noqa: E402
from common.adapters import article5_series1, closed_loop  # noqa: E402

CLOSED_LOOP_ARCHIVES = ("measured", "contrast26/observed", "reservation/observed")
IDENTIFIERS = ("series_id", "block_id", "episode_id", "session_id", "task_id", "operation_id",
               "decision_version", "resource_id")


def describe(rows: list) -> dict:
    absent = Counter()
    for row in rows:
        for name in IDENTIFIERS:
            absent[name] += row["ids"].get(name) is None
    return {"records": len(rows), "violations": len(R.validate_stream(rows)),
            "assigned_episodes": sum(row["kind"] == "assignment" for row in rows),
            "change_applied": R.summarise(rows, "change_applied"),
            "goal_reached": R.summarise(rows, "goal_reached"),
            "identifiers_absent_in_every_record": [name for name in IDENTIFIERS if absent[name] == len(rows)],
            "identifiers_present_in_every_record": [name for name in IDENTIFIERS if absent[name] == 0],
            "records_with_a_wall_clock_stamp": sum(
                any(stamp is not None and stamp["wall_utc"] is not None for stamp in row["times"].values())
                for row in rows),
            "distinct_clock_names": sorted({stamp["clock"].split(":")[0] for row in rows
                                            for stamp in row["times"].values() if stamp is not None})}


def pilot_details(archive: dict, rows: list) -> dict:
    outcomes = [row for row in rows if row["kind"] == "episode_outcome"]
    extra = [row for row in outcomes if row["payload"]["extra_goal"]]
    ordinary = [row for row in outcomes if not row["payload"]["extra_goal"]]
    out = {"episodes_with_the_extra_goal": len(extra),
           "extra_goal_not_reached": sum(row["outcomes"]["goal_reached"] == "no" for row in extra),
           "ordinary_episodes": len(ordinary),
           "ordinary_task_completed": sum(row["outcomes"]["goal_reached"] == "yes" for row in ordinary),
           "episodes_with_all_four_receiver_records": sum(
               row["coverage"] == {"expected": 4, "present": 4, "gaps": 0} for row in outcomes),
           "permitted_changes": sum(row["payload"]["permitted_action"] != "a0"
                                    for row in rows if row["kind"] == "constraint_check")}
    # the rule of the format on the real archive: one receiver record removed IN MEMORY
    target = next(row for row in outcomes if row["outcomes"]["goal_reached"] == "no")
    operation = target["ids"]["operation_id"]
    damaged = copy.copy(archive)
    damaged["recorder"] = [(line, row) for line, row in archive["recorder"]
                           if not (row["identity"]["operation"] == operation and row["answer"].get("slot") == 4)]
    again = closed_loop.to_records(damaged)
    out["one_receiver_record_removed_in_memory"] = {
        "records_removed": len(archive["recorder"]) - len(damaged["recorder"]),
        "goal_reached_after": R.summarise(again, "goal_reached"),
        "outcome_of_that_episode": next(row["outcomes"]["goal_reached"] for row in again
                                        if row["kind"] == "episode_outcome" and row["ids"]["operation_id"] == operation)}
    # two stamps of different clocks: the format refuses to subtract them
    estimate = next(row for row in rows if row["kind"] == "estimate")
    out["interval_between_two_clocks_returned_by_the_format"] = R.interval_ns(estimate, "event", "computed")
    return out


def compute() -> dict:
    result: dict = {"schema": "claude_validation.article5.format_numbers/1",
                    "evidence_kind": "recount_of_old_logs", "archives": {}}
    for name in CLOSED_LOOP_ARCHIVES:
        archive = closed_loop.load(paths.CLOSED_LOOP / name)
        rows = closed_loop.to_records(archive)
        entry = describe(rows)
        if name == "measured":
            entry["pilot"] = pilot_details(archive, rows)
        result["archives"]["closed_loop/" + name] = entry
    zip_path = paths.series1_zip()
    if zip_path is None:
        result["article5_series1_unavailable"] = "branch b27419b work tree not found; set ARTICLE5_BRANCH_ROOT"
    else:
        result["archives"]["article5_series1"] = describe(article5_series1.read(zip_path))
    result["archives_read"] = len(result["archives"])
    result["archives_with_all_eight_identifiers"] = sum(
        len(entry["identifiers_present_in_every_record"]) == len(IDENTIFIERS)
        for entry in result["archives"].values())
    result["archives_without_violations"] = sum(entry["violations"] == 0 for entry in result["archives"].values())
    return result


def stored_form(result: dict) -> str:
    return json.dumps(result, ensure_ascii=False, indent=1, sort_keys=True) + "\n"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="rewrite format_numbers.json")
    args = parser.parse_args(argv)
    result = compute()
    if args.write:
        STORED.write_text(stored_form(result), encoding="utf-8", newline="\n")
    for name, entry in result["archives"].items():
        print(name, {key: value for key, value in entry.items() if key != "pilot"})
        if "pilot" in entry:
            print("  pilot:", entry["pilot"])
    print("archives with all eight identifiers:", result["archives_with_all_eight_identifiers"],
          "of", result["archives_read"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
