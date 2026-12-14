#!/usr/bin/env python3
"""Passive SOC-RL CSV/JSONL consistency checks; never runs archived code.

Usage: python audit_consistency.py PATH_TO_EXTRACTED_SOC_RL OUTPUT_JSON
"""
from collections import Counter, defaultdict
from pathlib import Path
import csv
import itertools
import json
import sys


def audit(base):
    result = {
        "source_archive_sha256": "99883bdccd56d66fccfcb3bf36432179fd6a7ee2bfcd44e3c368cdc60305483c",
        "mode": "passive data consistency audit; source text not executed",
        "runs": [],
    }
    uniform_streams = []
    for folder in sorted((base / "dataset/rl_dataset").iterdir()):
        with (folder / "transitions.csv").open(newline="") as handle:
            rows = list(csv.DictReader(handle))
        meta = json.loads((folder / "meta.json").read_text())
        if meta["behavior"] == "uniform":
            uniform_streams.append((folder.name, [row["action"] for row in rows]))
        trajectories = [json.loads(line) for line in (folder / "trajectories.jsonl").read_text().splitlines()]
        episodes = defaultdict(list)
        for row in rows:
            episodes[row["episode"]].append(row)
        counters = Counter()
        names = {str(key): value for key, value in meta["action_names"].items()}
        for row in rows:
            handled = float(row["s_is_blocked"]) > .5 or float(row["s_is_redirected"]) > .5
            risk = float(row["s_risk_score"])
            greedy = 0 if handled else (5 if risk >= .8 else (3 if risk >= .55 else 0))
            counters["greedy_reference_mismatches"] += int(row["greedy_action"]) != greedy
            expected = (round(1 / 3, 6) if meta["behavior"] == "uniform" else
                        round((1 - meta["epsilon"]) * (int(row["action"]) == greedy) + meta["epsilon"] / 3, 6))
            counters["propensity_mismatches"] += float(row["propensity"]) != expected
            counters["action_name_mismatches"] += row["action_name"] != names[row["action"]]
        for episode, sequence in episodes.items():
            bad = [int(row["step"]) for row in sequence] != list(range(len(sequence)))
            bad |= [int(row["done"]) for row in sequence] != [0] * (len(sequence) - 1) + [1]
            bad |= not (int(sequence[-1]["contained"]) == 1 or int(sequence[-1]["step"]) == meta["max_steps"] - 1)
            counters["terminal_sequence_mismatches"] += bad
            first = sequence[0]
            counters["first_step_reset_flag_anomalies"] += (
                int(first["step"]) != 0 or float(first["s_is_blocked"]) != 0 or float(first["s_is_redirected"]) != 0)
            for previous, current in zip(sequence, sequence[1:]):
                counters["state_continuity_mismatches"] += any(
                    previous["ns_" + field] != current["s_" + field] for field in meta["state_fields"])
        for trajectory in trajectories:
            sequence = episodes.get(trajectory["episode"], [])
            if len(sequence) != len(trajectory["steps"]):
                counters["trajectory_projection_mismatches"] += 1
                continue
            for row, step in zip(sequence, trajectory["steps"]):
                counters["trajectory_projection_mismatches"] += not (
                    int(row["step"]) == step["t"] and int(row["action"]) == step["action"] and
                    abs(float(row["reward"]) - step["reward"]) < 1e-8 and int(row["contained"]) == step["contained"])
        result["runs"].append({
            "run": folder.name, "scenario": meta["scenario"], "behavior": meta["behavior"],
            "seed": meta["seed"], "episodes": len(episodes), "transitions": len(rows),
            **dict(counters), "all_state_fields": meta["state_fields"],
            "contingencies": dict(Counter("C" + row["contained"] + "_S" + row["service_up"] for row in rows)),
        })
    count_keys = ["episodes", "transitions", "greedy_reference_mismatches", "propensity_mismatches",
                  "action_name_mismatches", "state_continuity_mismatches", "terminal_sequence_mismatches",
                  "trajectory_projection_mismatches", "first_step_reset_flag_anomalies"]
    result["totals"] = {key: sum(run.get(key, 0) for run in result["runs"]) for key in count_keys}
    result["uniform_action_stream_pairs"] = [
        {"first_run": first[0], "second_run": second[0],
         "common_prefix_length": min(len(first[1]), len(second[1])),
         "action_mismatches_in_common_prefix": sum(a != b for a, b in zip(first[1], second[1]))}
        for first, second in itertools.combinations(uniform_streams, 2)
    ]
    result["limitations"] = [
        "The archive lacks server-side reset implementation and reset-success receipts. First-step observed flags are zero but that does not prove telemetry buffers are fresh.",
        "Randomized action assignment probabilities are consistent with logged state; episode iid or run independence is not established by this check.",
        "The same PRNG seed is reused across runs; epsilon-greedy actions are history dependent.",
        "Requested redirect has a static fallback to block on any exception; raw data do not include requested/applied action receipts.",
        "Telemetry collection catches exceptions and supplies empty defaults; there is no per-row sensor-health completeness flag.",
        "State uses 60-second windows, outcome uses 15-second windows, and prescribed waits are 6 and 8 seconds; overlap and carryover cannot be ruled out.",
        "P02/P03 online tables contain aggregate results, but corresponding full rollout records were not found in the archive inventory.",
    ]
    return result


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    report = audit(Path(sys.argv[1]))
    Path(sys.argv[2]).write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    print(json.dumps(report["totals"], indent=2))
