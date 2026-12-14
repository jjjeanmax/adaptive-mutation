#!/usr/bin/env python3
"""Independent exact-rational review of passive SOC-RL support diagnostics.

No archived code or analysis code is imported or executed. Policy definitions
are independently transcribed from static published definitions. Fraction
arithmetic uses the documented 1/3 and epsilon=0.3 action probabilities.
"""
from collections import defaultdict
from fractions import Fraction
from pathlib import Path
import csv
import hashlib
import json
import math
import sys


def decision(row, policy):
    fixed = {"monitor": 0, "block": 3, "redirect": 5}
    if policy in fixed:
        return fixed[policy]
    if float(row["s_is_blocked"]) > .5 or float(row["s_is_redirected"]) > .5:
        return 0
    if policy == "published_block_guarded":
        return 3
    if policy == "published_redirect_guarded":
        return 5
    if policy not in ("rule", "rule_overlap"):
        raise ValueError(policy)
    if policy == "rule_overlap" and float(row["s_benign_overlap"]) >= .3:
        return 0
    risk = Fraction(row["s_risk_score"])
    if risk < Fraction(55, 100):
        return 0
    if risk < Fraction(8, 10):
        return 3
    return 5


def read_csv(path):
    with path.open(newline="") as handle:
        return list(csv.DictReader(handle))


def independent(episodes, behavior, policy, horizon):
    weights = []
    for sequence in episodes:
        weight = Fraction(1)
        for row in sequence[:horizon]:
            if int(row["action"]) != decision(row, policy):
                weight = Fraction(0)
                break
            if behavior == "uniform":
                probability = Fraction(1, 3)
            else:
                assert Fraction(row["epsilon"]) == Fraction(3, 10)
                probability = Fraction(4, 5) if row["action"] == row["greedy_action"] else Fraction(1, 10)
            weight /= probability
        weights.append(weight)
    matched = [(sequence, weight) for sequence, weight in zip(episodes, weights) if weight]
    total = sum(weights)
    squares = sum(weight ** 2 for weight in weights)
    max_weight = max(weights)
    containment = sum(weight * int(sequence[min(len(sequence), horizon) - 1]["contained"])
                      for sequence, weight in matched)
    joint = sum(weight * int(sequence[min(len(sequence), horizon) - 1]["contained"]) *
                all(int(row["service_up"]) for row in sequence[:horizon])
                for sequence, weight in matched)
    return {
        "episodes_n": len(episodes),
        "matched_n": len(matched),
        "matched_terminated_n": sum(len(sequence) <= horizon for sequence, _ in matched),
        "matched_timeout_n": sum(len(sequence) <= horizon and len(sequence) == 10 and
                                 int(sequence[-1]["contained"]) == 0 for sequence, _ in matched),
        "sum_weights": total,
        "weight_mass_divided_by_n": total / len(episodes),
        "ess": total * total / squares if squares else Fraction(0),
        "max_weight": max_weight,
        "max_normalized_weight": max_weight / total if total else None,
        "diagnostic_wis_contained": containment / total if total else None,
        "diagnostic_wis_joint_all_observed_service": joint / total if total else None,
    }


def main(root, stats, output):
    runs = {}
    source_files = []
    for path in sorted(root.glob("*/transitions.csv")):
        groups = defaultdict(list)
        rows = read_csv(path)
        for row in rows:
            groups[row["episode"]].append(row)
        for sequence in groups.values():
            assert [int(row["step"]) for row in sequence] == list(range(len(sequence)))
            assert int(sequence[-1]["done"]) == 1
        meta = json.loads(path.with_name("meta.json").read_text())
        runs[path.parent.name] = (list(groups.values()), meta["behavior"])
        source_files.append({"path": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()})
    support_path = stats / "results/sequential_support.csv"
    table = read_csv(support_path)
    mismatches = []
    max_absolute_difference = 0.0
    checked_cells = 0
    for row in table:
        episodes, behavior = runs[row["run"]]
        expected = independent(episodes, behavior, row["policy"], int(row["horizon_steps"]))
        for key, value in expected.items():
            observed = None if row[key] == "" else float(row[key])
            wanted = None if value is None else float(value)
            checked_cells += 1
            if wanted is None or observed is None:
                match = wanted is observed
            else:
                max_absolute_difference = max(max_absolute_difference, abs(wanted - observed))
                match = math.isclose(wanted, observed, rel_tol=1e-12, abs_tol=1e-12)
            if not match:
                mismatches.append({"run": row["run"], "policy": row["policy"], "horizon": row["horizon_steps"],
                                   "field": key, "expected": wanted, "observed": observed})
    report = {
        "mode": "independent rational recomputation; no archived or primary analysis code executed",
        "reviewed_analysis_sha256": hashlib.sha256((stats / "analyze_socrl_passive.py").read_bytes()).hexdigest(),
        "reviewed_support_csv_sha256": hashlib.sha256(support_path.read_bytes()).hexdigest(),
        "source_files": source_files,
        "support_rows": len(table), "policies": sorted({row["policy"] for row in table}),
        "horizons": sorted({int(row["horizon_steps"]) for row in table}),
        "checked_numeric_cells": checked_cells,
        "mismatches": mismatches, "max_absolute_difference": max_absolute_difference,
        "relative_and_absolute_tolerance": 1e-12,
        "limits": ["Numerical agreement does not validate causal or iid assumptions.",
                   "Absorbing padding preserves the source stopping rule; all-observed service is not fixed-time service availability.",
                   "Constant block/redirect are diagnostics and differ from published guarded implementations.",
                   "rule_overlap is defined in archived code/run_scenarios.py with a 0.3 overlap threshold."],
    }
    output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    print(json.dumps({key: report[key] for key in ("support_rows", "policies", "checked_numeric_cells", "mismatches", "max_absolute_difference")}))
    if mismatches:
        raise SystemExit(1)


if __name__ == "__main__":
    if len(sys.argv) != 4:
        raise SystemExit("Usage: review_stats_support.py DATA_ROOT STATS_ROOT OUTPUT_JSON")
    main(Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]))
