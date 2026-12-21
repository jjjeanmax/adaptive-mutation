"""Reproduce the two operation forecasts and the separate phase delivery trial.

Run with Python 3.10+ and --verify to check forecast.json. No option prints
JSON, --write creates the file once. All experiment inputs are read locally.
"""
import argparse
import gzip
import json
import sys
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / "experiments/article2-attack-state-lab-v02"
sys.path.insert(0, str(LAB))

from workflow_phase_endpoint_trial.revision_delivery import crosscheck
from workflow_phase_review import learned_contribution, replay
from workflow_queue_admission_fit import fit, score, verify_registered
from workflow_queue_admission_fit.reproduce import compare


def require(ok, message):
    if not ok:
        raise ValueError(message)


def check(path, value):
    # Apply the original cross-platform tolerance only to floating-point results.
    plain = json.loads(json.dumps(value, allow_nan=False))
    compare(json.loads(path.read_bytes()), plain, str(path))
    return plain


def scores(rows, temperature, threshold):
    n = len(rows)
    scaled = [(z / temperature, y) for z, y in rows]
    points = [(fit.sigmoid(z), y) for z, y in scaled]
    return {
        "known_ticks": n,
        "active_ticks": sum(y for _, y in points),
        "TP": sum(p >= threshold and y == 1 for p, y in points),
        "FP": sum(p >= threshold and y == 0 for p, y in points),
        "log_loss": sum(fit.bce(z, y) for z, y in scaled) / n,
        "Brier": sum((p - y) ** 2 for p, y in points) / n,
    }


def reliability(rows, temperature):
    """Fixed equal-width bins, evaluated separately by availability. No refit."""
    bins = defaultdict(list)
    for z, y in rows:
        p = fit.sigmoid(z / temperature)
        bins[min(9, int(10 * p))].append((p, y))
    grouped = {str(b): dict(ticks=len(v), active=sum(y for _, y in v),
                            mean_prediction=sum(p for p, _ in v) / len(v))
               for b, v in sorted(bins.items())}
    return dict(ticks=len(rows), active=sum(y for _, y in rows),
                predicted_active_total=sum(fit.sigmoid(z / temperature) for z, _ in rows),
                ECE10=sum(abs(g['ticks'] * g['mean_prediction'] - g['active'])
                          for g in grouped.values()) / len(rows), bins=grouped)


def forecast(model, test):
    """Rebuild each logit from the received prefix, never using a TEST fit."""
    data = defaultdict(list)
    strata, features = defaultdict(list), defaultdict(list)
    sessions = set()
    files = {**model["development_input_sha256"], "TEST": test["test_input_sha256"]}
    for split, hashes in files.items():
        require(set(hashes) == {f"g{i:02d}.json.gz" for i in range(12)}, split)
        for name, digest in sorted(hashes.items()):
            path = fit.HERE / "measured" / split / name
            require(fit.sha(path) == digest, f"Changed input {path}")
            archive = json.loads(gzip.decompress(path.read_bytes()))
            ids = set(archive["sid"])
            require(len(ids) == 2 and not ids.intersection(sessions), "Repeated session")
            sessions.update(ids)
            if split in ("TRAIN", "TEST"):
                for _, tick, code, x, y, _ in fit.examples(archive):
                    if y is not None:
                        features[split, code].append(x)
                        if split == "TEST":
                            point = (fit.logit(model["heads"][code], x), y)
                            data[code, name].append(point)
                            condition = "silence" if score.phase(tick) == "silence" else "available"
                            strata[code, condition].append(point)

    result = {}
    for code, head in model["heads"].items():
        groups = [rows for (c, _), rows in data.items() if c == code]
        require(len(groups) == 12 and all(len(g) == 300 for g in groups), "Unexpected TEST grid")
        temp, cut = head["temperature"], head["threshold"]
        rows = [r for g in groups for r in g]
        after = scores(rows, temp, cut)
        baseline = scores(rows, 1, cut)
        train = set(features["TRAIN", code])
        bins = {s: {k: reliability(part, t) for k, t in (("before", 1), ("after", temp))}
                for s, part in (("all", rows), ("available", strata[code, "available"]),
                                ("silence", strata[code, "silence"]))}
        reported = test["score_quality_fit"][code + "/all"]
        changes = {}
        pairs = [(scores(g, 1, cut), scores(g, temp, cut)) for g in groups]
        for metric in ("log_loss", "Brier"):
            compare(reported[metric], after[metric], code + "/" + metric)
            changes[metric] = {
                "lower": sum(a[metric] > b[metric] for a, b in pairs),
                "unchanged": sum(a[metric] == b[metric] for a, b in pairs),
                "higher": sum(a[metric] < b[metric] for a, b in pairs),
            }
        result[code] = {
            "temperature": temp,
            "threshold": cut,
            "test_ticks_with_vector_in_train": sum(x in train for x in features["TEST", code]),
            "calibration_diagnostic": bins,
            "before": baseline,
            "after": after,
            "change_per_two_session_group": changes,
            "negative_sessions": test["whole_session_alarms"]["fit/" + code],
            "during_silence": test["known_truth_confusion"]["fit/" + code + "/silence"],
        }
    return {"sessions_across_four_splits": len(sessions), "operations": result}


def delivery():
    folder = Path(crosscheck.__file__).parent / "measured"
    values = check(folder / "crosscheck_result.json", crosscheck.examine(folder))
    stale = values["singletons_received_after_end"]
    return {
        "scope": "Separate controlled task pairs. Timing is measured at receipt, not actuation.",
        "source_sha256": {k: values[k + "_sha256"] for k in ("predictions", "reference")},
        "deadline_from_task_start_ns": crosscheck.LIMIT_NS,
        "sessions": values["verified_sessions"],
        "tasks": values["verified_tasks"],
        "conditions": values["conditions"],
        "by_phase": values["by_phase"],
        "tasks_with_singleton_received_after_end": values["tasks_with_singleton_received_after_end"],
        "singleton_receipts_after_end_ns": sorted(row["receipt_from_end_ns"] for row in stale),
        "end_to_first_terminal_receipt_ns": values["end_to_first_terminal_receipt_ns"],
    }


def audit():
    root = fit.HERE
    registration = json.loads((root / "test-registration.json").read_bytes())
    for name, digest in registration["files"].items():
        require(fit.sha(root / name) == digest, "Changed registered file " + name)
    model = check(root / "frozen.json", fit.freeze())
    test = check(root / "measured/result.json", score.score())
    validator = check(root / "measured/independent-validation.json", verify_registered.verify())
    estimates = forecast(model, test)
    phase = check(replay.HERE / "result.json", replay.build())
    all_ticks = phase["phase_evaluation"]["by_context"]["all"]
    controls = check(learned_contribution.OUTPUT, learned_contribution.controls())["counterfactuals"]
    return {
        "scope": "TEST scores predict active reads only. No corporate incident outcome or phase "
                 "calibration is inferred. Group comparisons are descriptive.",
        "frozen_model_sha256": fit.sha(root / "frozen.json"),
        "operation_test": {
            **estimates,
            "sessions": test["sessions"],
            "receiver_ticks_per_model": validator["verified_original_pairs_per_model"],
            "physical_receipts": validator["physical_receipts"],
            "discordant_with_fixed_rule": validator["discordant_with_fixed_rule"],
        },
        "retrospective_phase_replay": {
            "work_points_reproduced": phase["work_points_reproduced"],
            "ticks": all_ticks["enrolled_ticks"],
            "known_phase_ticks": all_ticks["known_phase_ticks"],
            "ambiguous": all_ticks["ambiguous"],
            "intervention_arms": len(controls),
            "intervention_comparisons": sum(v["compared_ticks"] for v in controls.values()),
            "phase_sets_changed": sum(v["phase_sets_changed"] for v in controls.values()),
        },
        "revision_delivery": delivery(),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--verify", action="store_true")
    mode.add_argument("--write", action="store_true")
    args = parser.parse_args()
    result = audit()
    output = HERE / "forecast.json"
    if args.verify:
        check(output, result)
        print("Verified", result["operation_test"]["sessions"], "TEST sessions and",
              result["revision_delivery"]["tasks"], "separate delivery tasks")
    else:
        text = json.dumps(result, indent=2, sort_keys=True, allow_nan=False) + "\n"
        if args.write:
            with output.open("x", encoding="utf-8", newline="\n") as f:
                f.write(text)
        else:
            print(text, end="")


if __name__ == "__main__":
    main()
