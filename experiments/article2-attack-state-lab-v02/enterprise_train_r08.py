"""Four-part r08 fitting/replay harness; no synthetic performance shortcut.

TRAIN fits the normal profiles and shared classifier. CALIBRATION fits FINAL
scores. POLICY selects full-applicability acceptance. TEST observations are
scored and written before their separate labels are opened. Current native V2
monitor evidence does not establish continuous intervals, so its elapsed-time
variant remains explicitly unavailable.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
import copy
import hashlib
from importlib.metadata import version
import io
import json
import os
from pathlib import Path

import joblib
import numpy as np
from sklearn.metrics import precision_recall_fscore_support

import corporate_train as protected
from contextual_baseline import ContextualBaselineModel
from elapsed_state_filter import fit_elapsed_transition
from enterprise_cohort_r08 import load_index, load_partition
from enterprise_features_r08 import (FEATURE_NAMES, FEATURE_SCHEMA_ID, RAW_FEATURE_NAMES,
                                     baseline_policy, contextualize, prepare_features)
from enterprise_inputs_r08 import PROTOCOL_SHA256, load_protocol
from enterprise_runtime_r08 import (KIND, VARIANTS, _requirements, canonical_sha256,
                                    evaluate_batch, score_candidate, score_source_sha256,
                                    validate_bundle)
from probability_calibration import apply_temperature, fit_temperature, select_policy
from state_estimator import SupervisedStateEstimator


def _key(row):return row["family_id"], row["window_index"]


def _source_pins():
    root = Path(__file__).parent
    # CI creates .venv INSIDE the lab; local Windows uses the repository venv.
    # Dependency fixtures/generated data are not project implementation and
    # may contain arbitrary encodings. Prune before traversal, not after reads.
    excluded = {".venv", "venv", ".git", "__pycache__", ".pytest_cache", "node_modules", "data", "results"}
    paths = []
    for directory, subdirectories, names in os.walk(root):
        subdirectories[:] = sorted(name for name in subdirectories if name not in excluded)
        paths.extend(Path(directory)/name for name in names if name.endswith(".py"))
    paths = sorted(set(paths) | set((root/"config").glob("*.json")))
    return {path.relative_to(root).as_posix(): hashlib.sha256(path.read_bytes().decode("utf-8").replace("\r\n", "\n").encode()).hexdigest()
            for path in paths if "__pycache__" not in path.parts}


def _groups(entries):
    """Union dependent acquisition entries, not arbitrary window independence."""
    parent = list(range(len(entries)));owners = {}
    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]];i = parent[i]
        return i
    for i, entry in enumerate(entries):
        for token in protected._tokens(entry):
            if token in owners:parent[find(i)] = find(owners[token])
            else:owners[token] = i
    members = defaultdict(list)
    for i, entry in enumerate(entries):members[find(i)].append(entry["capture_id"])
    return ["independent-component:"+canonical_sha256(sorted(members[find(i)])) for i in range(len(entries))]


def _coverage(batch, entry):
    if "coverage_artifact" not in entry:
        return None
    # Current V2 supports a verified producer-insufficient admission, never a
    # caller asserted healthy flag. The external descriptor reserves bytes;
    # loading those bytes alone cannot turn it into interval health.
    return None


def _prepared(part):
    result = []
    groups = _groups(part["entries"])
    for batch, entry, group in zip(part["admitted"], part["entries"], groups):
        features = prepare_features(batch)
        for row in features:
            # A family is a conservative actual source-session group; the raw
            # capture group stays separate. Labels are joined AFTER features.
            row["sample_id"] = canonical_sha256([row["family_id"], row["window_index"]])
            row["session_id"] = "family:"+hashlib.sha256(row["family_id"].encode()).hexdigest()
            row["capture_id"] = entry["capture_id"]
            row["independent_group"] = group
        result.extend(features)
    return result


def _seal_training(out, report):
    if report["source_sha256_utf8_lf"] != _source_pins():
        raise ValueError("research sources changed during fitting; candidate not sealed")
    return protected._json_file(out/"training-manifest.json", report)


def _scores(part, bundle, variant):
    result = []
    for batch, entry, group in zip(part["admitted"], part["entries"], _groups(part["entries"])):
        scored = score_candidate(batch, bundle, variant=variant, coverage_admission=_coverage(batch, entry))
        for row in scored["results"]:
            result.append({**row, "independent_group": group})
    return result


def fit(index_path, index_sha256, output):
    """Never opens TEST; refuses support shortages without fitting substitutes."""
    source_pins = _source_pins()
    protected._check_output(output)
    index = load_index(index_path, index_sha256)
    train = load_partition(index, "train", for_fit=True)
    prepared = _prepared(train)
    usable = [row for row in prepared if row["features"] is not None]
    protocol = load_protocol()
    report = {"schema_version": 1, "kind": "enterprise_r08_training_manifest", "status": "refused_insufficient_train_support",
        "protocol_sha256": PROTOCOL_SHA256, "cohort_index_sha256": index_sha256,
        "test_bodies_opened": False, "test_evaluated": False, "software_fixture": False,
        "feature_schema_id": FEATURE_SCHEMA_ID, "source_sha256_utf8_lf": source_pins,
        "packages": {name: version(name) for name in ("numpy", "scipy", "scikit-learn", "joblib")},
        "partition_provenance": {"train": train["provenance"]},
        "train_observed_windows": len(prepared), "train_feature_unavailable_windows": len(prepared)-len(usable),
        "all_windows_retained": True, "calibration_and_policy_are_different_partitions": True,
        "scope": "Candidate fitting only; no new corporate accuracy, live latency or transfer validation."}
    out = protected._new_output(output)
    if not usable:
        report["reason"] = "no_admitted_train_feature_rows"
        _seal_training(out, report)
        return report
    baseline = ContextualBaselineModel(RAW_FEATURE_NAMES, baseline_policy(protocol), protocol_sha256=PROTOCOL_SHA256)
    baseline.fit([row["features"] for row in usable], [row["context"] for row in usable],
        [train["truth"][_key(row)] for row in usable],
        [{name: row[name] for name in ("sample_id", "session_id", "capture_id")} for row in usable],
        partition="train", provenance=train["provenance"])
    normalized = contextualize(prepared, baseline)
    known = [(row, train["truth"][_key(row)]) for row in normalized
             if row["model_features"] is not None and train["truth"][_key(row)] is not None]
    report["train_classifier_support"] = {"q"+str(q): sum(label == q for _, label in known) for q in range(6)}
    report["baseline_sha256"] = protected._json_file(out/"normal-baseline.json", baseline.to_dict())
    if len(known) < 12 or {label for _, label in known} != set(range(6)):
        report["reason"] = "normal_profile_or_six_state_train_support_unavailable"
        _seal_training(out, report)
        return report
    classifier = SupervisedStateEstimator(FEATURE_NAMES, random_state=17, C=1.0).fit(
        [({"state_label": label}, row["model_features"]) for row, label in known])
    episodes = defaultdict(list)
    for row in prepared:
        episodes[(row["clock_domain"], row["run_start_epoch"], row["family_id"])].append(row)
    temporal = fit_elapsed_transition([
        {"trajectory_id": canonical_sha256(list(key)), "samples": [
            {"receipt_time_s": row["model_asof_s"], "state_label": train["truth"][_key(row)],
             "coverage": row["coverage"]} for row in sorted(rows, key=lambda x: x["model_asof_s"])]}
        for key, rows in sorted(episodes.items())], protocol, protocol_sha256=PROTOCOL_SHA256)
    empty = {"calibration": None, "policy": None, "status": "unavailable_or_unselected"}
    bundle = {"schema_version": 1, "kind": KIND, "protocol_sha256": PROTOCOL_SHA256,
        "feature_schema_id": FEATURE_SCHEMA_ID, "feature_names": list(FEATURE_NAMES),
        "baseline": baseline.to_dict(), "classifier": classifier, "temporal": temporal,
        "variants": {name: copy.deepcopy(empty) for name in VARIANTS},
        "provenance": {"cohort_index_sha256": index_sha256, "train": train["provenance"]}, "software_fixture": False}
    calibration = load_partition(index, "calibration", for_fit=True)
    policy = load_partition(index, "policy", for_fit=True)
    report["partition_provenance"].update(calibration=calibration["provenance"], policy=policy["provenance"])
    report["temporal"] = temporal
    cal_req, policy_req = _requirements(protocol)
    report["variants"] = {}
    for variant in VARIANTS:
        scored = _scores(calibration, bundle, variant)
        known_cal = [(row, calibration["truth"][_key(row)]) for row in scored
                     if row["final_uncalibrated_distribution"] is not None and calibration["truth"][_key(row)] is not None]
        item = bundle["variants"][variant]
        if known_cal:
            item["calibration"] = fit_temperature(np.log(np.maximum([row["final_uncalibrated_distribution"] for row, _ in known_cal], 1e-12)),
                [label for _, label in known_cal], group_ids=[row["independent_group"] for row, _ in known_cal],
                protocol_sha256=PROTOCOL_SHA256, requirements=cal_req)
            item["calibration"]["score_source_sha256"] = score_source_sha256(bundle, variant)
        policy_scored = _scores(policy, bundle, variant)
        known_policy = [(row, policy["truth"][_key(row)]) for row in policy_scored
                        if policy["truth"][_key(row)] is not None]
        if known_policy and item["calibration"] is not None:
            probabilities = []
            for row, label in known_policy:
                value = row["final_uncalibrated_distribution"]
                if value is not None and item["calibration"]["status"] == "fitted":
                    value = apply_temperature(np.log(np.maximum([value], 1e-12)), item["calibration"], protocol_sha256=PROTOCOL_SHA256)[0].tolist()
                else:value = None
                probabilities.append(value)
            applicable = [row["model_applicable"] and value is not None for (row, _), value in zip(known_policy, probabilities)]
            item["policy"] = select_policy(probabilities, [label for _, label in known_policy],
                group_ids=[row["independent_group"] for row, _ in known_policy], applicability_mask=applicable,
                protocol_sha256=PROTOCOL_SHA256, calibration_artifact=item["calibration"], requirements=policy_req)
        if item["calibration"] is not None and item["calibration"]["status"] == "fitted" and item["policy"] is not None and item["policy"]["status"] == "selected":
            item["status"] = "selected_research_candidate"
        report["variants"][variant] = {"status": item["status"], "calibration": item["calibration"], "policy": item["policy"],
            "calibration_observed_windows": len(scored), "calibration_score_and_truth_available": len(known_cal),
            "calibration_unknown_truth_windows": sum(calibration["truth"][_key(row)] is None for row in scored),
            "policy_observed_windows": len(policy_scored), "policy_known_truth_windows": len(known_policy),
            "policy_unknown_truth_windows": len(policy_scored)-len(known_policy)}
    validate_bundle(bundle)
    joblib.dump(bundle, out/"models.joblib")
    report["models_sha256"] = protected.sha((out/"models.joblib").read_bytes())
    report["status"] = "research_candidate_fitted_not_tested_or_deployed"
    report["training_manifest_sha256"] = _seal_training(out, report)
    return report


def decision_metrics(predictions, truth):
    """Unknown truth stays separate; every known abstention remains a miss."""
    known = [(row, truth[_key(row)]) for row in predictions if truth[_key(row)] is not None]
    n = len(known);accepted = [(row, label) for row, label in known if row["decision"]["decision"] == "accepted"]
    matrix = np.zeros((6, 7), dtype=int)
    y, predicted = [], []
    for row, label in known:
        state = row["decision"]["predicted_state"]
        value = 6 if state is None else state
        matrix[label, value] += 1;y.append(label);predicted.append(value)
    if n:
        p, r, f, support = precision_recall_fscore_support(y, predicted, labels=list(range(6)), zero_division=0)
    else:
        p, r, f, support = np.zeros(6), np.zeros(6), np.zeros(6), np.zeros(6, dtype=int)
    fp = sum(label == 0 and row["decision"]["attack_detected"] for row, label in known)
    tp = sum(label > 0 and row["decision"]["attack_detected"] for row, label in known)
    normal, attacks = sum(label == 0 for _, label in known), sum(label > 0 for _, label in known)
    return {"observed_windows": len(predictions), "known_truth_windows": n, "unknown_truth_windows": len(predictions)-n,
        "accepted_known_truth": len(accepted), "coverage_all_observed": sum(row["decision"]["decision"] == "accepted" for row in predictions)/len(predictions) if predictions else None,
        "coverage_known_truth": len(accepted)/n if n else None,
        "accepted_accuracy_known_truth": sum(row["decision"]["predicted_state"] == label for row, label in accepted)/len(accepted) if accepted else None,
        "correct_fraction_all_known_truth": sum(row["decision"]["predicted_state"] == label for row, label in accepted)/n if n else None,
        "macro_f1_abstention_as_miss": float(np.mean(f)) if n else None, "state_confusion_matrix_6x7": matrix.tolist(),
        "per_state": [{"q": q, "precision": float(p[q]), "recall": float(r[q]), "f1": float(f[q]), "support": int(support[q])} for q in range(6)],
        "binary": {"tp": tp, "fn": attacks-tp, "fp": fp, "tn": normal-fp,
            "recall": tp/attacks if attacks else None, "fpr": fp/normal if normal else None},
        "operational_metrics": {"status": "not_computed", "reason": "independent_continuous_exposure_and_transition_ground_truth_required"}}


def score_test(index_path, index_sha256, model_path, model_sha256, manifest_path, manifest_sha256, output):
    source_pins = _source_pins()
    protected._check_output(output)
    index = load_index(index_path, index_sha256)
    manifest = protected.strict_json(protected._read(manifest_path, manifest_sha256, 32*1024*1024))
    if (manifest.get("kind") != "enterprise_r08_training_manifest" or manifest.get("test_bodies_opened") is not False
            or manifest.get("cohort_index_sha256") != index_sha256 or manifest.get("models_sha256") != model_sha256
            or manifest.get("protocol_sha256") != PROTOCOL_SHA256 or manifest.get("source_sha256_utf8_lf") != source_pins):
        raise ValueError("matching frozen candidate/source manifest required before test access")
    model_raw = protected._read(model_path, model_sha256, 64*1024*1024)
    bundle = joblib.load(io.BytesIO(model_raw));validate_bundle(bundle)
    test = load_partition(index, "test", labels=False)
    predictions = {variant: [] for variant in VARIANTS}
    out = protected._new_output(output)
    for batch, entry in zip(test["admitted"], test["entries"]):
        for variant in VARIANTS:
            predictions[variant].extend(evaluate_batch(batch, bundle, variant=variant,
                coverage_admission=_coverage(batch, entry))["results"])
    # Prediction bytes exist before the first TEST ground-truth body read.
    prediction_pin = protected._json_file(out/"predictions-before-labels.json", predictions)
    if source_pins != _source_pins():
        raise ValueError("research sources changed during prediction; test report not sealed")
    labeled = load_partition(index, "test", labels=True)
    report = {"kind": "enterprise_r08_heldout_replay", "protocol_sha256": PROTOCOL_SHA256,
        "cohort_index_sha256": index_sha256, "models_sha256": model_sha256, "training_manifest_sha256": manifest_sha256,
        "predictions_before_labels_sha256": prediction_pin, "predictions_written_before_test_labels_opened": True,
        "variants": {name: decision_metrics(rows, labeled["truth"]) for name, rows in predictions.items()},
        "provenance": labeled["provenance"], "software_fixture": False,
        "limits": ["Controlled source-capsule replay, not measured live inference latency.",
                   "No operational exposure or independent corporate transfer claim without corresponding observations."]}
    if source_pins != _source_pins():
        raise ValueError("research sources changed during test annotation join; report not sealed")
    protected._json_file(out/"report.json", report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for command in ("fit", "score-test"):
        item = sub.add_parser(command)
        item.add_argument("--index", required=True);item.add_argument("--index-sha256", required=True);item.add_argument("--output", required=True)
        if command == "score-test":
            for name in ("model", "model-sha256", "manifest", "manifest-sha256"):item.add_argument("--"+name, required=True)
    args = parser.parse_args()
    result = (fit(args.index, args.index_sha256, args.output) if args.command == "fit" else
        score_test(args.index, args.index_sha256, args.model, args.model_sha256, args.manifest, args.manifest_sha256, args.output))
    print(json.dumps(result, indent=2, allow_nan=False))


if __name__ == "__main__":main()
