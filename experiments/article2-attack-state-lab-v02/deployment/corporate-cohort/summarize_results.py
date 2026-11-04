"""Sanitized full-runtime aggregates and figures from two independently pinned reports.

No observations, identity inventories, annotations or model files are opened.
Only existing full-enterprise decisions supply the published metric values.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
from pathlib import Path
import re
import stat

MODELS = ("P1", "P2", "P3")
STATES = ["q" + str(q) for q in range(6)]
PREDICTED = STATES + ["abstain"]
TIMING = "historical replay at each episode's actual first-receipt watermark; not live inference latency"
DENOMINATOR = "known independent state annotations only; unknown truth is counted separately"
BEHAVIOR = "unavailable_unlabeled_corporate_cohort"


def sha(raw):return hashlib.sha256(raw).hexdigest()


def strict_json(raw):
    def pairs(values):
        result = {}
        for key, value in values:
            if key in result:raise ValueError("duplicate report field")
            result[key] = value
        return result
    def invalid(_):raise ValueError("nonfinite report value")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)


def canonical(path, *, directory=False):
    path = Path(path)
    if not path.is_absolute() or path.resolve(strict=True) != path:raise ValueError("canonical absolute report/output path required")
    for item in (path, *path.parents):
        info = item.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:raise ValueError("report/output links refused")
    info = path.stat()
    if directory:
        if not stat.S_ISDIR(info.st_mode):raise ValueError("existing output parent required")
    elif not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:raise ValueError("single regular report file required")
    return path


def pinned(path, expected):
    if not isinstance(expected, str) or not re.fullmatch(r"[a-f0-9]{64}", expected):raise ValueError("independent raw-byte report SHA256 required")
    path = canonical(path)
    if not 0 < path.stat().st_size <= 32 * 1024 * 1024:raise ValueError("bounded nonempty report required")
    raw = path.read_bytes()
    if sha(raw) != expected:raise ValueError("report checksum mismatch")
    return strict_json(raw)


def count(value):
    if type(value) is not int or value < 0:raise ValueError("nonnegative integer count required")
    return value


def fraction(value, *, nullable=False):
    if value is None and nullable:return None
    if type(value) not in (int, float) or not math.isfinite(value) or not 0 <= value <= 1:raise ValueError("finite reported fraction required")
    return value


def matrix(value, columns):
    if not isinstance(value, list) or len(value) != 6 or any(not isinstance(row, list) or len(row) != columns for row in value):raise ValueError("reported state matrix shape differs")
    return [[count(item) for item in row] for row in value]


def partition(value):
    if not isinstance(value, dict):raise ValueError("training partition aggregate required")
    result = {name: count(value[name]) for name in ("observed_windows", "known_state_windows", "unknown_state_windows")}
    if result["observed_windows"] != result["known_state_windows"] + result["unknown_state_windows"]:raise ValueError("training known/unknown count mismatch")
    support = value["state_support"]
    if not isinstance(support, dict) or set(support) != set(STATES):raise ValueError("training six-state support required")
    result["state_support"] = {name: count(support[name]) for name in STATES}
    if sum(result["state_support"].values()) != result["known_state_windows"]:raise ValueError("training support mismatch")
    return result


def full_model(value, known):
    if not isinstance(value, dict) or value.get("decision_policy") != "accepted_and_attack_score_at_least_threshold":raise ValueError("full runtime decisions required")
    result = {name: count(value[name]) for name in ("windows", "accepted", "abstained")}
    if result["windows"] != known or result["accepted"] + result["abstained"] != known:raise ValueError("runtime denominator mismatch")
    state = value["state"]
    if state.get("true_labels") != STATES or state.get("predicted_labels") != PREDICTED:raise ValueError("explicit refusal column required")
    confusion = matrix(state["confusion_matrix"], 7)
    if sum(map(sum, confusion)) != known or sum(row[6] for row in confusion) != result["abstained"]:raise ValueError("matrix/support/refusal mismatch")
    support = state["per_state"]
    if not isinstance(support, list) or len(support) != 6:raise ValueError("six-state support required")
    per_state = []
    for q, entry in enumerate(support):
        if type(entry.get("q")) is not int or entry["q"] != q:raise ValueError("ordered state support required")
        row = {name: count(entry[name]) for name in ("support", "accepted", "abstained")}
        if row["support"] != sum(confusion[q]) or row["accepted"] != sum(confusion[q][:6]) or row["abstained"] != confusion[q][6]:raise ValueError("state support excludes refused windows")
        row.update(q=q, precision=fraction(entry["precision"]), recall=fraction(entry["recall"]), f1=fraction(entry["f1"]), coverage=fraction(entry["coverage"], nullable=True))
        per_state.append(row)
    accuracy = fraction(state["accepted_accuracy"], nullable=True)
    if (result["accepted"] == 0) != (accuracy is None):raise ValueError("accepted-only accuracy must be unavailable with no accepted windows")
    result.update(coverage_known_truth=fraction(value["coverage"]), state={"confusion_matrix": confusion, "true_labels": STATES, "predicted_labels": PREDICTED,
        "correct_fraction_all_windows": fraction(state["correct_fraction_all_windows"]), "accepted_accuracy_known_truth": accuracy,
        "macro_f1_abstention_as_miss": fraction(state["macro_f1_abstention_as_miss"]), "per_state": per_state})
    binary = value["binary"]
    result["binary"] = {name: count(binary[name]) for name in ("tn", "fp", "fn", "tp", "attack_support", "benign_support", "abstained_attack_windows", "abstained_benign_windows")}
    if (binary["benign_support"] != sum(confusion[0]) or binary["attack_support"] != sum(sum(row) for row in confusion[1:])
            or sum(binary[name] for name in ("tn", "fp", "fn", "tp")) != known):raise ValueError("binary known-truth support mismatch")
    for name in ("precision", "recall", "fpr"):result["binary"][name] = fraction(binary[name], nullable=True)
    threshold = binary["threshold"]
    if type(threshold) not in (int, float) or not math.isfinite(threshold):raise ValueError("reported finite threshold required")
    result["binary"]["threshold"] = threshold
    return result


def aggregate(report, training, *, report_sha256, training_sha256, include_raw=False):
    if (not isinstance(report, dict) or report.get("kind") != "held_out_measured_state_only_candidate_evaluation"
            or report.get("enterprise_evidence_gates_applied") is not True or report.get("gate_timing") != TIMING
            or report.get("metric_denominator") != DENOMINATOR or report.get("training_manifest_sha256") != training_sha256):
        raise ValueError("pinned full-enterprise held-out report required")
    if (not isinstance(training, dict) or training.get("kind") != "measured_corporate_state_only_candidate"
            or training.get("test_bodies_opened") is not False or training.get("test_evaluated") is not False
            or training.get("models_sha256") != report.get("models_sha256") or training.get("cohort_index_sha256") != report.get("cohort_index_sha256")
            or training.get("feature_schema_id") != report.get("feature_schema_id") or training.get("behavior_claims") != BEHAVIOR or report.get("behavior_claims") != BEHAVIOR):
        raise ValueError("fit provenance and state-only claim mismatch")
    known, unknown = count(report["known_truth_windows"]), count(report["unknown_truth_windows"])
    if known == 0:raise ValueError("no known independent truth: state/quality figures unavailable")
    if set(report["metrics"]) != set(MODELS):raise ValueError("three complete model reports required")
    models = {}
    shared_support = None
    for name in MODELS:
        metric = report["metrics"][name]
        if not isinstance(metric, dict) or "full_enterprise_evidence_decisions" not in metric:raise ValueError("full-gate metrics missing; raw fallback forbidden")
        models[name] = full_model(metric["full_enterprise_evidence_decisions"], known)
        support = [row["support"] for row in models[name]["state"]["per_state"]]
        if shared_support is not None and support != shared_support:raise ValueError("P1/P2/P3 use different known-truth denominators")
        shared_support = support
    if set(training["partitions"]) != {"train", "validation"}:raise ValueError("fit must report only train/validation")
    policy=training.get("decision_policy")
    if not isinstance(policy,dict)or set(policy)!={"max_validation_fpr","max_selective_risk","min_coverage","min_sources"}:raise ValueError("pinned predeclared validation policy required")
    for key in("max_validation_fpr","max_selective_risk","min_coverage"):fraction(policy[key])
    if type(policy["min_sources"])is not int or not 1<=policy["min_sources"]<=9:raise ValueError("predeclared minimum source count required")
    result = {"schema_version": 1, "kind": "sanitized_corporate_full_runtime_aggregate", "source_report_sha256": report_sha256,
        "source_training_manifest_sha256": training_sha256, "models_sha256": report["models_sha256"], "cohort_index_sha256": report["cohort_index_sha256"],
        "raw_predictions_before_truth_join_sha256": report["predictions_saved_before_label_join_sha256"],
        "full_gate_predictions_before_truth_join_sha256": report["full_gate_predictions_saved_before_label_join_sha256"],
        "feature_schema_id": report["feature_schema_id"], "behavior_claims": BEHAVIOR, "known_truth_windows": known, "unknown_truth_windows": unknown,
        "unknown_truth_fraction": unknown/(known+unknown), "unknown_truth_fraction_basis": "reported unknown/(reported known+unknown); count summary, not a model metric",
        "state_support": {q: value for q, value in zip(STATES, shared_support)}, "metric_denominator": DENOMINATOR,
        "evaluation_timing": TIMING, "evaluation_episodes": len(report["full_gate_episodes"]),
        "fit_partitions": {name: partition(training["partitions"][name]) for name in ("train", "validation")},
        "predeclared_validation_policy":dict(policy),
        "coverage_denominator":"known-truth windows only; overall observed coverage not available without pinned full predictions",
        "accepted_accuracy_denominator":"accepted known-truth windows only",
        "full_enterprise_evidence_decisions": models, "metrics_recomputed": False, "confidence_intervals_computed": False,
        "limits": ["Identity/capture/session/campaign holdout on one shared emulated platform; not independent organizations or production transfer.",
                   "Correlated windows are not independent experimental replicates; no window-wise confidence interval is presented.",
                   "Unknown truth remains outside state denominators and is reported separately; refusal remains inside known-truth support.",
                   "Historical replay at measured first receipts is not live detection latency; threshold selection belongs to validation."]}
    if include_raw:
        result["raw_before_enterprise_gates_separate"] = {}
        for name in MODELS:
            raw = report["metrics"][name]["raw"]
            result["raw_before_enterprise_gates_separate"][name] = {"accuracy": fraction(raw["accuracy"]), "macro_f1": fraction(raw["macro_f1"]),
                "state_confusion_matrix": matrix(raw["state_confusion_matrix"], 6), "scope": "source raw argmax before refusal; never used by full-runtime figures"}
    # No arbitrary source strings, episode IDs, inventory hashes or label bodies
    # are copied. Only fixed aggregate schema and public artifact digests remain.
    for key in ("source_report_sha256", "source_training_manifest_sha256", "models_sha256", "cohort_index_sha256", "raw_predictions_before_truth_join_sha256", "full_gate_predictions_before_truth_join_sha256"):
        if not isinstance(result[key], str) or not re.fullmatch(r"[a-f0-9]{64}", result[key]):raise ValueError("complete public artifact digest required")
    return result


def render_figures(summary, output):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import numpy as np
    data = summary["full_enterprise_evidence_decisions"]
    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10, "axes.spines.top": False, "axes.spines.right": False,
                         "pdf.fonttype": 42, "savefig.facecolor": "white"})
    fig, axes = plt.subplots(1, 3, figsize=(17.2, 5.1), layout="constrained")
    maximum = max(max(max(row) for row in data[name]["state"]["confusion_matrix"]) for name in MODELS)
    image = None
    for ax, name in zip(axes, MODELS):
        values = np.asarray(data[name]["state"]["confusion_matrix"])
        image = ax.imshow(values, cmap="Blues", vmin=0, vmax=max(1, maximum), aspect="auto")
        for y in range(6):
            for x in range(7):ax.text(x, y, str(values[y, x]), ha="center", va="center", color="white" if values[y, x] > maximum*.55 else "#17233b")
        ax.set_xticks(range(7), STATES+["отказ"], rotation=35);ax.set_yticks(range(6), STATES)
        ax.set_xlabel("Решение полного runtime");ax.set_ylabel("Независимый известный эталон")
        ax.set_title(name+" · coverage known "+format(data[name]["coverage_known_truth"], ".1%"), fontweight="bold")
    fig.colorbar(image, ax=axes, label="Число окон", shrink=.85)
    fig.suptitle("Состояния и отказы · известный эталон n="+str(summary["known_truth_windows"])+" · unknown="+str(summary["unknown_truth_windows"]), fontsize=14)
    for extension in ("png", "pdf"):fig.savefig(output/("state_confusion."+extension), dpi=300, bbox_inches="tight")
    plt.close(fig)
    fig, ax = plt.subplots(figsize=(11.4, 5.4), layout="constrained")
    colors = ("#1f5f99", "#df8f2d", "#407c68")
    labels = ("Верные среди всех окон с известным эталоном", "Coverage · только известный эталон", "Точность среди принятых с известным эталоном")
    for model_index, name in enumerate(MODELS):
        row = data[name];values = (row["state"]["correct_fraction_all_windows"], row["coverage_known_truth"], row["state"]["accepted_accuracy_known_truth"])
        for metric_index, value in enumerate(values):
            x = model_index+(metric_index-1)*.24
            if value is None:ax.text(x, .025, "н/д", rotation=90, ha="center", color=colors[metric_index])
            else:
                ax.bar(x, value, width=.22, color=colors[metric_index], label=labels[metric_index] if model_index==0 else None)
                ax.annotate(format(value, ".1%"), (x, value), xytext=(0, 4), textcoords="offset points", ha="center", fontsize=9)
    # Explicit legend handles retain the accepted-accuracy label when P1 has no accepted windows.
    from matplotlib.patches import Patch
    ax.legend(handles=[Patch(color=c, label=t) for c,t in zip(colors,labels)], loc="upper center", ncol=1, frameon=False)
    ax.set_xticks(range(3), MODELS);ax.set_ylim(0, 1.27);ax.set_yticks([0,.2,.4,.6,.8,1], ["0%","20%","40%","60%","80%","100%"])
    ax.set_ylabel("Доля; исходные значения отчёта");ax.grid(axis="y", alpha=.16);ax.set_axisbelow(True)
    ax.set_title("Качество вместе с coverage · полный runtime", fontweight="bold")
    fig.supxlabel("Отказы входят в известный эталон; unknown отдельно. н/д: нет принятых окон. Время — исторический replay, не live latency.", fontsize=9)
    for extension in ("png", "pdf"):fig.savefig(output/("quality_coverage."+extension), dpi=300, bbox_inches="tight")
    plt.close(fig)


def summarize(report_path, report_sha256, training_manifest, training_sha256, output, *, include_raw=False):
    report, training = pinned(report_path, report_sha256), pinned(training_manifest, training_sha256)
    summary = aggregate(report, training, report_sha256=report_sha256, training_sha256=training_sha256, include_raw=include_raw)
    output = Path(output)
    if not output.is_absolute() or output.exists() or output.is_symlink() or canonical(output.parent, directory=True) != output.parent:
        raise ValueError("new output directory below existing canonical parent required")
    output.mkdir(mode=0o700)
    render_figures(summary, output)
    summary["artifacts_sha256"] = {name: sha((output/name).read_bytes()) for name in ("state_confusion.png", "state_confusion.pdf", "quality_coverage.png", "quality_coverage.pdf")}
    summary["summarizer_source_sha256"] = sha(Path(__file__).read_bytes())
    with (output/"aggregate.json").open("x", encoding="utf-8", newline="\n") as stream:json.dump(summary, stream, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False);stream.write("\n")
    return {"status": "sanitized_full_runtime_aggregate_and_figures_written", "aggregate_sha256": sha((output/"aggregate.json").read_bytes()), "output": str(output)}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report",type=Path,required=True);parser.add_argument("--report-sha256",required=True)
    parser.add_argument("--training-manifest",type=Path,required=True);parser.add_argument("--training-manifest-sha256",required=True)
    parser.add_argument("--output",type=Path,required=True);parser.add_argument("--include-raw",action="store_true")
    args=parser.parse_args()
    print(json.dumps(summarize(args.report,args.report_sha256,args.training_manifest,args.training_manifest_sha256,args.output,include_raw=args.include_raw)))


if __name__=="__main__":main()
