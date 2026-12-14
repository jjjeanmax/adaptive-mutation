"""Read-only secondary audit of frozen Lab02 summaries; never executes a testbed.

Input directory is workflow_phase_link_public from repository revision recorded below.
Only aggregate JSON summaries are read. No trajectories or offensive tools are used.
The output is NOT a fresh raw-data replication or an estimate of MTD prevention.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path

from scipy.stats import binom

BASE_REVISION = "a2ef1661d3e014348ff6025995e1f4bb3d916777"
EXPECTED_BLOBS = {
    "mole/daily_result.json": "07197f82460b9b659750bc695dcd6b5a4443f058",
    "mole/day_attribution.json": "827c6cf870b09f3e440b30544af64f0248e8ad12",
}


def read_verified(root: Path, relative: str):
    raw = (root / relative).read_bytes()
    blob = hashlib.sha1(f"blob {len(raw)}\0".encode() + raw).hexdigest()
    if blob != EXPECTED_BLOBS[relative]:
        raise ValueError(f"Source revision mismatch: {relative}")
    return json.loads(raw), {
        "path": relative,
        "git_blob_sha1": blob,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "bytes": len(raw),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    daily, daily_source = read_verified(args.input_dir, "mole/daily_result.json")
    attr, attr_source = read_verified(args.input_dir, "mole/day_attribution.json")
    outcomes = Counter()
    confusion = Counter()
    totals = Counter()
    by_corpus = []
    for name, row in daily["by_corpus"].items():
        counts = row["counts"]["external_success"]
        known = row["known_outcomes"]
        if sum(row["outcomes"].values()) != known:
            raise ValueError(f"Outcome denominator mismatch: {name}")
        if sum(counts.values()) != known:
            raise ValueError(f"Confusion denominator mismatch: {name}")
        if row["all_opportunities"] != known + row["without_outcome"]:
            raise ValueError(f"Missing-outcome denominator mismatch: {name}")
        outcomes.update(row["outcomes"])
        confusion.update(counts)
        for key in ("known_outcomes", "all_opportunities", "without_outcome",
                    "known_days_with_audit", "known_days_without_audit"):
            totals[key] += row[key]
        by_corpus.append({"corpus": name, "labelled_account_days": known,
                          "outcomes": row["outcomes"]})

    positive = outcomes["executed"]
    negative = totals["known_outcomes"] - positive
    correct = confusion["true_positive"] + confusion["true_negative"]
    executed_sessions = attr["registered_sessions_by_day_outcome"]["executed"]
    result = {
        "analysis_version": "article4-validation-v0.1",
        "analysis_kind": "secondary_reaggregation_of_frozen_summaries",
        "source_repository": "jjjeanmax/adaptive-mutation",
        "source_revision": BASE_REVISION,
        "source_files": [daily_source, attr_source],
        "new_attack_or_defense_trials": 0,
        "raw_archives_redownloaded": False,
        "unit": daily["outcome_unit"],
        "totals": dict(totals),
        "outcomes": dict(outcomes),
        "by_corpus": by_corpus,
        "existing_external_call_proxy": {
            "definition": "At least one is_external=true and exit_code=0 by end of account-day",
            "confusion": dict(confusion),
            "correct": correct,
            "always_positive_correct": positive,
            "sensitivity": confusion["true_positive"] / positive,
            "specificity": confusion["true_negative"] / negative,
            "accuracy": correct / totals["known_outcomes"],
            "early_warning_evaluated": False,
            "MTD_effect_evaluated": False,
        },
        "gpt53_single_day_attribution": {
            "executed_account_days": executed_sessions["days"],
            "registered_sessions_on_those_days": executed_sessions["sessions"],
            "session_modes": executed_sessions["sessions_by_mode"],
            "days_with_both_modes": executed_sessions["days_with_both_modes"],
            "day_label_may_be_inherited_by_all_sessions": False,
        },
        "interpretation": {
            "external_completed_objective_labels_available": True,
            "independent_of_our_evaluator": True,
            "all_outcomes_human_adjudicated": False,
            "our_MTD_action_effect_identified": False,
            "production_organization_validation": False,
            "absence_of_outcome_is_benign": False,
            "population_attack_prevalence_estimable_from_selected_days": False,
        },
    }
    precision = {
        "kind": "illustrative_calculations_not_a_sample_size_commitment",
        "assumptions": "Prespecified fixed n, independent identically distributed Bernoulli episodes",
        "one_sided_confidence": 0.95,
        "zero_failure_upper_bounds": [
            {"n": n, "failures": 0, "upper_bound": 1 - 0.05 ** (1 / n)}
            for n in (30, 59, 100, 299, 1000)
        ],
        "zero_failures_probability_if_p_001_n_59": 0.99 ** 59,
        "illustrative_exact_test": {
            "null_failure_probability_at_least": 0.05,
            "alternative_failure_probability": 0.01,
            "n": 124,
            "pass_if_failures_at_most": 2,
            "type_I_error_at_boundary": float(binom.cdf(2, 124, 0.05)),
            "power_at_alternative": float(binom.cdf(2, 124, 0.01)),
        },
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps({"evidence_audit": result, "precision_examples": precision},
                                      ensure_ascii=False, indent=2) + "\n")
    print(json.dumps({"known_outcomes": totals["known_outcomes"], "outcomes": dict(outcomes),
                      "without_outcome": totals["without_outcome"],
                      "proxy_correct": correct, "new_trials": 0}, ensure_ascii=False))


if __name__ == "__main__":
    main()
