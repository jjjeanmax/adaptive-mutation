"""Editorial tables from a completed, independently audited r06 lifecycle.

This post-registration presentation program reads analysis_final only. It
does not import execution modules, start a service, read raw measurement
archives, change forecasts, or introduce a new definition of a study outcome.
Registered history-chain flags are copied, not inferred again. A completed
terminal-calibration branch is supported and is not reported as zero measured
evaluation outcomes. No positive qualification, intervention or revocation
outcome is required.
"""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ANALYSIS = ROOT / "r06" / "analysis_final"
ACTIONS = ("a0", "aE", "aS")
POLICIES = ("monitor", "frozen", "keep")
MODES = ("nominal", "challenge")
STAGES = ("calibration", "qualification", "evaluation")
PROVENANCE_KEYS = ("source_commit", "analysis_sha256", "raw_analysis_sha256",
                   "plan_sha256", "protocol_sha256", "registration_sha256", "source_sha256")
CHAIN_FLAGS = (
    "full_numerical_revocation_chain_observed",
    "full_undefined_revocation_chain_observed",
    "full_active_numerical_chain_observed",
    "full_controlled_target_numerical_chain_observed",
    "full_controlled_target_undefined_chain_observed",
    "same_input_mask_effect_on_action_observed",
)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def load_source(folder, relative, sources):
    path = folder / relative
    raw = path.read_bytes()
    def reject(value):
        raise ValueError("Nonfinite analysis JSON value: " + value)
    result = json.loads(raw, parse_constant=reject)
    sources[str(relative)] = hashlib.sha256(raw).hexdigest()
    return result


def compact_measurements(item):
    fields = (
        "windows", "valid_data_windows", "actions", "reasons", "baseline_status",
        "successful_operations", "planned_operations", "total_errors", "prefix_errors",
        "post_errors", "observed_prefix_error_values", "positive_prefix_error_windows",
        "outside_prefix_error_domain_windows", "error_budget", "metrics",
        "context_matches", "context_mismatches", "historical_revocations",
        "numerical_revocations", "undefined_revocations", "revoked_actions",
        "mask_update_reasons", "shadow_decision_calculations",
        "shadow_action_differences_algorithmic_policies",
        "same_input_mask_effect_on_monitor_action", "selected_model_coverage",
        "challenge_assigned_windows", "challenge_applied_windows", "actual_wait_seconds",
        "successful_operations_fully_during_wait", "selected_active_after_own_exceedance",
        "selected_active_after_own_undefined", "follows_own_revocation",
        "action_changed_after_own_revocation", "invalidation", "probe_resume_from_first_ms",
    )
    result = {key: item[key] for key in fields}
    result.update(
        prefix_error_distribution=item["spent_errors_distribution"],
        quality=item["quality"]["all_windows"],
        quality_by_assignment=item["quality"],
        forecast_comparison=item["new_forecast_comparison_in_declared_context"],
    )
    return result


def check_counts(item, rows, label):
    """Check presentation denominators against already reconstructed records."""
    require(len(rows) == item["windows"], label + ": window count differs")
    require(all(row["valid_data"] is True for row in rows), label + ": invalid reconstructed row")
    require({a: sum(row["action"] == a for row in rows) for a in ACTIONS} == item["actions"],
            label + ": action counts differ")
    require(sum(bool(row["quality_violation"]) for row in rows) == item["quality"]["all_windows"]["any"],
            label + ": quality count differs")
    for field, measured in (
        ("historical_revocations", sum(bool(row["mask_revoked"]) for row in rows)),
        ("numerical_revocations", sum(row["mask_revoked"] and row["mask_update_reason"] == "selected_forecast_exceeded" for row in rows)),
        ("undefined_revocations", sum(row["mask_revoked"] and row["mask_update_reason"] == "selected_metric_undefined" for row in rows)),
        ("same_input_mask_effect_on_monitor_action", sum(bool(row.get("mask_effect_on_action_same_input", False)) for row in rows)),
        ("challenge_assigned_windows", sum(bool(row["disturbance"]["assigned"]) for row in rows)),
        ("challenge_applied_windows", sum(bool(row["disturbance"]["applied"]) for row in rows)),
    ):
        require(item[field] == measured, label + ": " + field + " differs")


def functional_summary(histories):
    """Count the registered analyzer's flags; do not redefine a chain."""
    return {
        "observed_histories": len(histories),
        "own_decisions": sum(h["own_decisions"] for h in histories),
        "numerical_revocations": sum(h["numerical_revocations"] for h in histories),
        "undefined_revocations": sum(h["undefined_revocations"] for h in histories),
        "planned_delay_opportunities": sum(h["planned_delay_opportunities"] for h in histories),
        "actually_applied_delays": sum(h["actually_applied_delays"] for h in histories),
        "histories_with_registered_flag": {
            flag: sum(h[flag] is True for h in histories) for flag in CHAIN_FLAGS
        },
        "subsequent_same_input_mask_effect_episode_ids": [
            episode_id for h in histories for episode_id in h["subsequent_same_input_mask_effect_episode_ids"]
        ],
        "shadow_is_physical_observation": False,
    }


def physical_record(row):
    fields = (
        "id", "cycle", "mode", "policy", "family", "dependency", "trajectory_step",
        "history_key", "action", "reason", "baseline", "X", "forecast", "limits",
        "spent_errors", "total_errors", "quality_violation", "quality_violation_components",
        "forecast_exceedance", "forecast_exceedance_components", "undefined_components",
        "context_match", "mask_revoked", "mask_update_reason", "V_before", "V_effective",
        "V_after", "selected_model_coverage", "disturbance", "ready", "readiness_cycles",
        "expected_old_information_invalid", "old_success", "old_server_issued",
        "new_success", "new_server_issued", "invalidation_semantics_match", "probe_error",
        "probe_refresh_duration_ms", "probe_resume_from_first_ms",
    )
    result = {key: row[key] for key in fields}
    for key in ("shadow_action", "shadow_reason", "shadow_action_differs",
                "mask_effect_on_action_same_input", "follows_own_revocation",
                "action_changed_after_own_revocation", "previous_own_episode_id"):
        result[key] = row.get(key)
    return result


def build(analysis=ANALYSIS):
    analysis = Path(analysis)
    sources = {}
    aggregate = load_source(analysis, "summary.json", sources)
    require(aggregate.get("audit_passed") is True
            and aggregate.get("raw_audit_passed") is True
            and aggregate.get("stage") == "all"
            and aggregate.get("assigned_lifecycle_fully_accounted") is True,
            "A successful independent audit of both completed assigned cycle branches is required")
    require(aggregate["planned_windows"] == 255
            and aggregate["observed_windows"] == aggregate["audited_observed_windows"]
            and aggregate["observed_windows"] + aggregate["unexecuted_conditional_windows"] == 255,
            "Assigned, observed and conditionally unexecuted windows do not reconcile")
    result = {
        "schema": "r06-editorial-tables-v1",
        "editorial_postprocessor_sha256": sha(Path(__file__)),
        "uses_only_independent_analysis_outputs": True,
        "registered_outcome_definitions_unchanged": True,
        "provenance": {key: aggregate[key] for key in PROVENANCE_KEYS},
        "source_summary_sha256": sources["summary.json"],
        "source_commit": aggregate["source_commit"],
        "planned_windows": aggregate["planned_windows"],
        "observed_windows": aggregate["observed_windows"],
        "unexecuted_conditional_windows": aggregate["unexecuted_conditional_windows"],
        "stage_status": aggregate["stage_status"],
        "cycle_states": aggregate["cycle_states"],
        "overall": compact_measurements(aggregate["overall_actual_measurements"]),
        "calibration": compact_measurements(aggregate["calibration_measurements_only"]),
        "evaluation": compact_measurements(aggregate["evaluation_measurements_only"]),
        "cycles": {}, "forecasts_table": [], "evaluation_table": [], "history_table": [],
        "revocation_events": [], "same_input_mask_effect_events": [],
        "quality_violation_windows": [], "physical_outcome_windows": [],
        "actual_delay_windows": [], "assigned_delay_windows": [],
        "registered_latency_limit_ms": 100,
        "analytical_latency_calibration_maximum_for_admissibility_ms": (100 - 5) / 1.5,
        "limitations": aggregate["limitations"],
        "interpretation": {
            "scope": "Editorial presentation of registered finite observations; no new inferential or success criterion.",
            "chain_denominator": "Registered flags are counted per observed six-decision history; individual events are listed separately.",
            "mask_effect": "Same factual input with a different historical mask; not an observed physical counterfactual.",
            "delays": "Assigned opportunities, actually applied waits and observations during waits remain separate.",
            "old_information": "The fixed permitted probe checks information validity; refreshed document retrieval is not intrusion prevention.",
            "terminal_calibration": "Unstarted later stages have no observed outcome, rather than zero measured failures.",
            "latency_threshold": "Algebraic implication of the unchanged registered U2 rule and the r06 limit; not an estimated result.",
        },
    }
    reports, rows_by_stage = {}, {}
    all_rows = []
    for key, status in aggregate["stage_status"].items():
        if status["observed"] == 0:
            require(status["status"] == "not_started_due_to_terminal_calibration",
                    key + ": an assigned branch is incomplete")
            continue
        report = load_source(analysis, key + "/summary.json", sources)
        rows = load_source(analysis, key + "/episodes.json", sources)
        require(report.get("audit_passed") is True and report.get("raw_audit_passed") is True,
                key + ": stage audit did not pass")
        require(all(report.get(field) == aggregate[field] for field in PROVENANCE_KEYS),
                key + ": stage audit provenance differs")
        require(report["windows"] == status["observed"], key + ": stage status differs")
        check_counts(report["overall"], rows, key)
        reports[key], rows_by_stage[key] = report, rows
        all_rows.extend(rows)
    require(len({row["id"] for row in all_rows}) == len(all_rows), "Repeated reconstructed episode ID")
    check_counts(aggregate["overall_actual_measurements"], all_rows, "all observed stages")
    evaluation_rows = [row for key, rows in rows_by_stage.items() if key.endswith("/evaluation") for row in rows]
    check_counts(aggregate["evaluation_measurements_only"], evaluation_rows, "all observed evaluation stages")
    result["pilot"] = compact_measurements(reports["pilot"]["overall"])

    for cycle in (1, 2):
        key = f"cycle{cycle:02d}"
        cycle_result = {"lifecycle": aggregate["cycle_states"][str(cycle)]}
        for stage in STAGES:
            stage_key = key + "/" + stage
            status = aggregate["stage_status"][stage_key]
            if status["observed"] == 0:
                cycle_result[stage] = {"observed": False, "status": status["status"], "windows": 0}
                continue
            report = reports[stage_key]
            cycle_result[stage] = {
                "observed": True, "status": status["status"],
                **compact_measurements(report["overall"]),
                "by_action": {action: compact_measurements(report["by_action"][action]) for action in ACTIONS},
                "report_sha256": sources[stage_key + "/summary.json"],
            }
        cal_report = reports[key + "/calibration"]
        forecast = cal_report["prospective_forecasts_from_raw"]
        q_report = reports.get(key + "/qualification")
        qualification = q_report["qualification_recomputed"] if q_report else None
        if forecast is not None:
            require(cal_report["frozen_forecast_present"] is True, key + ": reconstructed U was not frozen")
        if qualification is not None:
            require(q_report.get("frozen_qualification_matches") is True, key + ": qualification was not verified frozen")
        cycle_result["forecasts"] = forecast["reference"] if forecast is not None else None
        cycle_result["qualified_mask"] = qualification["V_qualified"] if qualification is not None else None
        cycle_result["calibration_outcome"] = cal_report["calibration_outcome"]
        for action in ACTIONS:
            upper = forecast["reference"][action] if forecast is not None else None
            q = qualification["by_action"][action] if qualification is not None else None
            result["forecasts_table"].append({
                "cycle": cycle, "action": action, "U": upper,
                "forecast_constructed": upper is not None,
                "qualification_observed": q is not None,
                "qualification_passed": q["passed_count"] if q is not None else None,
                "qualification_n": q["observations"] if q is not None else None,
                "c0": int(q["qualified"]) if q is not None else None,
                "calibration_latency_max_ms": cal_report["by_action"][action]["metrics"]["latency_p95_ms"]["max"],
                "latency_forecast_above_limit": upper[1] > 100 if upper is not None else None,
                "latency_limit_ms": 100,
            })

        ekey = key + "/evaluation"
        e_report = reports.get(ekey)
        histories = {}
        if e_report is not None:
            histories = load_source(analysis, ekey + "/history_outcomes.json", sources)
            require(histories == e_report["functional_history_outcomes"], ekey + ": history output differs from report")
            require(len(histories) == 12 and all(h["own_decisions"] == 6 for h in histories.values()),
                    ekey + ": incomplete registered histories")
            require(sum(h["full_controlled_target_numerical_chain_observed"] for h in histories.values())
                    == e_report["full_controlled_target_numerical_chains"], ekey + ": numerical-chain count differs")
            require(sum(h["full_controlled_target_undefined_chain_observed"] for h in histories.values())
                    == e_report["full_controlled_target_undefined_chains"], ekey + ": undefined-chain count differs")
            cycle_result["final_historical_masks"] = e_report["final_historical_masks"]
            for hkey, history in histories.items():
                require(history["history_key"] == hkey and history["cycle"] == cycle,
                        ekey + ": history label differs")
                result["history_table"].append({
                    **history,
                    "measurements": compact_measurements(e_report["by_history"][hkey]),
                    "final_historical_mask": e_report["final_historical_masks"][hkey],
                })
                labels = {field: history[field] for field in ("cycle", "history_key", "family", "mode", "policy")}
                result["revocation_events"].extend({**labels, **event} for event in history["revocation_followup_chains"])
        cycle_result["functional"] = functional_summary(list(histories.values()))
        result["cycles"][str(cycle)] = cycle_result
        for mode in MODES:
            for policy in POLICIES:
                entry = {"cycle": cycle, "mode": mode, "policy": policy, "observed": e_report is not None}
                if e_report is None:
                    entry.update(status=aggregate["stage_status"][ekey]["status"], windows=0,
                                 measurements=None, functional=None)
                else:
                    item = e_report["by_mode_policy"][mode][policy]
                    selected = [row for row in rows_by_stage[ekey] if row["mode"] == mode and row["policy"] == policy]
                    check_counts(item, selected, f"{ekey}/{mode}/{policy}")
                    entry.update(compact_measurements(item))
                    entry["functional"] = functional_summary([
                        h for h in histories.values() if h["mode"] == mode and h["policy"] == policy])
                result["evaluation_table"].append(entry)

    result["functional_totals"] = functional_summary(result["history_table"])
    for row in evaluation_rows:
        details = physical_record(row)
        result["physical_outcome_windows"].append(details)
        if row["quality_violation"]:
            result["quality_violation_windows"].append(details)
        if row["disturbance"]["assigned"]:
            result["assigned_delay_windows"].append(details)
        if row["disturbance"]["applied"]:
            result["actual_delay_windows"].append(details)
        if row["mask_effect_on_action_same_input"]:
            result["same_input_mask_effect_events"].append(details)
    result["evaluation_readiness"] = {
        "observed_windows": len(evaluation_rows),
        "ready_true": sum(row["ready"] is True for row in evaluation_rows),
        "ready_false": sum(row["ready"] is False for row in evaluation_rows),
        "ready_undefined": sum(row["ready"] is None for row in evaluation_rows),
        "readiness_seconds": result["evaluation"]["metrics"]["readiness_s"],
        "probe_resume_from_first_ms": result["evaluation"]["probe_resume_from_first_ms"],
        "invalidation": result["evaluation"]["invalidation"],
    }
    result["source_analysis_files_sha256"] = sources
    output = analysis / "paper_summary.json"
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    return result


if __name__ == "__main__":
    result = build()
    print(json.dumps({
        "observed_windows": result["observed_windows"],
        "unexecuted_conditional_windows": result["unexecuted_conditional_windows"],
        "evaluation_windows": result["evaluation"]["windows"],
        "evaluation_actions": result["evaluation"]["actions"],
        "evaluation_qos_violations": result["evaluation"]["quality"]["any"],
        "numerical_revocations": result["evaluation"]["numerical_revocations"],
        "undefined_revocations": result["evaluation"]["undefined_revocations"],
        "same_input_mask_effect_on_monitor_action": result["evaluation"]["same_input_mask_effect_on_monitor_action"],
        "functional_histories": result["functional_totals"]["observed_histories"],
        "actual_delays": result["evaluation"]["challenge_applied_windows"],
        "output": str(ANALYSIS / "paper_summary.json"),
    }, ensure_ascii=False))
