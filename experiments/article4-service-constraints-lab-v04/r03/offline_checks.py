"""Deterministic offline checks; no service, HTTP call, or measured episode.

Run from r03: python offline_checks.py
This is a software check of declared schedules and pure controller rules, not a
physical experiment, forecast-coverage observation, or qualification window.
"""
from __future__ import annotations

import ast
from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path
import platform

import controller
import runner

HERE = Path(__file__).resolve().parent


def main():
    checks = []

    def passed(name, detail):
        checks.append({"name": name, "status": "passed", "detail": detail})

    for name in runner.SOURCE_NAMES:
        ast.parse((HERE/name).read_text(), filename=name)
    passed("source_syntax", "All five execution/controller sources parse as Python AST.")
    plan = runner.read_json(HERE/"plan.json")
    expected_sizes = {"pilot": 3, "calibration": 36, "qualification": 18, "evaluation": 36}
    assert plan["order_seed"] == 2026121309
    assert plan["seed_offsets"] == {"pilot": 0, "calibration": 1, "qualification": 2, "evaluation": 3}
    for stage, count in expected_sizes.items():
        specs = runner.schedule(stage, plan)
        assert len(specs) == count and len({spec["id"] for spec in specs}) == count
        assert specs == runner.schedule(stage, plan)
        assert all(spec["load"] == "reference" and spec["prefix_failure_target"] == 0 for spec in specs)
    passed("deterministic_schedule_sizes_and_seeds", expected_sizes)
    pilot = runner.schedule("pilot", plan)
    assert {row["action"] for row in pilot} == set(controller.ACTIONS)
    assert all(row["dependency"] == "ES" for row in pilot)
    passed("pilot_fixed_actions_and_dependency", "a0/aE/aS, each once, dependency ES.")
    for stage, count in (("calibration", 12), ("qualification", 6)):
        counts = Counter(row["action"] for row in runner.schedule(stage, plan))
        assert counts == {action: count for action in controller.ACTIONS}
    passed("complete_per_action_groups", "12 calibration and 6 qualification observations per action.")
    evaluation = runner.schedule("evaluation", plan)
    for block in range(12):
        rows = [spec for spec in evaluation if spec["block"] == block]
        assert len(rows) == 3 and {row["policy"] for row in rows} == {"monitor", "frozen", "keep"}
        assert len({(row["family"], row["dependency"], row["repeat"]) for row in rows}) == 1
        assert all(row["trajectory_step"] == block+1 for row in rows)
    passed("paired_block_conditions_and_trajectory_order", "12 blocks, shared assigned factors, one step per policy.")

    context = plan["forecast_context"]
    metadata = {"fixture": "lab04-fixture-v1", "request_iterations": 10000,
                "binding_iterations": 200000, "affinity": [0], "affinity_applied": True}
    initial = {"generation": 0, "ready": True}
    prefix = {"sealed_ns": 1, "active_documents": 0,
              "metadata": {"prefix_operations": 40, "prefix_failure_indices": [], "prefix_open": False}}
    observed = controller.observed_forecast_context(plan,
        {"load": "reference", "prefix_failure_target": 0}, metadata, initial, prefix, 0)
    assert observed == context
    passed("observed_context_contract", "Synthetic declared service/prefix metadata exactly reproduce plan context.")

    upper = {"a0": [1, 10, 20, 0], "aE": [2, 12, 25, .03], "aS": [3, 13, 35, .05]}
    all_true = {action: True for action in controller.ACTIONS}

    def choose(mask=None, policy="monitor", observed_context=None, limits=None, forecasts=None):
        return controller.choose_action(upper if forecasts is None else forecasts,
            [4, 25, 80, .1] if limits is None else limits, "E_more", plan["scales"],
            policy=policy, historical_mask=all_true if mask is None else mask,
            expected_context=context, observed_context=context if observed_context is None else observed_context)

    assert choose()["decision"]["action"] == "aE"
    passed("qualified_selection", "Synthetic admissible E_more input selects aE.")
    missing_base = choose({**all_true, "a0": False})
    assert missing_base["decision"]["action"] == "a0"
    assert missing_base["decision"]["reason"] == "baseline_missing"
    assert missing_base["decision"]["baseline"] == "unknown"
    passed("unqualified_baseline_blocks_active_selection", "a0 return with baseline_missing/unknown.")
    assert choose({**all_true, "aE": False})["decision"]["action"] == "aS"
    passed("unqualified_active_action_is_excluded", "Closed aE bit allows qualified admissible aS.")
    for policy in ("monitor", "frozen"):
        result = choose(policy=policy, limits=[1, 25, 80, .1])
        assert result["decision"]["action"] == "a0" and result["decision"]["reason"] == "no_feasible"
    passed("both_controllers_keep_numeric_limits", "Both reject active error forecasts above the residual budget.")
    mismatch = choose(observed_context={**context, "prefix_errors": 1})
    assert mismatch["V_effective"] == controller.empty_mask()
    assert mismatch["decision"]["action"] == "a0"
    assert mismatch["context_mismatch_reasons"] == ["prefix_errors"]
    passed("unexpected_prefix_errors_temporarily_exclude_all", "All effective bits false; prefix_errors is recorded.")

    bad = controller.update_mask(all_true, policy="monitor", action="aE",
        X=[2, 12, 26, .03], upper=upper["aE"], context_match=True)
    assert bad["V_after"] == {**all_true, "aE": False} and bad["revoked"]
    assert choose(bad["V_after"])["decision"]["action"] == "aS"
    passed("selected_only_revocation_affects_next_selection", "Only aE closes, and the next synthetic choice selects aS.")
    after_success = controller.update_mask(bad["V_after"], policy="monitor", action="aE",
        X=upper["aE"], upper=upper["aE"], context_match=True)
    assert after_success["V_after"] == bad["V_after"]
    passed("successful_observation_cannot_readmit", "A false historical bit remains false after a passing observation.")
    undefined = controller.update_mask(all_true, policy="monitor", action="aE",
        X=[2, 12, None, .03], upper=upper["aE"], context_match=True)
    assert undefined["V_after"] == {**all_true, "aE": False}
    assert undefined["reason"] == "selected_metric_undefined"
    passed("undefined_in_context_metric_revokes_selected_action", "Missing CPU component closes only aE.")
    frozen = controller.update_mask(all_true, policy="frozen", action="aE",
        X=[2, 12, 26, .03], upper=upper["aE"], context_match=True)
    assert frozen["V_after"] == all_true and not frozen["revoked"]
    passed("frozen_policy_does_not_revoke", "In-context exceedance leaves its historical mask unchanged.")
    outside = controller.update_mask(all_true, policy="monitor", action="a0",
        X=[4, 12, 26, 0], upper=upper["a0"], context_match=False)
    assert outside["V_after"] == all_true
    assert outside["reason"] == "context_mismatch_no_historical_update"
    passed("out_of_context_observation_does_not_revoke", "Temporary exclusion is separate from historical revocation.")
    base_closed = controller.update_mask(all_true, policy="monitor", action="a0",
        X=[1, 10, 21, 0], upper=upper["a0"], context_match=True)["V_after"]
    assert choose(base_closed)["decision"]["reason"] == "baseline_missing"
    passed("observed_baseline_failure_blocks_following_active_choice", "Revoking a0 closes future active selection.")
    base_high = {**upper, "a0": [5, 10, 20, 0]}
    rescued = choose(forecasts=base_high)
    assert rescued["decision"]["action"] == "aE" and rescued["decision"]["baseline"] == "violation"
    passed("known_baseline_forecast_violation_is_not_an_early_gate", "Qualified baseline exceedance still allows admissible aE.")
    assert choose(policy="keep")["decision"] == {"action": "a0", "reason": "fixed_action", "baseline": None}
    passed("keep_is_constant_preservation", "No optimization or selector-derived baseline status is fabricated.")

    copied = {}
    for name in ("service.py", "selector.py"):
        assert (HERE/name).read_bytes() == (HERE.parent/"r02"/name).read_bytes()
        copied[name] = runner.sha(HERE/name)
    passed("r02_service_and_selector_exact_copies", copied)
    original = ast.parse((HERE.parent/"r02/runner.py").read_text())
    adapted = ast.parse((HERE/"measurement.py").read_text())
    old_nodes = {node.name: node for node in original.body if isinstance(node, (ast.FunctionDef, ast.ClassDef))}
    new_nodes = {node.name: node for node in adapted.body if isinstance(node, (ast.FunctionDef, ast.ClassDef))}
    names = ["wait_until", "request", "directory", "valid_document", "Cache", "operation",
             "launch", "check_readiness", "continuation_probe", "percentile95"]
    for name in names:
        assert ast.dump(old_nodes[name], include_attributes=False) == ast.dump(new_nodes[name], include_attributes=False)
    passed("r02_measurement_subroutine_ast_identity", names)

    report = {
        "status": "offline_passed", "checked_utc": datetime.now(timezone.utc).isoformat(),
        "classification": "deterministic software validation, not a measured experiment",
        "no_service_started": True, "no_http_requests": True,
        "measured_observations_generated": 0, "python": platform.python_version(),
        "checker_sha256": runner.sha(__file__), "plan_sha256": runner.sha(HERE/"plan.json"),
        "source_sha256": runner.source_hashes(),
        "retired_forecast_sha256": runner.sha(HERE/"retired_r02_forecasts.json"),
        "r02_measurement_origin_sha256": runner.sha(HERE.parent/"r02/runner.py"),
        "synthetic_upper": upper, "synthetic_bounds": [4, 25, 80, .1],
        "checks": checks, "passed_count": len(checks),
    }
    runner.write_json(HERE/"offline_checks.json", report)
    print(json.dumps({"status": report["status"], "passed_count": len(checks),
                      "path": str(HERE/"offline_checks.json"),
                      "measured_observations_generated": 0}, ensure_ascii=False))


if __name__ == "__main__":
    main()
