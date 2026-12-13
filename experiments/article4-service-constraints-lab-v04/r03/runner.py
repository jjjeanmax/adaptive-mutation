"""Prospectively fixed r03 recovery/qualification of empirical forecasts.

Only the harmless loopback fixture copied from r02 is executed.  Service state
is reset every window; only each policy's historical information mask persists.
No target argument, external request, scan, exploit, or attack workflow exists.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import gzip
import hashlib
import json
import math
from pathlib import Path
import platform
import random

from controller import ACTIONS, checked_mask, empty_mask
from measurement import episode
from service import ServiceProcess, FIXTURE, CPU_SAMPLE_SECONDS

HERE = Path(__file__).resolve().parent
SOURCE_NAMES = ("runner.py", "measurement.py", "controller.py", "service.py", "selector.py")
MEASURED_STAGES = ("pilot", "calibration", "qualification", "evaluation")


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def utc():
    return datetime.now(timezone.utc).isoformat()


def source_hashes():
    return {name: sha(HERE/name) for name in SOURCE_NAMES}


def read_json(path):
    def reject(value):
        raise ValueError("nonfinite JSON value: " + value)
    return json.loads(Path(path).read_text(), parse_constant=reject)


def write_json(path, value):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False)+"\n")


def make_plan():
    expected_context = {
        "fixture": FIXTURE, "rate_ops_s": 160, "operations": 200,
        "prefix_operations": 40, "prefix_failure_target": 0,
        "prescribed_prefix_failure_count": 0, "prefix_errors": 0,
        "prefix_sealed": True, "initial_generation": 0, "initial_ready": True,
        "workers": 8, "cache_ttl_s": .25, "operation_timeout_s": .2,
        "request_iterations": 10000, "binding_iterations": 200000,
        "service_cpu_affinity_count": 1, "cpu_sampling_interval_s": CPU_SAMPLE_SECONDS,
        "readiness_successes": 3, "readiness_interval_s": .01,
        "readiness_timeout_s": 1.0, "probe_refresh_delay_s": .15,
        "post_decision_delay_s": .005, "endpoint_scope": "fixed_loopback_fixture",
    }
    return {
        "version": "lab04-loopback-r03-forecast-requalification",
        "created_utc": utc(), "status": "prospectively-fixed-exploratory-series",
        "operations": 200, "prefix_operations": 40, "loads": {"reference": 160},
        "prefix_failure_targets": [0], "prefix_failure_order": [0, 2, 4, 6, 8],
        "dependencies": ["E", "S", "ES"], "workers": 8, "cache_ttl_s": .25,
        "operation_timeout_s": .2, "request_iterations": 10000, "binding_iterations": 200000,
        "cpu_sampling_interval_s": CPU_SAMPLE_SECONDS, "post_decision_delay_s": .005,
        "readiness_successes": 3, "readiness_interval_s": .01, "readiness_timeout_s": 1.0,
        "probe_refresh_delay_s": .15,
        "limits": {"strict": [4, 25, 80, .1], "loose": [20, 100, 100, .75]},
        "availability_targets": {"strict": ".98", "loose": ".90"},
        "evaluation_limits": "strict", "scales": [1, 20, 10, .1],
        "order_seed": 2026121309,
        "seed_offsets": {"pilot": 0, "calibration": 1, "qualification": 2, "evaluation": 3},
        "stage_sizes": {"pilot": 3, "calibration": 36, "qualification": 18, "evaluation": 36},
        "calibration_repeats": 4, "qualification_repeats": 2, "evaluation_repeats": 2,
        "evaluation_families": ["E_more", "S_more"],
        "evaluation_policies": ["monitor", "frozen", "keep"],
        "pilot_design": "three fixed actions, ES dependency, technical checks only",
        "calibration_design": "3 fixed actions x 3 dependencies x 4 repeats; 12 per action",
        "qualification_design": "3 fixed actions x 3 dependencies x 2 repeats; 6 per action",
        "evaluation_design": "2 families x 3 dependencies x 2 repeats x 3 policies; 12 sequential blocks",
        "forecast_rule": {
            "new_errors": "maximum + 1",
            "latency_ms": "1.25 * maximum + 2 ms",
            "cpu_pct": "min(100, maximum + 5 percentage points), bounded sampled metric",
            "readiness_s": "1.25 * maximum + 0.01 s; a0 = 0",
        },
        "forecast_context": expected_context,
        "qualification_rule": {
            "observations_per_action": 6,
            "required": "all six complete in-context observations have every Xj defined and Xj <= Uj",
            "prefix_errors": 0,
            "mask_meaning": "historical qualification, not a guarantee of current or future coverage",
            "failed_action": "false; no margin adjustment, selective rerun, or replacement observations",
        },
        "monitor_rule": {
            "effective": "historical_mask AND exact_context_match, for every action including a0",
            "revoke": "only selected action after own in-context window with any undefined Xj or Xj > Uj",
            "scope": "update applies to next own window; no use of another policy's outcomes",
            "context_mismatch": "all effective bits false; retain historical mask; diagnostic X-U is not comparable",
            "readmission": "none during evaluation; successful later windows never reopen a false bit",
            "frozen_control": "same qualified start, same forecast, all numeric limits, no historical revocation",
            "service_reset": "every window; only historical information masks carry between windows",
        },
        "retired_forecast_sha256": sha(HERE/"retired_r02_forecasts.json"),
        "retired_forecast_context": {
            "source": "r02/data/forecasts.json", "source_load": "reference", "rate_ops_s": 160,
            "status": "known exceeded for each of a0, aE, aS in r02 evaluation at the reference load",
            "role": "retired diagnostic only; never initializes eligibility or controls selection",
        },
        "source_origin": {
            "service.py": sha(HERE.parent/"r02/service.py"),
            "selector.py": sha(HERE.parent/"r02/selector.py"),
            "measurement_origin_runner.py": sha(HERE.parent/"r02/runner.py"),
        },
        "interpretation": "permitted fixed loopback fixture; no real attack outcome or probability guarantee",
    }


def schedule(stage, plan):
    specs = []
    common = {"load": "reference", "prefix_failure_target": 0}
    if stage == "pilot":
        for action in ACTIONS:
            specs.append({**common, "action": action, "dependency": "ES", "repeat": 0,
                          "policy": "fixed", "limits": "strict", "family": "equal"})
    elif stage in ("calibration", "qualification"):
        repeats = plan[stage+"_repeats"]
        for action in ACTIONS:
            for dependency in plan["dependencies"]:
                for repeat in range(repeats):
                    specs.append({**common, "action": action, "dependency": dependency,
                                  "repeat": repeat, "policy": "fixed", "limits": "loose", "family": "equal"})
    elif stage == "evaluation":
        blocks = []
        for family in plan["evaluation_families"]:
            for dependency in plan["dependencies"]:
                for repeat in range(plan["evaluation_repeats"]):
                    blocks.append({**common, "limits": plan["evaluation_limits"], "family": family,
                                   "dependency": dependency, "repeat": repeat})
        rng = random.Random(plan["order_seed"]+plan["seed_offsets"][stage])
        rng.shuffle(blocks)
        for block_index, block in enumerate(blocks):
            policies = list(plan["evaluation_policies"])
            rng.shuffle(policies)
            for policy in policies:
                specs.append({**block, "block": block_index, "trajectory_step": block_index+1,
                              "policy": policy, "action": "a0"})
    else:
        raise ValueError(stage)
    if stage != "evaluation":
        random.Random(plan["order_seed"]+plan["seed_offsets"][stage]).shuffle(specs)
    if len(specs) != plan["stage_sizes"][stage]:
        raise ValueError("schedule size differs from the declared plan")
    for index, spec in enumerate(specs):
        spec["id"] = f"r03-{stage}-{index:03d}"
    return specs


def protocol_hash():
    return sha(HERE/"PROTOCOL_RU.md")


def check_sources(plan):
    if sha(HERE/"retired_r02_forecasts.json") != plan["retired_forecast_sha256"]:
        raise ValueError("retired forecast differs from the declared provenance")
    for name in ("service.py", "selector.py"):
        if sha(HERE/name) != plan["source_origin"][name]:
            raise ValueError(name+" must remain an exact copy of the frozen r02 source")
    if CPU_SAMPLE_SECONDS != plan["cpu_sampling_interval_s"] or plan["post_decision_delay_s"] != .005:
        raise ValueError("recorded timing settings differ from the unchanged measurement protocol")
    protocol_hash()  # a protocol must exist before any physical stage


def read_episodes(folder):
    records = []
    for path in sorted(Path(folder).glob("episode-*.json.gz")):
        with gzip.open(path, "rt", encoding="utf8") as handle:
            row = json.load(handle, parse_constant=lambda value: (_ for _ in ()).throw(
                ValueError("nonfinite JSON value: "+value)))
        records.append(row)
    return records


def verify_stage(data, stage, plan):
    folder = Path(data)/stage
    manifest = read_json(folder/"run_manifest.json")
    expected = schedule(stage, plan)
    records = read_episodes(folder)
    names = {path.name for path in folder.glob("episode-*.json.gz")}
    if names != {f"episode-{i:03d}.json.gz" for i in range(len(expected))}:
        raise ValueError(stage+": incomplete or unexpected episode filenames")
    if (manifest.get("stage") != stage or not manifest.get("finished_utc")
            or manifest.get("completed_episodes") != len(expected) or manifest["schedule"] != expected):
        raise ValueError(stage+": manifest is incomplete or schedule differs")
    if (manifest["plan_sha256"] != sha(HERE/"plan.json")
            or manifest["source_sha256"] != source_hashes()
            or manifest["protocol_sha256"] != protocol_hash()
            or manifest["retired_forecast_sha256"] != plan["retired_forecast_sha256"]):
        raise ValueError(stage+": plan/source/protocol/provenance changed")
    if len(records) != len(expected) or [row["spec"] for row in records] != expected:
        raise ValueError(stage+": records differ from the complete prescribed schedule")
    if len({row["id"] for row in records}) != len(records):
        raise ValueError(stage+": duplicate episode IDs")
    for row in records:
        if row["id"] != row["spec"]["id"] or row["plan_sha256"] != manifest["plan_sha256"]:
            raise ValueError(stage+": record identity differs")
        if sorted(op["index"] for op in row["operations"]) != list(range(plan["operations"])):
            raise ValueError(stage+": incomplete operation indices")
        if row["legitimate_success_without_server_event"]:
            raise ValueError(stage+": client success without server evidence")
        if not all(item["confirmed"] for item in row["prefix_failure_delivery"]):
            raise ValueError(stage+": unconfirmed prescribed prefix response")
        if row["retired_forecast_sha256"] != plan["retired_forecast_sha256"]:
            raise ValueError(stage+": retired diagnostic provenance differs")
    hashes = {path.name: sha(path) for path in sorted(folder.glob("episode-*.json.gz"))}
    return records, manifest, hashes


def calibration_upper(records, plan):
    if any(not row["context_match"] or row["spent_errors"] != 0 for row in records):
        raise ValueError("calibration contains an out-of-context window; no selective deletion or freeze")
    upper = {}
    for load in plan["loads"]:
        upper[load] = {}
        for action in ACTIONS:
            group = [row for row in records if row["spec"]["load"] == load and row["action"] == action]
            if len(group) != 12:
                raise ValueError("calibration requires exactly 12 observations per load/action")
            if any(len(row["X"]) != 4 or any(value is None or not math.isfinite(value)
                                             for value in row["X"]) for row in group):
                raise ValueError("undefined calibration metric: forecast cannot be frozen")
            maxima = [max(row["X"][j] for row in group) for j in range(4)]
            upper[load][action] = [maxima[0]+1, 1.25*maxima[1]+2,
                                   min(100, maxima[2]+5),
                                   0 if action == "a0" else 1.25*maxima[3]+.01]
    return upper


def freeze_forecasts(data, plan):
    records, manifest, hashes = verify_stage(data, "calibration", plan)
    return {"created_utc": utc(), "plan_sha256": sha(HERE/"plan.json"),
            "by_load": calibration_upper(records, plan), "context": plan["forecast_context"],
            "calibration_episodes": len(records), "source_hashes": hashes,
            "code_sha256": source_hashes(), "protocol_sha256": protocol_hash(),
            "calibration_manifest_sha256": sha(Path(data)/"calibration/run_manifest.json"),
            "rule": plan["forecast_rule"], "retired_forecast_sha256": plan["retired_forecast_sha256"],
            "status": "empirical envelope; requires separate qualification; no probability guarantee"}


def verify_forecasts(data, plan):
    frozen = read_json(Path(data)/"forecasts.json")
    records, manifest, hashes = verify_stage(data, "calibration", plan)
    expected = {
        "plan_sha256": sha(HERE/"plan.json"), "source_hashes": hashes,
        "code_sha256": source_hashes(), "protocol_sha256": protocol_hash(),
        "calibration_manifest_sha256": sha(Path(data)/"calibration/run_manifest.json"),
        "calibration_episodes": len(records), "rule": plan["forecast_rule"],
        "context": plan["forecast_context"], "retired_forecast_sha256": plan["retired_forecast_sha256"],
        "by_load": calibration_upper(records, plan),
    }
    if any(frozen.get(key) != value for key, value in expected.items()):
        raise ValueError("frozen forecast differs from its complete calibration or provenance")
    if manifest["finished_utc"] > frozen["created_utc"]:
        raise ValueError("forecast was not frozen after calibration completion")
    return frozen


def qualification_result(records, frozen):
    result = {}
    mask = {}
    for action in ACTIONS:
        group = [row for row in records if row["action"] == action]
        if len(group) != 6:
            raise ValueError("qualification requires six complete observations per action")
        observations = []
        for row in group:
            upper = frozen["by_load"][row["spec"]["load"]][action]
            undefined = [value is None or not math.isfinite(value) for value in row["X"]]
            exceeds = [None if missing else value > bound
                       for value, bound, missing in zip(row["X"], upper, undefined)]
            in_context = row["context_match"] and row["spent_errors"] == 0
            passed = in_context and len(row["X"]) == 4 and not any(undefined) and not any(exceeds)
            observations.append({"id": row["id"], "context_match": in_context,
                                 "spent_errors": row["spent_errors"], "X": row["X"],
                                 "undefined_components": undefined, "exceedance_components": exceeds,
                                 "passed": bool(passed)})
        mask[action] = all(item["passed"] for item in observations)
        result[action] = {"observations": 6, "passed_count": sum(item["passed"] for item in observations),
                          "qualified": mask[action], "checks": observations}
    return {"V_qualified": mask, "by_action": result}


def freeze_qualification(data, plan):
    frozen = verify_forecasts(data, plan)
    records, manifest, hashes = verify_stage(data, "qualification", plan)
    if manifest["forecast_sha256"] != sha(Path(data)/"forecasts.json"):
        raise ValueError("qualification used a different frozen forecast")
    if frozen["created_utc"] > manifest["started_utc"]:
        raise ValueError("qualification began before the forecast was frozen")
    return {"created_utc": utc(), **qualification_result(records, frozen),
            "context": plan["forecast_context"], "rule": plan["qualification_rule"],
            "plan_sha256": sha(HERE/"plan.json"), "code_sha256": source_hashes(),
            "protocol_sha256": protocol_hash(), "forecast_sha256": sha(Path(data)/"forecasts.json"),
            "retired_forecast_sha256": plan["retired_forecast_sha256"],
            "source_hashes": hashes, "manifest_sha256": sha(Path(data)/"qualification/run_manifest.json"),
            "status": "historical qualification only; failure never triggers refitting or replacement"}


def verify_qualification(data, plan):
    qualified = read_json(Path(data)/"qualification.json")
    expected = freeze_qualification(data, plan)
    for key, value in expected.items():
        if key not in ("created_utc", "status") and qualified.get(key) != value:
            raise ValueError("qualification mask or provenance differs: "+key)
    manifest = read_json(Path(data)/"qualification/run_manifest.json")
    if manifest["finished_utc"] > qualified["created_utc"]:
        raise ValueError("historical qualification was frozen before qualification completed")
    checked_mask(qualified["V_qualified"])
    return qualified


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=("init", *MEASURED_STAGES, "freeze", "freeze-qualification"))
    parser.add_argument("--out", type=Path, default=HERE/"data")
    args = parser.parse_args(argv)
    if args.stage == "init":
        if (HERE/"plan.json").exists():
            raise SystemExit("plan already exists; preserve the fixed protocol")
        write_json(HERE/"plan.json", make_plan())
        print(HERE/"plan.json", flush=True)
        return
    plan = read_json(HERE/"plan.json")
    check_sources(plan)
    if args.stage in ("freeze", "freeze-qualification"):
        name = "forecasts.json" if args.stage == "freeze" else "qualification.json"
        target = args.out/name
        if target.exists():
            raise SystemExit(name+" already exists; no refitting or overwrite")
        value = (freeze_forecasts(args.out, plan) if args.stage == "freeze"
                 else freeze_qualification(args.out, plan))
        write_json(target, value)
        print(json.dumps({"path": str(target), "sha256": sha(target),
                          "V_qualified": value.get("V_qualified")}, ensure_ascii=False), flush=True)
        return
    forecasts = verify_forecasts(args.out, plan) if args.stage in ("qualification", "evaluation") else None
    qualified = verify_qualification(args.out, plan) if args.stage == "evaluation" else None
    stage_dir = args.out/args.stage
    if stage_dir.exists():
        raise SystemExit("stage directory exists; no overwrite or selective restart")
    specs = schedule(args.stage, plan)
    manifest = {
        "stage": args.stage, "started_utc": utc(), "plan_sha256": sha(HERE/"plan.json"),
        "source_sha256": source_hashes(), "protocol_sha256": protocol_hash(),
        "retired_forecast_sha256": plan["retired_forecast_sha256"],
        "forecast_sha256": sha(args.out/"forecasts.json") if forecasts else None,
        "qualification_sha256": sha(args.out/"qualification.json") if qualified else None,
        "python": platform.python_version(), "platform": platform.platform(), "schedule": specs,
    }
    if qualified and qualified["created_utc"] > manifest["started_utc"]:
        raise ValueError("evaluation precedes the qualification freeze")
    write_json(stage_dir/"run_manifest.json", manifest)
    histories = ({policy: checked_mask(qualified["V_qualified"])
                  for policy in plan["evaluation_policies"]} if qualified else {})
    previous = {policy: None for policy in plan["evaluation_policies"]}
    service = ServiceProcess()
    try:
        service.start()
        for index, spec in enumerate(specs):
            before = histories[spec["policy"]] if qualified else empty_mask()
            row = episode(service, spec, plan, forecasts, current=before,
                          qualified_context=plan["forecast_context"])
            row["qualification_sha256"] = manifest["qualification_sha256"]
            row["forecast_sha256"] = manifest["forecast_sha256"]
            prior = previous.get(spec["policy"]) if qualified else None
            row["previous_own_episode_id"] = prior["id"] if prior else None
            row["previous_mask_update_ns"] = prior["mask_update_ns"] if prior else None
            if qualified:
                histories[spec["policy"]] = checked_mask(row["V_after"])
                previous[spec["policy"]] = {"id": row["id"], "mask_update_ns": row["mask_update_ns"]}
            with gzip.open(stage_dir/f"episode-{index:03d}.json.gz", "wt", encoding="utf8") as handle:
                json.dump(row, handle, ensure_ascii=False, allow_nan=False)
            print(json.dumps({"stage": args.stage, "completed": index+1, "total": len(specs),
                              "id": row["id"], "policy": spec["policy"], "action": row["action"],
                              "e": row["spent_errors"], "X": row["X"],
                              "context_match": row["context_match"], "V_after": row["V_after"],
                              "reason": row["decision"]["reason"],
                              "mask_update_reason": row["mask_update_reason"]}, ensure_ascii=False), flush=True)
    finally:
        service.stop()
    if (manifest["source_sha256"] != source_hashes()
            or manifest["plan_sha256"] != sha(HERE/"plan.json")
            or manifest["protocol_sha256"] != protocol_hash()):
        raise ValueError("source/plan/protocol changed during a measured stage")
    if manifest["retired_forecast_sha256"] != sha(HERE/"retired_r02_forecasts.json"):
        raise ValueError("retired diagnostic table changed during a measured stage")
    if forecasts and manifest["forecast_sha256"] != sha(args.out/"forecasts.json"):
        raise ValueError("frozen forecast changed during a measured stage")
    if qualified and manifest["qualification_sha256"] != sha(args.out/"qualification.json"):
        raise ValueError("qualified starting mask changed during evaluation")
    manifest["finished_utc"] = utc()
    manifest["completed_episodes"] = len(specs)
    if qualified:
        manifest["final_historical_masks"] = histories
    write_json(stage_dir/"run_manifest.json", manifest)


if __name__ == "__main__":
    main()
