"""Fixed local r04 functional check of forecast revocation.

Every request is to the harmless fixed loopback fixture.  Two complete cycles
use separately calibrated and qualified tables.  Within each cycle, every
family/mode/policy history is separate.  An optional fixed 0.4-second execution
wait is injected only after the choice, while the old service remains ready.
No external targets, scanning, exploit, or autonomous attack workflow exist.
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
import re

from controller import ACTIONS, checked_mask, empty_mask
from measurement import episode
from service import ServiceProcess, CPU_SAMPLE_SECONDS

HERE = Path(__file__).resolve().parent
SOURCE_NAMES = ("runner.py", "measurement.py", "controller.py", "service.py", "selector.py", "analyze.py")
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


def history_key(spec):
    return "|".join((spec["family"], spec["mode"], spec["policy"]))


def cycle_directory(data, cycle):
    return Path(data) if cycle == 0 else Path(data)/f"cycle{cycle:02d}"


def stage_seed(stage, plan, cycle):
    offset = plan["seed_offsets"][stage]
    stride = 0 if stage == "pilot" else (cycle-1)*plan["cycle_seed_stride"]
    return plan["order_seed"]+offset+stride


def schedule(stage, plan, cycle):
    if stage == "pilot":
        if cycle != 0:
            raise ValueError("the single pilot has cycle 0")
    elif cycle not in plan["cycles"]:
        raise ValueError("cycle must be one of the two prospectively fixed cycles")
    specs = []
    common = {"load": "reference", "prefix_failure_target": 0, "cycle": cycle,
              "mode": "nominal", "target_action": "aE", "prescribed_delay_s": 0.0}
    rng = random.Random(stage_seed(stage, plan, cycle))
    if stage == "pilot":
        for action in ACTIONS:
            specs.append({**common, "action": action, "dependency": "ES", "repeat": 0,
                          "policy": "fixed", "limits": "strict", "family": "equal"})
    elif stage in ("calibration", "qualification"):
        for action in ACTIONS:
            for dependency in plan["dependencies"]:
                for repeat in range(plan[stage+"_repeats"]):
                    specs.append({**common, "action": action, "dependency": dependency,
                                  "repeat": repeat, "policy": "fixed", "limits": "loose",
                                  "family": "equal"})
    elif stage == "evaluation":
        block_index = 0
        for step in range(1, plan["evaluation_steps"]+1):
            blocks = [(family, mode) for family in plan["evaluation_families"]
                      for mode in plan["evaluation_modes"]]
            rng.shuffle(blocks)
            for family, mode in blocks:
                policies = list(plan["evaluation_policies"])
                rng.shuffle(policies)
                target = plan["challenge"]["target_by_family"][family]
                delay = (plan["challenge"]["delay_s"]
                         if mode == "challenge" and step in plan["challenge"]["active_steps"] else 0.0)
                for policy in policies:
                    specs.append({**common, "limits": plan["evaluation_limits"],
                                  "family": family, "mode": mode, "dependency": plan["evaluation_dependency"],
                                  "repeat": 0, "block": block_index, "trajectory_step": step,
                                  "policy": policy, "action": "a0", "target_action": target,
                                  "prescribed_delay_s": delay})
                block_index += 1
    else:
        raise ValueError(stage)
    if stage != "evaluation":
        rng.shuffle(specs)
    if len(specs) != plan["stage_sizes"][stage]:
        raise ValueError("schedule size differs from the declared plan")
    for index, spec in enumerate(specs):
        spec["id"] = (f"r04-pilot-{index:03d}" if stage == "pilot"
                      else f"r04-c{cycle:02d}-{stage}-{index:03d}")
    return specs


def protocol_hash():
    return sha(HERE/"PROTOCOL_RU.md")


def check_sources(plan):
    if sha(HERE/"selector.py") != plan["source_origin"]["selector.py_r03_sha256"]:
        raise ValueError("the original selector must remain byte-identical to r03")
    if CPU_SAMPLE_SECONDS != plan["cpu_sampling_interval_s"] or plan["post_decision_delay_s"] != .005:
        raise ValueError("timing settings differ from the preserved measurement definition")
    if (plan["challenge"]["delay_s"] != .4 or plan["challenge"]["active_steps"] != [2,3,4]
            or plan["cycles"] != [1,2] or plan["evaluation_steps"] != 6):
        raise ValueError("functional design differs from the fixed r04 implementation")
    registration = read_json(HERE/"registration.json")
    if not re.fullmatch(r"[0-9a-f]{40}", registration.get("commit", "")):
        raise ValueError("a published source/protocol commit must be recorded before measurements")
    expected = {"plan_sha256": sha(HERE/"plan.json"), "protocol_sha256": protocol_hash(),
                "source_sha256": source_hashes()}
    if any(registration.get(key) != value for key, value in expected.items()):
        raise ValueError("source, plan or protocol differs from its premeasurement registration")
    registered = datetime.fromisoformat(registration["registered_utc"])
    if registered.tzinfo is None or registered > datetime.now(timezone.utc):
        raise ValueError("registration must have a valid prior UTC time")
    return registration


def read_episodes(folder):
    records, hashes = [], {}
    for path in sorted(Path(folder).glob("episode-*.json.gz")):
        with gzip.open(path, "rt", encoding="utf-8") as handle:
            row = json.load(handle, parse_constant=lambda value: (_ for _ in ()).throw(
                ValueError("nonfinite measurement: "+value)))
        records.append(row)
        hashes[path.name] = sha(path)
    return records, hashes


def verify_stage(data, stage, plan, cycle):
    folder = cycle_directory(data, cycle)/stage
    manifest = read_json(folder/"run_manifest.json")
    specs = schedule(stage, plan, cycle)
    records, hashes = read_episodes(folder)
    expected_files = {"run_manifest.json", *(f"episode-{i:03d}.json.gz" for i in range(len(specs)))}
    actual_files = {p.name for p in folder.iterdir()}
    if actual_files != expected_files:
        raise ValueError("stage files differ from the complete fixed schedule")
    if (manifest.get("stage") != stage or manifest.get("cycle") != cycle
            or manifest.get("schedule") != specs or manifest.get("completed_episodes") != len(specs)
            or not manifest.get("finished_utc") or len(records) != len(specs)):
        raise ValueError("stage is incomplete or differs from its fixed schedule")
    expected = {"source_sha256": source_hashes(), "plan_sha256": sha(HERE/"plan.json"),
                "protocol_sha256": protocol_hash(), "registration_sha256": sha(HERE/"registration.json")}
    if any(manifest.get(key) != value for key, value in expected.items()):
        raise ValueError("stage source provenance differs")
    if manifest["started_utc"] < read_json(HERE/"registration.json")["registered_utc"]:
        raise ValueError("stage began before source/protocol registration")
    for row, spec in zip(records, specs):
        if row.get("id") != spec["id"] or row.get("spec") != spec:
            raise ValueError("measurement spec differs from its fixed schedule")
        if row.get("plan_sha256") != sha(HERE/"plan.json"):
            raise ValueError("measurement plan provenance differs")
        if row.get("forecast_sha256") != manifest["forecast_sha256"]:
            raise ValueError("measurement forecast differs from the stage manifest")
        if row.get("qualification_sha256") != manifest["qualification_sha256"]:
            raise ValueError("measurement qualification differs from the stage manifest")
        if row.get("registration_sha256") != manifest["registration_sha256"]:
            raise ValueError("measurement registration differs from the stage manifest")
    return records, manifest, hashes


def calibration_upper(records, plan):
    if any(not row["context_match"] or row["spent_errors"] != 0 for row in records):
        raise ValueError("calibration contains an out-of-context window; no selective deletion or freeze")
    upper = {}
    for load in plan["loads"]:
        upper[load] = {}
        for action in ACTIONS:
            group = [row for row in records if row["spec"]["load"] == load and row["action"] == action]
            if len(group) != plan["calibration_repeats"]*len(plan["dependencies"]):
                raise ValueError("calibration requires exactly 12 observations per load/action")
            if any(len(row["X"]) != 4 or any(value is None or isinstance(value, bool)
                                             or not math.isfinite(value) or value < 0 for value in row["X"])
                   for row in group):
                raise ValueError("undefined calibration metric: forecast cannot be frozen")
            maxima = [max(row["X"][j] for row in group) for j in range(4)]
            if maxima[2] > 100:
                raise ValueError("CPU observation is outside its predefined bounded metric")
            upper[load][action] = [maxima[0]+2, max(10, 1.5*maxima[1]+5), 100,
                                   0 if action == "a0" else max(.15, 1.5*maxima[3]+.02)]
    return upper


def freeze_forecasts(data, plan, cycle):
    records, manifest, hashes = verify_stage(data, "calibration", plan, cycle)
    base = cycle_directory(data, cycle)
    return {"created_utc": utc(), "cycle": cycle, "plan_sha256": sha(HERE/"plan.json"),
            "by_load": calibration_upper(records, plan), "context": plan["forecast_context"],
            "calibration_episodes": len(records), "source_hashes": hashes,
            "code_sha256": source_hashes(), "protocol_sha256": protocol_hash(),
            "registration_sha256": sha(HERE/"registration.json"),
            "calibration_manifest_sha256": sha(base/"calibration/run_manifest.json"),
            "rule": plan["forecast_rule"],
            "status": "fixed functional-profile envelope; CPU uses its bounded endpoint; no probability guarantee"}


def verify_forecasts(data, plan, cycle):
    base = cycle_directory(data, cycle)
    frozen = read_json(base/"forecasts.json")
    records, manifest, hashes = verify_stage(data, "calibration", plan, cycle)
    expected = {"cycle": cycle, "plan_sha256": sha(HERE/"plan.json"), "source_hashes": hashes,
                "code_sha256": source_hashes(), "protocol_sha256": protocol_hash(),
                "registration_sha256": sha(HERE/"registration.json"),
                "calibration_manifest_sha256": sha(base/"calibration/run_manifest.json"),
                "calibration_episodes": len(records), "rule": plan["forecast_rule"],
                "context": plan["forecast_context"], "by_load": calibration_upper(records, plan)}
    if any(frozen.get(key) != value for key, value in expected.items()):
        raise ValueError("frozen forecast differs from its complete calibration or provenance")
    if manifest["finished_utc"] > frozen["created_utc"]:
        raise ValueError("forecast was not frozen after calibration completion")
    return frozen


def qualification_result(records, frozen):
    result, mask = {}, {}
    for action in ACTIONS:
        group = [row for row in records if row["action"] == action]
        if len(group) != 6:
            raise ValueError("qualification requires six complete observations per action")
        observations = []
        for row in group:
            upper = frozen["by_load"][row["spec"]["load"]][action]
            undefined = [value is None or isinstance(value, bool) or not math.isfinite(value)
                         for value in row["X"]]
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


def freeze_qualification(data, plan, cycle):
    base = cycle_directory(data, cycle)
    frozen = verify_forecasts(data, plan, cycle)
    records, manifest, hashes = verify_stage(data, "qualification", plan, cycle)
    if manifest["forecast_sha256"] != sha(base/"forecasts.json"):
        raise ValueError("qualification used a different frozen forecast")
    if frozen["created_utc"] > manifest["started_utc"]:
        raise ValueError("qualification began before the forecast was frozen")
    return {"created_utc": utc(), "cycle": cycle, **qualification_result(records, frozen),
            "context": plan["forecast_context"], "rule": plan["qualification_rule"],
            "plan_sha256": sha(HERE/"plan.json"), "code_sha256": source_hashes(),
            "protocol_sha256": protocol_hash(), "forecast_sha256": sha(base/"forecasts.json"),
            "registration_sha256": sha(HERE/"registration.json"),
            "source_hashes": hashes, "manifest_sha256": sha(base/"qualification/run_manifest.json"),
            "status": "historical qualification; failed outcomes never trigger refitting or replacement"}


def verify_qualification(data, plan, cycle):
    base = cycle_directory(data, cycle)
    qualified = read_json(base/"qualification.json")
    expected = freeze_qualification(data, plan, cycle)
    for key, value in expected.items():
        if key not in ("created_utc", "status") and qualified.get(key) != value:
            raise ValueError("qualification mask or provenance differs: "+key)
    manifest = read_json(base/"qualification/run_manifest.json")
    if manifest["finished_utc"] > qualified["created_utc"]:
        raise ValueError("historical qualification was frozen before qualification completed")
    checked_mask(qualified["V_qualified"])
    return qualified


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=(*MEASURED_STAGES, "freeze", "freeze-qualification"))
    parser.add_argument("--cycle", type=int, choices=(1,2))
    parser.add_argument("--out", type=Path, default=HERE/"data")
    args = parser.parse_args(argv)
    if args.stage == "pilot":
        if args.cycle is not None:
            raise SystemExit("pilot is shared and has no --cycle")
        cycle = 0
    else:
        if args.cycle is None:
            raise SystemExit("a measured or frozen cycle stage requires --cycle 1 or 2")
        cycle = args.cycle
    plan = read_json(HERE/"plan.json")
    registration = check_sources(plan)
    base = cycle_directory(args.out, cycle)
    if args.stage in ("freeze", "freeze-qualification"):
        name = "forecasts.json" if args.stage == "freeze" else "qualification.json"
        target = base/name
        if target.exists():
            raise SystemExit(name+" already exists; no refitting or overwrite")
        value = (freeze_forecasts(args.out, plan, cycle) if args.stage == "freeze"
                 else freeze_qualification(args.out, plan, cycle))
        write_json(target, value)
        print(json.dumps({"path": str(target), "sha256": sha(target),
                          "V_qualified": value.get("V_qualified")}, ensure_ascii=False), flush=True)
        return
    forecasts = verify_forecasts(args.out, plan, cycle) if args.stage in ("qualification", "evaluation") else None
    qualified = verify_qualification(args.out, plan, cycle) if args.stage == "evaluation" else None
    stage_dir = base/args.stage
    if stage_dir.exists():
        raise SystemExit("stage directory exists; no overwrite or selective restart")
    specs = schedule(args.stage, plan, cycle)
    manifest = {"stage": args.stage, "cycle": cycle, "started_utc": utc(),
                "plan_sha256": sha(HERE/"plan.json"), "source_sha256": source_hashes(),
                "protocol_sha256": protocol_hash(), "registration_sha256": sha(HERE/"registration.json"),
                "registration_commit": registration["commit"], "seed": stage_seed(args.stage, plan, cycle),
                "forecast_sha256": sha(base/"forecasts.json") if forecasts else None,
                "qualification_sha256": sha(base/"qualification.json") if qualified else None,
                "python": platform.python_version(), "platform": platform.platform(), "schedule": specs}
    if qualified and qualified["created_utc"] > manifest["started_utc"]:
        raise ValueError("evaluation precedes the qualification freeze")
    write_json(stage_dir/"run_manifest.json", manifest)
    histories = ({history_key(spec): checked_mask(qualified["V_qualified"]) for spec in specs}
                 if qualified else {})
    previous = {key: None for key in histories}
    service = ServiceProcess()
    try:
        service.start()
        for index, spec in enumerate(specs):
            key = history_key(spec) if qualified else None
            before = histories[key] if qualified else empty_mask()
            row = episode(service, spec, plan, forecasts, current=before,
                          qualified_context=plan["forecast_context"])
            row["qualification_sha256"] = manifest["qualification_sha256"]
            row["forecast_sha256"] = manifest["forecast_sha256"]
            row["registration_sha256"] = manifest["registration_sha256"]
            row["history_key"] = key
            prior = previous[key] if qualified else None
            row["previous_own_episode_id"] = prior["id"] if prior else None
            row["previous_mask_update_ns"] = prior["mask_update_ns"] if prior else None
            if qualified:
                histories[key] = checked_mask(row["V_after"])
                previous[key] = {"id": row["id"], "mask_update_ns": row["mask_update_ns"]}
            with gzip.open(stage_dir/f"episode-{index:03d}.json.gz", "wt", encoding="utf8") as handle:
                json.dump(row, handle, ensure_ascii=False, allow_nan=False)
            print(json.dumps({"stage": args.stage, "cycle": cycle, "completed": index+1,
                              "total": len(specs), "id": row["id"], "history": key,
                              "step": spec.get("trajectory_step"), "policy": spec["policy"],
                              "action": row["action"], "e": row["spent_errors"], "X": row["X"],
                              "delay_s": row["disturbance"]["applied_delay_s"],
                              "context_match": row["context_match"], "V_after": row["V_after"],
                              "reason": row["decision"]["reason"],
                              "mask_update_reason": row["mask_update_reason"]}, ensure_ascii=False), flush=True)
    finally:
        service.stop()
    if (manifest["source_sha256"] != source_hashes()
            or manifest["plan_sha256"] != sha(HERE/"plan.json")
            or manifest["protocol_sha256"] != protocol_hash()
            or manifest["registration_sha256"] != sha(HERE/"registration.json")):
        raise ValueError("source/plan/protocol/registration changed during a measured stage")
    if forecasts and manifest["forecast_sha256"] != sha(base/"forecasts.json"):
        raise ValueError("frozen forecast changed during a measured stage")
    if qualified and manifest["qualification_sha256"] != sha(base/"qualification.json"):
        raise ValueError("qualified starting mask changed during evaluation")
    manifest["finished_utc"] = utc()
    manifest["completed_episodes"] = len(specs)
    if qualified:
        manifest["final_historical_masks"] = histories
    write_json(stage_dir/"run_manifest.json", manifest)


if __name__ == "__main__":
    main()
