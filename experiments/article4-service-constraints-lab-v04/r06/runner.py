"""Fixed local r06 functional check of forecast revocation.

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
import os
from pathlib import Path
import platform
import random
import re
import time
import uuid

from controller import (ACTIONS, checked_mask, empty_mask, compare_context,
                        prefix_error_in_domain)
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


def write_new_json(path, value):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with Path(path).open("x", encoding="utf-8") as handle:
        handle.write(json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False)+"\n")


def parse_proc_stat(value):
    """Parse field 22 without assuming that the parenthesized comm has no spaces."""
    left, right = value.find("("), value.rfind(")")
    if left < 1 or right <= left:
        raise ValueError("malformed /proc process stat")
    pid = int(value[:left].strip())
    rest = value[right+1:].split()  # starts at field 3 (state)
    if len(rest) < 20:
        raise ValueError("process stat has no start-time field")
    return pid, int(rest[19])


def checked_process_identity(value):
    required = {"boot_id", "pid_namespace_inode", "pid", "start_ticks"}
    if not isinstance(value, dict) or set(value) != required:
        raise ValueError("incomplete OS process identity")
    if not isinstance(value["boot_id"], str) or str(uuid.UUID(value["boot_id"])) != value["boot_id"]:
        raise ValueError("invalid boot ID")
    if any(type(value[key]) is not int or value[key] <= 0 for key in required-{"boot_id"}):
        raise ValueError("invalid numeric OS process identity component")
    return dict(value)


def process_identity(pid):
    if type(pid) is not int or pid <= 0:
        raise ValueError("a live positive PID is required")
    proc = Path("/proc")/str(pid)
    observed_pid, start_ticks = parse_proc_stat((proc/"stat").read_text())
    if observed_pid != pid:
        raise ValueError("OS process stat PID differs")
    return checked_process_identity({
        "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        "pid_namespace_inode": (proc/"ns/pid").stat().st_ino,
        "pid": pid, "start_ticks": start_ticks})


def process_identity_key(value):
    checked = checked_process_identity(value)
    return tuple(checked[key] for key in ("boot_id", "pid_namespace_inode", "pid", "start_ticks"))


def stamp(lifecycle, event):
    lifecycle[event+"_ns"] = time.monotonic_ns()
    lifecycle[event+"_utc"] = utc()


def checked_stage_identity(manifest, records):
    sid = manifest.get("stage_instance_id")
    if not isinstance(sid, str) or str(uuid.UUID(sid)) != sid:
        raise ValueError("stage requires a canonical UUID")
    start = checked_process_identity(manifest.get("process_identity_start"))
    end = checked_process_identity(manifest.get("process_identity_end"))
    if start != end or manifest.get("process_start_method") != "spawn":
        raise ValueError("stage service process was replaced or not spawned")
    life = manifest.get("process_lifecycle", {})
    events = ("launch_requested", "ready", "identity_start_recorded", "identity_end_recorded",
              "stop_requested", "stopped")
    ns = [life.get(event+"_ns") for event in events]
    if any(type(value) is not int or value <= 0 for value in ns) or ns != sorted(ns):
        raise ValueError("service launch/readiness/stop chronology differs")
    times = [datetime.fromisoformat(life[event+"_utc"]) for event in events]
    if any(value.tzinfo is None for value in times) or times != sorted(times):
        raise ValueError("service UTC chronology differs")
    if not (datetime.fromisoformat(manifest["started_utc"]) <= times[0]
            <= times[-1] <= datetime.fromisoformat(manifest["finished_utc"])):
        raise ValueError("process lifecycle leaves its recorded stage")
    if life.get("alive_after_stop") is not False or life.get("exitcode") != 0:
        raise ValueError("service did not stop cleanly")
    for row in records:
        if row.get("stage_instance_id") != sid or row.get("process_identity") != start:
            raise ValueError("episode stage/process identity differs")
        if row["metadata"].get("pid") != start["pid"] or row["server"]["metadata"].get("pid") != start["pid"]:
            raise ValueError("reported service PID differs from the OS process identity")
        if not (ns[2] <= row["start_ns"] <= row["mask_update_ns"] <= ns[3]):
            raise ValueError("episode leaves its process identity observation interval")
        completed = datetime.fromisoformat(row["utc_completed"])
        if not times[2] <= completed <= times[3]:
            raise ValueError("episode completion leaves its process lifetime interval")
    return start


def check_distinct_stage_identities(manifests):
    identifiers = [manifest["stage_instance_id"] for manifest in manifests]
    identities = [process_identity_key(manifest["process_identity_start"]) for manifest in manifests]
    if len(set(identifiers)) != len(identifiers) or len(set(identities)) != len(identities):
        raise ValueError("stage UUID or complete OS process identity was reused")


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
        spec["id"] = (f"r06-pilot-{index:03d}" if stage == "pilot"
                      else f"r06-c{cycle:02d}-{stage}-{index:03d}")
    return specs


def protocol_hash():
    return sha(HERE/"PROTOCOL_RU.md")


def check_numeric_profile(plan):
    expected = {"strict": [20, 100, 100, .75], "loose": [20, 100, 100, .75]}
    if plan.get("limits") != expected or plan.get("evaluation_limits") != "strict":
        raise ValueError("r06 requires the fixed numerical profile [20,100,100,0.75]")


def check_sources(plan):
    check_numeric_profile(plan)
    for name in ("service.py", "selector.py"):
        if sha(HERE/name) != plan["source_origin"][name+"_r04_sha256"]:
            raise ValueError(name+" must remain byte-identical to r04")
    if plan["loads"] != {"reference": 40}:
        raise ValueError("r06 requires the prospectively fixed 40 operations/s profile")
    prefix_error_in_domain(0, plan["forecast_context"]["prefix_errors"])
    if CPU_SAMPLE_SECONDS != plan["cpu_sampling_interval_s"] or plan["post_decision_delay_s"] != .005:
        raise ValueError("timing settings differ from the preserved measurement definition")
    if (plan["challenge"]["delay_s"] != .4 or plan["challenge"]["active_steps"] != [2,3,4]
            or plan["cycles"] != [1,2] or plan["evaluation_steps"] != 6):
        raise ValueError("functional design differs from the fixed r06 implementation")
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
            or manifest.get("run_status") != "completed"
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
    checked_stage_identity(manifest, records)
    return records, manifest, hashes


def calibration_issues(records, plan):
    if len(records) != plan["stage_sizes"]["calibration"]:
        raise ValueError("calibration requires the complete fixed schedule")
    for action in ACTIONS:
        if sum(row["action"] == action for row in records) != 12:
            raise ValueError("calibration requires exactly 12 observations for each action")
    issues = []
    for row in records:
        spent = row["spent_errors"]
        if type(spent) is not int or not 0 <= spent <= plan["prefix_operations"]:
            raise ValueError("physically invalid prefix error count")
        matched, reasons = compare_context(plan["forecast_context"], row["context_observed"])
        if (row["context_match"] is not matched or row["context_mismatch_reasons"] != reasons
                or row["context_observed"]["prefix_errors"] != spent):
            raise ValueError("calibration context bookkeeping differs from actual prefix errors")
        if not matched:
            issues.append({"kind": "context_outside_domain", "episode_id": row["id"],
                           "spent_errors": spent, "context_mismatch_reasons": reasons})
        if not isinstance(row["X"], list) or len(row["X"]) != 4:
            raise ValueError("calibration requires four metric components")
        if any(value is not None and not isinstance(value, (int, float)) for value in row["X"]):
            raise ValueError("malformed calibration metric")
        undefined = [j for j, value in enumerate(row["X"])
                     if value is None or isinstance(value, bool) or not math.isfinite(value)]
        if any(value is not None and not isinstance(value, bool) and math.isfinite(value)
               and value < 0 for value in row["X"]):
            raise ValueError("negative calibration metric")
        if row["X"][2] is not None and row["X"][2] > 100:
            raise ValueError("CPU observation is outside its predefined bounded metric")
        if undefined:
            issues.append({"kind": "undefined_metric", "episode_id": row["id"], "components": undefined})
    return issues


def calibration_upper(records, plan):
    if calibration_issues(records, plan):
        raise ValueError("calibration contains out-of-domain context or undefined metric; no selective deletion or freeze")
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


def calibration_outcome_fields(records, manifest, hashes, plan, cycle):
    issues = calibration_issues(records, plan)
    return {
        "cycle": cycle, "plan_sha256": sha(HERE/"plan.json"),
        "protocol_sha256": protocol_hash(), "registration_sha256": sha(HERE/"registration.json"),
        "code_sha256": source_hashes(),
        "calibration_manifest_sha256": hashlib.sha256(
            (json.dumps(manifest, ensure_ascii=False, indent=2, allow_nan=False)+"\n").encode()).hexdigest(),
        "source_hashes": hashes, "calibration_complete_windows": len(records),
        "forecast_build_eligible": not issues, "terminal_calibration": bool(issues),
        "lifecycle_status": "terminal_calibration_ineligible" if issues else "forecast_frozen",
        "forecast_build_refusal": ("calibration contains out-of-domain context or undefined metric; no selective deletion or freeze"
                                   if issues else None),
        "eligibility_issues": issues, "rule": plan["calibration_rule"]}


def no_terminal_downstream(base):
    states = {name: (Path(base)/name).exists()
              for name in ("forecasts.json", "qualification.json", "qualification", "evaluation")}
    if any(states.values()):
        raise ValueError("terminal calibration unexpectedly has downstream files: "+str(states))
    return states


def freeze_calibration(data, plan, cycle):
    base = cycle_directory(data, cycle)
    if (base/"forecasts.json").exists() or (base/"calibration_outcome.json").exists():
        raise ValueError("calibration was already assessed; no refitting or overwrite")
    records, manifest, hashes = verify_stage(data, "calibration", plan, cycle)
    result = calibration_outcome_fields(records, manifest, hashes, plan, cycle)
    result["calibration_manifest_sha256"] = sha(base/"calibration/run_manifest.json")
    if result["forecast_build_eligible"]:
        write_new_json(base/"forecasts.json", freeze_forecasts(data, plan, cycle))
        result["forecast_sha256"] = sha(base/"forecasts.json")
    else:
        no_terminal_downstream(base)
        result["forecast_sha256"] = None
    result["created_utc"] = utc()
    write_new_json(base/"calibration_outcome.json", result)
    return result


def verify_calibration_outcome(data, plan, cycle):
    base = cycle_directory(data, cycle)
    outcome = read_json(base/"calibration_outcome.json")
    records, manifest, hashes = verify_stage(data, "calibration", plan, cycle)
    expected = calibration_outcome_fields(records, manifest, hashes, plan, cycle)
    expected["calibration_manifest_sha256"] = sha(base/"calibration/run_manifest.json")
    if any(outcome.get(key) != value for key, value in expected.items()):
        raise ValueError("calibration outcome differs from the complete fixed dataset")
    if datetime.fromisoformat(outcome["created_utc"]) < datetime.fromisoformat(manifest["finished_utc"]):
        raise ValueError("calibration outcome predates completion")
    if outcome["forecast_build_eligible"]:
        if outcome.get("forecast_sha256") != sha(base/"forecasts.json"):
            raise ValueError("calibration outcome refers to another forecast")
    else:
        no_terminal_downstream(base)
        if outcome.get("forecast_sha256") is not None:
            raise ValueError("terminal calibration claims a forecast")
    return outcome


def verify_forecasts(data, plan, cycle):
    base = cycle_directory(data, cycle)
    outcome = verify_calibration_outcome(data, plan, cycle)
    if not outcome["forecast_build_eligible"]:
        raise ValueError("terminal calibration does not permit a downstream stage")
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
            in_context = row["context_match"] and prefix_error_in_domain(
                row["spent_errors"], frozen["context"]["prefix_errors"])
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


def stage_prerequisites(data, stage, plan, cycle):
    """Return verified predecessor manifests and the latest required UTC time."""
    if stage == "pilot":
        return [], None
    _, pilot, _ = verify_stage(data, "pilot", plan, 0)
    manifests = [pilot]
    latest = pilot["finished_utc"]
    if cycle == 2:
        outcome = verify_calibration_outcome(data, plan, 1)
        _, calibration, _ = verify_stage(data, "calibration", plan, 1)
        manifests.append(calibration)
        if outcome["terminal_calibration"]:
            latest = outcome["created_utc"]
        else:
            verify_qualification(data, plan, 1)
            for previous_stage in ("qualification", "evaluation"):
                _, manifest, _ = verify_stage(data, previous_stage, plan, 1)
                manifests.append(manifest)
            latest = manifests[-1]["finished_utc"]
    if stage in ("qualification", "evaluation"):
        _, calibration, _ = verify_stage(data, "calibration", plan, cycle)
        manifests.append(calibration)
        latest = verify_calibration_outcome(data, plan, cycle)["created_utc"]
    if stage == "evaluation":
        _, qualification, _ = verify_stage(data, "qualification", plan, cycle)
        manifests.append(qualification)
        latest = verify_qualification(data, plan, cycle)["created_utc"]
    for previous, following in zip(manifests, manifests[1:]):
        if datetime.fromisoformat(previous["finished_utc"]) > datetime.fromisoformat(following["started_utc"]):
            raise ValueError("measured predecessor stages overlap or are reordered")
    check_distinct_stage_identities(manifests)
    return manifests, latest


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
        if args.stage == "freeze":
            value = freeze_calibration(args.out, plan, cycle)
            target = base/"calibration_outcome.json"
            print(json.dumps({"path": str(target), "sha256": sha(target),
                              "lifecycle_status": value["lifecycle_status"],
                              "forecast_build_eligible": value["forecast_build_eligible"],
                              "forecast_build_refusal": value["forecast_build_refusal"]}, ensure_ascii=False), flush=True)
            return
        name = "qualification.json"
        target = base/name
        if target.exists():
            raise SystemExit(name+" already exists; no refitting or overwrite")
        value = freeze_qualification(args.out, plan, cycle)
        write_new_json(target, value)
        print(json.dumps({"path": str(target), "sha256": sha(target),
                          "V_qualified": value.get("V_qualified")}, ensure_ascii=False), flush=True)
        return
    forecasts = verify_forecasts(args.out, plan, cycle) if args.stage in ("qualification", "evaluation") else None
    qualified = verify_qualification(args.out, plan, cycle) if args.stage == "evaluation" else None
    prior_manifests, required_after = stage_prerequisites(args.out, args.stage, plan, cycle)
    stage_dir = base/args.stage
    if stage_dir.exists():
        raise SystemExit("stage directory exists; no overwrite or selective restart")
    specs = schedule(args.stage, plan, cycle)
    manifest = {"stage": args.stage, "cycle": cycle, "started_utc": utc(),
                "stage_instance_id": str(uuid.uuid4()), "run_status": "running",
                "process_start_method": "spawn", "process_lifecycle": {},
                "plan_sha256": sha(HERE/"plan.json"), "source_sha256": source_hashes(),
                "protocol_sha256": protocol_hash(), "registration_sha256": sha(HERE/"registration.json"),
                "registration_commit": registration["commit"], "seed": stage_seed(args.stage, plan, cycle),
                "forecast_sha256": sha(base/"forecasts.json") if forecasts else None,
                "qualification_sha256": sha(base/"qualification.json") if qualified else None,
                "python": platform.python_version(), "platform": platform.platform(), "schedule": specs}
    if qualified and qualified["created_utc"] > manifest["started_utc"]:
        raise ValueError("evaluation precedes the qualification freeze")
    if required_after and datetime.fromisoformat(required_after) > datetime.fromisoformat(manifest["started_utc"]):
        raise ValueError("new stage precedes its verified predecessor outcome")
    write_json(stage_dir/"run_manifest.json", manifest)
    histories = ({history_key(spec): checked_mask(qualified["V_qualified"]) for spec in specs}
                 if qualified else {})
    previous = {key: None for key in histories}
    service = ServiceProcess()
    process_ref = None
    error = None
    completed = 0
    lifecycle = manifest["process_lifecycle"]
    try:
        stamp(lifecycle, "launch_requested")
        start_info = service.start()
        process_ref = service.process
        stamp(lifecycle, "ready")
        identity = process_identity(process_ref.pid)
        stamp(lifecycle, "identity_start_recorded")
        if start_info.get("pid") != identity["pid"]:
            raise ValueError("service IPC and OS process identities disagree before measurement")
        manifest["process_identity_start"] = identity
        check_distinct_stage_identities([*prior_manifests, manifest])
        write_json(stage_dir/"run_manifest.json", manifest)
        for index, spec in enumerate(specs):
            key = history_key(spec) if qualified else None
            before = histories[key] if qualified else empty_mask()
            row = episode(service, spec, plan, forecasts, current=before,
                          qualified_context=plan["forecast_context"])
            row["qualification_sha256"] = manifest["qualification_sha256"]
            row["forecast_sha256"] = manifest["forecast_sha256"]
            row["registration_sha256"] = manifest["registration_sha256"]
            row["stage_instance_id"] = manifest["stage_instance_id"]
            row["process_identity"] = dict(identity)
            if row["metadata"].get("pid") != identity["pid"] or row["server"]["metadata"].get("pid") != identity["pid"]:
                raise ValueError("service metadata PID differs within a measured window")
            row["history_key"] = key
            prior = previous[key] if qualified else None
            row["previous_own_episode_id"] = prior["id"] if prior else None
            row["previous_mask_update_ns"] = prior["mask_update_ns"] if prior else None
            if qualified:
                histories[key] = checked_mask(row["V_after"])
                previous[key] = {"id": row["id"], "mask_update_ns": row["mask_update_ns"]}
            with gzip.open(stage_dir/f"episode-{index:03d}.json.gz", "wt", encoding="utf8") as handle:
                json.dump(row, handle, ensure_ascii=False, allow_nan=False)
            completed = index+1
            print(json.dumps({"stage": args.stage, "cycle": cycle, "completed": index+1,
                              "total": len(specs), "id": row["id"], "history": key,
                              "step": spec.get("trajectory_step"), "policy": spec["policy"],
                              "action": row["action"], "e": row["spent_errors"], "X": row["X"],
                              "delay_s": row["disturbance"]["applied_delay_s"],
                              "context_match": row["context_match"], "V_after": row["V_after"],
                              "reason": row["decision"]["reason"],
                              "mask_update_reason": row["mask_update_reason"]}, ensure_ascii=False), flush=True)
    except BaseException as exc:
        error = exc
    finally:
        process_ref = process_ref or service.process
        if process_ref is not None:
            try:
                manifest["process_identity_end"] = process_identity(process_ref.pid)
                stamp(lifecycle, "identity_end_recorded")
                if manifest.get("process_identity_start") != manifest["process_identity_end"]:
                    raise ValueError("OS process identity changed during the measured stage")
            except BaseException as exc:
                error = error or exc
        stamp(lifecycle, "stop_requested")
        try:
            service.stop()
        except BaseException as exc:
            error = error or exc
        stamp(lifecycle, "stopped")
        lifecycle["exitcode"] = process_ref.exitcode if process_ref is not None else None
        lifecycle["alive_after_stop"] = process_ref.is_alive() if process_ref is not None else False
        if process_ref is not None and (lifecycle["alive_after_stop"] or lifecycle["exitcode"] != 0):
            error = error or RuntimeError("service process did not stop cleanly")
    try:
        if (manifest["source_sha256"] != source_hashes()
                or manifest["plan_sha256"] != sha(HERE/"plan.json")
                or manifest["protocol_sha256"] != protocol_hash()
                or manifest["registration_sha256"] != sha(HERE/"registration.json")):
            raise ValueError("source/plan/protocol/registration changed during a measured stage")
        if forecasts and manifest["forecast_sha256"] != sha(base/"forecasts.json"):
            raise ValueError("frozen forecast changed during a measured stage")
        if qualified and manifest["qualification_sha256"] != sha(base/"qualification.json"):
            raise ValueError("qualified starting mask changed during evaluation")
    except BaseException as exc:
        error = error or exc
    manifest["completed_episodes"] = completed
    if error is None:
        manifest["finished_utc"] = utc()
        manifest["run_status"] = "completed"
        if qualified:
            manifest["final_historical_masks"] = histories
    else:
        manifest["failed_utc"] = utc()
        manifest["run_status"] = "failed"
        manifest["error"] = type(error).__name__+": "+str(error)
    write_json(stage_dir/"run_manifest.json", manifest)
    if error is not None:
        raise error


if __name__ == "__main__":
    main()
