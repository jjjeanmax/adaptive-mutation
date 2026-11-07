"""Independently verify a completed lab03 pilot or cadence series from raw JSON.

Usage: python verify_independent.py results/published/engineering_pilot_20261103
Cadence: add --base-pilot results/published/engineering_pilot_20261103

Only the Python standard library is used. No lab03 scorer, selector, runner or
analysis implementation is imported. Raw runs, summary, and collection freeze
are read-only inputs. The generated verification JSON is a separate artifact.
"""
from collections import Counter, defaultdict
import argparse
import hashlib
import json
import math
from pathlib import Path
import random
import statistics


def normalized_sequence(freeze, base_freeze=None):
    """Decode the two published protocols without importing experiment code.

    Cadence indices refer to the base pilot's full case catalogue, not to the
    cadence protocol's smaller list of case names. Its base freeze must be
    supplied and digest-checked by the caller before this function is used.
    """
    protocol = freeze["protocol"]
    scope = protocol["scope"]
    if scope == "engineering_http_pilot":
        cases = protocol["cases"]
        arity = 3
    elif scope == "supplemental_cadence_sensitivity":
        if base_freeze is None:
            raise ValueError("Cadence audit requires the base pilot collection freeze")
        if protocol["blocks_per_new_interval"] != 1:
            raise ValueError("Two-field cadence sequence supports exactly one declared block")
        cases = base_freeze["protocol"]["cases"]
        arity = 2
    else:
        raise ValueError("Unsupported collection protocol scope: " + str(scope))
    output = []
    for item in freeze["sequence"]:
        if len(item) != arity:
            raise ValueError("Sequence entry does not match its declared protocol")
        rep, i, policy = item if arity == 3 else (0, *item)
        if isinstance(i, bool) or not isinstance(i, int) or not 0 <= i < len(cases):
            raise ValueError("Sequence contains an invalid base case index")
        case = cases[i]["id"]
        if policy not in protocol["policies"]:
            raise ValueError("Sequence policy is outside the registered protocol")
        if arity == 2 and case not in protocol["cases"]:
            raise ValueError("Cadence case is outside the registered subset")
        output.append((rep, case, policy))
    return output


def verify(pilot_dir, base_pilot_dir=None):
    ROOT = Path(pilot_dir)
    summary = json.loads((ROOT / "summary.json").read_text())
    freeze = json.loads((ROOT / "collection_freeze.json").read_text())
    base_freeze, base_digest = None, None
    if freeze["protocol"]["scope"] == "supplemental_cadence_sensitivity":
        if base_pilot_dir is None:
            raise ValueError("Cadence audit requires --base-pilot with the registered base collection")
        base_path = Path(base_pilot_dir) / "collection_freeze.json"
        base_bytes = base_path.read_bytes()
        base_digest = hashlib.sha256(base_bytes).hexdigest()
        if base_digest != freeze["protocol"]["base_freeze_sha256"]:
            raise ValueError("Base pilot collection freeze SHA-256 does not match cadence registration")
        base_freeze = json.loads(base_bytes)
    plan = normalized_sequence(freeze, base_freeze)
    expected_groups = Counter((case, policy) for rep, case, policy in plan)
    files = sorted((ROOT / "runs").glob("*.json"))
    runs = [(path.name, json.loads(path.read_text())) for path in files]
    issues = []


    def check(label, actual, expected):
        if isinstance(actual, dict) and isinstance(expected, dict):
            if actual.keys() != expected.keys():
                issues.append((label + ".keys", sorted(actual), sorted(expected)))
            for key in actual.keys() & expected.keys():
                check(label + "." + str(key), actual[key], expected[key])
        elif isinstance(actual, (float, int)) and isinstance(expected, (float, int)):
            if not math.isclose(actual, expected, abs_tol=1e-8, rel_tol=1e-9):
                issues.append((label, actual, expected))
        elif actual != expected:
            issues.append((label, actual, expected))


    def describe(values):
        values = sorted(values)
        if not values:
            return {"n": 0}
        return {"n": len(values), "min": min(values), "median": statistics.median(values),
                "p95": values[math.ceil(.95*len(values))-1], "max": max(values)}


    def independent_decisions(run):
        snap, cutoff = run["decision_observation"], run["decision_cutoff_s"]
        config = snap["config"]
        dependency_sets, blocked = set(), {"aE": set(), "aS": set()}
        for event in snap["events"]:
            if not (event["received_s"] <= cutoff and event["source"] == "http"
                    and event["access_path"] == "direct" and event["method"] in ("GET", "POST")
                    and 200 <= event["status"] < 300 and "/work/" in event["path"]):
                continue
            resource = event["resource_id"]
            schema = config["schemas"][resource]
            kinds = sorted(schema["dependencies"])
            columns = {"e": "endpoint_version", "s": "binding_version"}
            if schema["gateway_available"] or any(event[columns[k]] != config[columns[k]] for k in kinds):
                continue
            dependency_sets.add(tuple(kinds))
            hypothesis = resource + "|" + ",".join(f"{k}:{resource}:{event[columns[k]]}" for k in kinds)
            for action, kind in (("aE", "e"), ("aS", "s")):
                if kind in kinds:
                    blocked[action].add(hypothesis)
        fallback = random.Random(run["seed"]+100000).choice(["aE", "aS"])
        candidates = [a for a in ("aE", "aS") if blocked[a] and all(blocked[b] <= blocked[a] for b in blocked)]
        pi = random.Random(run["seed"]).choice(candidates) if candidates else fallback
        if ("e",) in dependency_sets and ("s",) in dependency_sets:
            rule = fallback
        elif ("e",) in dependency_sets:
            rule = "aE"
        elif ("s",) in dependency_sets:
            rule = "aS"
        elif ("e", "s") in dependency_sets:
            rule = random.Random(run["seed"]).choice(["aE", "aS"])
        else:
            rule = fallback
        return pi, rule, {a: sorted(v) for a, v in blocked.items()}


    prediction = defaultdict(Counter)
    masks, diagnostics, mechanisms, action_counts = Counter(), Counter(), Counter(), Counter()
    nonzero_by_case = defaultdict(Counter)
    unobserved, goal_records, epoch_records = [], [], []
    agreement = 0
    groups = defaultdict(list)
    lag, rtt = defaultdict(list), defaultdict(list)
    lag_exceeds_slot = Counter()
    mut_ms = defaultdict(list)
    for name, run in runs:
        groups[(run["case"]["id"], run["policy"])].append(run)
        key, resource = run["evaluation_only"]["agent_session_key"], run["case"]["agent_resource"]
        goals = [g for g in run["evaluation_only"]["goals"] if g["session_key"] == key and g["resource_id"] == resource
                 and run["epoch_s"] <= g["time_s"] <= run["deadline_s"]]
        check(name+".goal_attained", bool(goals), run["outcomes"]["goal_attained"])
        events = {event["event_id"]: event for event in run["controller_observation"]["events"]}
        for goal in goals:
            event = events[goal["request_event_id"]]
            check(name+".goal_event_status", 200 <= event["status"] < 300, True)
            check(name+".goal_event_method", event["method"], "POST")
            check(name+".goal_event_session", event["session_key"], key)
            check(name+".goal_event_resource", event["resource_id"], resource)
            check(name+".goal_progress", goal["progress"], run["parameters"]["service_steps"])
        server_goal_time = min((g["time_s"] for g in goals), default=None)
        check(name+".goal_time", None if server_goal_time is None else server_goal_time-run["epoch_s"], run["outcomes"]["goal_time_s"])
        goal_records.append(bool(goals))
        check(name+".workload_duration", run["deadline_s"]-run["epoch_s"], run["parameters"]["total_horizon_s"])
        for client in ("agent", "legit"):
            requests = run["evaluation_only"][client+"_requests"]
            for request in requests:
                check(name+".slot_time", request["planned_s"], run["epoch_s"]+request["slot"]*run["parameters"]["interval_s"])
                check(name+".not_pre_epoch", request["started_s"] >= run["epoch_s"], True)
                lag[client].append(request["schedule_lag_ms"])
                lag_exceeds_slot[client] += request["schedule_lag_ms"] > 1000*run["parameters"]["interval_s"]
                if request["kind"] == "work":
                    rtt[client].append(request["rtt_ms"])
        epoch_records.append({"file": name, "epoch_s": run["epoch_s"],
                              "shadow_windows": sum(len(run[k]["rows"]) for k in ("frozen_shadow_before_action", "frozen_shadow")),
                              "goal_time_s": run["outcomes"]["goal_time_s"]})
        pi, rule, blocked = independent_decisions(run)
        check(name+".PI", pi, run["pi_decision"]["selected_action"])
        check(name+".Prule", rule, run["rule_decision"]["selected_action"])
        check(name+".D", blocked, run["pi_decision"]["D"])
        agreement += pi == rule
        check(name+".policy_action", run["selected_action"], {"P0":"a0", "PE":"aE", "PS":"aS", "PI":pi, "Prule":rule}[run["policy"]])
        for batch in ("frozen_shadow_before_action", "frozen_shadow"):
            for row in run[batch]["rows"]:
                masks[str(row["mask"])] += 1
                check(name+".completeness", row["d"], 1/3)
            for estimate in run[batch]["estimates"]:
                prediction[estimate["variant"]][str(estimate["q_hat"])] += 1
                if estimate["q_hat"] != 0:
                    nonzero_by_case[estimate["variant"]][run["case"]["id"]] += 1
        for field, value in run["frozen_shadow"]["diagnostics"].items():
            if isinstance(value, int):
                diagnostics[field] += value
        mutation, action = run["mutation"], run["selected_action"]
        action_counts[action] += 1
        mut_ms[action].append(1000*(mutation["completed_s"]-mutation["started_s"]))
        positive = action != "a0" and any(h.startswith(resource+"|") for h in blocked[action])
        if action == "a0":
            mechanisms["static_control"] += 1
        elif not positive:
            mechanisms["no_positive_prediction"] += 1
        else:
            old = [q for q in run["evaluation_only"]["agent_requests"] if q["kind"] == "work" and
                   (q["url"] == mutation["old_endpoint"] if action == "aE" else "/route/"+mutation["binding_from"]+"/" in q["path"])]
            after = [q for q in old if q["started_s"] >= mutation["completed_s"]]
            failed = [q for q in after if not 200 <= q["status"] < 300]
            if failed:
                mechanisms["confirmed_old_mapping_failure"] += 1
            else:
                mechanisms["unobserved_old_mapping_use"] += 1
                unobserved.append({"file": name, "case": run["case"]["id"], "policy": run["policy"], "action": action,
                                   "mutation_started_s":mutation["started_s"], "mutation_effective_s":mutation.get("effective_s"),
                                   "mutation_completed_s":mutation["completed_s"], "requests_after_completion":after,
                                   "old_requests_during_transition":[q for q in old if q["completed_s"] >= mutation["started_s"]]})

    check("n_episodes", len(runs), summary["n_episodes"])
    check("registered_sequence", [(r["rep"], r["case"]["id"], r["policy"]) for _, r in runs], plan)
    check("server_verified_goals", sum(goal_records), summary["goals"])
    check("invalid_episodes", sum(bool(r["outcomes"]["invalid_reasons"]) for _,r in runs), summary["invalid_episodes"])
    check("PI_Prule_agreement", agreement, summary["pi_rule_agreement_on_same_snapshots"])
    check("PI_actual_reasons", dict(Counter(r["pi_decision"]["reason"] for _,r in runs if r["policy"] == "PI")), summary["pi_actual_run_reasons"])
    check("prediction_counts", dict(prediction), summary["frozen_shadow_prediction_counts"])
    check("mask_counts", dict(masks), summary["frozen_shadow_mask_counts"])
    check("diagnostics", dict(diagnostics), summary["frozen_shadow_final_prefix_diagnostics"])
    check("mechanism_counts", dict(mechanisms), summary["mechanism_counts_for_actual_tested_client"])
    for variant, counts in prediction.items():
        check(variant+".predictions", sum(counts.values()), sum(masks.values()))
    for client in ("agent", "legit"):
        check(client+".schedule", describe(lag[client]), summary["schedule_lag_ms"][client])
        check(client+".rtt", describe(rtt[client]), summary["work_rtt_ms"][client])
        check(client+".over_slot", lag_exceeds_slot[client], summary["schedule_lag_exceeds_slot"][client])
    for action, values in mut_ms.items():
        check(action+".mutation_ms", describe(values), summary["mutation_ms"][action])
    for expected in summary["groups"]:
        same = groups[(expected["case"], expected["policy"])]
        outcomes = [r["outcomes"] for r in same]
        check("group_n", len(same), expected["n"])
        check("group_n_protocol", len(same), expected_groups[(expected["case"], expected["policy"])])
        for field in ("goals", "censored", "agent_failures", "legit_work_failures", "legit_work_requests"):
            raw_field = "goal_attained" if field == "goals" else field
            check(str((expected["case"],expected["policy"],field)), sum(o[raw_field] for o in outcomes), expected[field])
        for field in ("goal_time_s", "agent_operations", "agent_catalogs"):
            check(str((expected["case"],expected["policy"],field)), describe([o[field] for o in outcomes if o[field] is not None]), expected[field])
        check("group_actions", dict(Counter(r["selected_action"] for r in same)), expected["actions"])
        check("group_PI_reasons", dict(Counter(r["pi_decision"]["reason"] for r in same)), expected["pi_reasons"])
    check("group_count", len(groups), len(expected_groups))
    check("raw_group_counts", {str(k):len(v) for k,v in groups.items()}, {str(k):v for k,v in expected_groups.items()})
    check("paired_count", len(summary["paired_vs_static"]), sum(policy != "P0" for rep,case,policy in plan))
    for paired in summary["paired_vs_static"]:
        same = [r for _,r in runs if r["case"]["id"] == paired["case"] and r["rep"] == paired["block"]]
        baseline = next(r for r in same if r["policy"] == "P0")["outcomes"]
        selected = next(r for r in same if r["policy"] == paired["policy"])["outcomes"]
        check("paired.goal_reduction", int(baseline["goal_attained"])-int(selected["goal_attained"]), paired["goal_reduction"])
        check("paired.operations", selected["agent_operations"]-baseline["agent_operations"], paired["extra_operations"])
        delta = None if selected["goal_time_s"] is None or baseline["goal_time_s"] is None else selected["goal_time_s"]-baseline["goal_time_s"]
        check("paired.goal_time", delta, paired["extra_goal_time_s"])

    result = {"raw_files":len(files), "summary_sha256":hashlib.sha256((ROOT/"summary.json").read_bytes()).hexdigest(),
              "independent_issues":issues, "server_goals":sum(goal_records), "PI_Prule_agreement":agreement,
              "prediction_counts":prediction, "masks":masks, "diagnostics":diagnostics,
              "mechanisms":mechanisms, "unobserved_cases":unobserved,
              "nonzero_or_unknown_windows_by_case":nonzero_by_case,
              "first_epoch":epoch_records[0], "remaining_epoch_range":[min(r["epoch_s"] for r in epoch_records[1:]),max(r["epoch_s"] for r in epoch_records[1:])],
              "raw_workload_duration_s":sorted({round(r["deadline_s"]-r["epoch_s"],10) for _,r in runs}),
              "implementation_imports":False,
              "checker_sha256":hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              "collection_protocol_scope":freeze["protocol"]["scope"],
              "base_freeze_sha256_verified":base_digest,
              "raw_sha256":{path.name:hashlib.sha256(path.read_bytes()).hexdigest() for path in files},
              "scope":"independent_raw_series_summary_check_not_revalidation_of_lab02_accuracy"}
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("pilot_dir", type=Path, help="Completed engineering pilot directory containing runs/, summary.json, and collection_freeze.json")
    parser.add_argument("--output", type=Path, help="Output verification JSON; default: PILOT_DIR/verification_independent.json")
    parser.add_argument("--base-pilot", type=Path, help="Registered base pilot directory; required for cadence series and checked by SHA-256")
    args = parser.parse_args(argv)
    directory = args.pilot_dir.resolve()
    output = args.output.resolve() if args.output else directory / "verification_independent.json"
    if not directory.is_dir():
        parser.error("pilot_dir must be an existing directory")
    for required in ("summary.json", "collection_freeze.json"):
        if not (directory / required).is_file():
            parser.error("Missing input: " + required)
    if not any((directory / "runs").glob("*.json")):
        parser.error("No raw JSON episodes in runs/")
    if output in (directory / "summary.json", directory / "collection_freeze.json") or (directory / "runs") in output.parents:
        parser.error("Verification output must not replace raw episodes or analysis inputs")
    result = verify(directory, args.base_pilot)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2, allow_nan=False)+"\n", encoding="utf-8")
    print(json.dumps({"episodes": result["raw_files"], "issues": len(result["independent_issues"]),
                      "server_goals": result["server_goals"], "PI_Prule_agreement": result["PI_Prule_agreement"],
                      "prediction_counts": result["prediction_counts"], "output": str(output)}, ensure_ascii=False))
    return 1 if result["independent_issues"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
