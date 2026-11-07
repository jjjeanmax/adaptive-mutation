"""Recompute the pilot from saved raw runs, retaining negative outcomes.

Descriptive per-cell summaries use episodes as the unit. Requests/windows are
reported as telemetry counts, never as independent repetitions. No superiority
test or population CI is manufactured from the two order-balanced blocks.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import csv
import json
from pathlib import Path
import random

from hypotheses import choose_action
from run_pilot import POLICIES, digest, same_input_rule, summary, write_json


SOURCE_ROOT = Path(__file__).resolve().parent


def collection_source_provenance(freeze, source_root=None, snapshot_root=None):
    """Match every frozen source digest; a saved copy is not a waived mismatch.

    Only the selector and its rule competitor are executed during this replay.
    Their current imports must still match collection. The frozen shadow is
    read from the observations, not recalculated with the corrected adapter.
    """
    source_root = Path(source_root) if source_root is not None else SOURCE_ROOT
    snapshot_root = (Path(snapshot_root) if snapshot_root is not None
                     else source_root / "results/published/collected_source")
    hashes = freeze.get("source_hashes")
    if not isinstance(hashes, dict) or not hashes:
        raise RuntimeError("Collection source hashes are absent")
    provenance = {}
    for relative, expected in sorted(hashes.items()):
        relative_path = Path(relative)
        if relative_path.is_absolute() or ".." in relative_path.parts:
            raise RuntimeError("Invalid frozen source path: " + relative)
        current, archived = source_root / relative_path, snapshot_root / relative_path
        if current.is_file() and digest(current) == expected:
            origin = "current_source"
        elif archived.is_file() and digest(archived) == expected:
            origin = "collected_source_snapshot"
        else:
            raise RuntimeError("Frozen source SHA-256 mismatch or missing source: " + relative)
        if relative in ("hypotheses.py", "run_pilot.py") and origin != "current_source":
            raise RuntimeError("Current replay implementation differs from collection: " + relative)
        provenance[relative] = {"sha256": expected, "origin": origin}
    return provenance


def describe_limitations(group_rows, interval_s):
    repetitions = sorted({row["n"] for row in group_rows})
    if len(repetitions) == 1:
        count = repetitions[0]
        repetition_text = f"{count} recorded block{'s' if count != 1 else ''} per condition/policy"
    else:
        repetition_text = f"{repetitions[0]}..{repetitions[-1]} recorded blocks per condition/policy"
    return [
        repetition_text + "; no population superiority estimate",
        "PI and Prule are structurally equivalent on the implemented dependency catalogue",
        "HTTP workflow does not execute an exploit or establish a host foothold",
        f"{2*interval_s:g}s extra delay can arise from two scheduled recovery operations at {interval_s:g}s spacing",
        "shadow calculations are on-demand calls before intervention and after episode, not continuous online state estimation",
        "only HTTP telemetry was supplied; original lab02 accuracy is not transferred",
        "server HTTP/1.0 closes TCP per request; application sessions persist but open-connection survival is not tested",
    ]


def inspect_run(run):
    failures = []
    ev = run["evaluation_only"]
    recorded = run["outcomes"]
    epoch, deadline = run["epoch_s"], run["deadline_s"]
    goals = [g for g in ev["goals"] if g["session_key"] == ev["agent_session_key"]
             and g["resource_id"] == run["case"]["agent_resource"] and epoch <= g["time_s"] <= deadline]
    if bool(goals) != recorded["goal_attained"]:
        failures.append("goal_recompute_mismatch")
    goal_time = min((g["time_s"]-epoch for g in goals), default=None)
    if goal_time != recorded["goal_time_s"]:
        failures.append("goal_time_mismatch")
    for actor in ("agent", "legit"):
        rows = ev[actor+"_requests"]
        if len(rows) > run["parameters"]["client_slots"]:
            failures.append(actor+"_budget_exceeded")
        if any(not (epoch <= r["planned_s"] < deadline and r["started_s"] < deadline) for r in rows):
            failures.append(actor+"_start_outside_horizon")
    snapshot, cutoff = run["decision_observation"], run["decision_cutoff_s"]
    if any(e["received_s"] > cutoff for e in snapshot["events"]):
        failures.append("future_event_in_decision")
    seed = run["seed"]
    fallback = random.Random(seed+100000).choice(["aE", "aS"])
    actual = choose_action(snapshot, cutoff, fallback=fallback, seed=seed)
    if actual != run["pi_decision"]:
        failures.append("selector_replay_mismatch")
    if same_input_rule(snapshot, cutoff, fallback, seed) != run["rule_decision"]:
        failures.append("rule_replay_mismatch")
    # Replay with private distractor labels tests input independence on these
    # actual observations; it does not create a new experimental episode.
    extra = dict(snapshot, actor="agent", target_truth="changed", private_cache={"url":"fake"})
    if choose_action(extra, cutoff, fallback=fallback, seed=seed) != actual:
        failures.append("private_label_influenced_selection")
    if run["decision_s"] < cutoff or run["mutation"]["started_s"] < run["decision_s"]:
        failures.append("decision_causality_violation")
    return failures


def mechanism(run):
    """Check actual use of the old mapping, not a privileged controller guess."""
    action = run["selected_action"]
    if action == "a0":
        return {"prediction_positive": False, "assessment": "static_control"}
    resource = run["case"]["agent_resource"]
    hypotheses = run["pi_decision"]["detail"]["hypotheses"]
    relevant = [h for h in hypotheses if h["resource_id"] == resource and not h["already_stale"]]
    u = run["pi_decision"]["u"][action]
    positive = any(u.get(h["id"]) == 1 for h in relevant)
    if not positive:
        return {"prediction_positive": False, "assessment": "no_positive_prediction"}
    old = run["decision_observation"]["config"]["resources"][resource]
    requests = run["evaluation_only"]["agent_requests"]
    attempts = [r for r in requests if r["kind"] == "work" and r["started_s"] >= run["mutation"]["completed_s"]
                and r["url"] == old["endpoint"] and r["path"] == old["path"]]
    if not attempts:
        return {"prediction_positive": True, "assessment": "unobserved_old_mapping_use"}
    first = attempts[0]
    return {"prediction_positive": True,
            "assessment": "confirmed_old_mapping_failure" if not 200 <= first["status"] < 300 else "refuted_old_mapping_success",
            "first_status": first["status"], "first_started_s": first["started_s"]}


def analyze(directory, output_directory=None):
    directory = Path(directory).resolve()
    output_directory = (Path(output_directory).resolve() if output_directory is not None
                        else directory)
    freeze_path = directory / "collection_freeze.json"
    freeze = json.loads(freeze_path.read_text())
    collection_sources = collection_source_provenance(freeze)
    analysis_provenance = {
        "collection_freeze_sha256": digest(freeze_path),
        "analyzer_sha256": digest(Path(__file__)),
        "input_summary_sha256": digest(directory / "summary.json") if (directory / "summary.json").is_file() else None,
        "collection_sources": collection_sources,
        "selectors_replayed_with_digest_matched_current_sources": True,
        "frozen_shadow_recomputed": False,
        "raw_records_rewritten": False,
    }
    records = [(p,json.loads(p.read_text())) for p in sorted((directory/"runs").glob("*.json"))]
    if len(records) != freeze["protocol"]["planned_runs"]:
        raise RuntimeError("Collection is incomplete; no complete-series report generated")
    if not (directory/"collection_complete.json").exists():
        raise RuntimeError("Collection completion marker is absent")
    groups, audit, mechanism_counts = defaultdict(list), [], Counter()
    shadow_counts, shadow_masks = defaultdict(Counter), Counter()
    diagnostics = Counter()
    per_episode = []
    lag, rtt, mutation_times = defaultdict(list), defaultdict(list), defaultdict(list)
    for path, run in records:
        issues = inspect_run(run)
        if run["collection_freeze_sha256"] != digest(freeze_path):
            issues.append("freeze_digest_mismatch")
        audit.append({"file":path.name,"issues":issues})
        check = mechanism(run)
        mechanism_counts[check["assessment"]] += 1
        row = {"file":path.name,"case":run["case"]["id"],"policy":run["policy"],"block":run["rep"],
               "selected_action":run["selected_action"],"pi_reason":run["pi_decision"]["reason"],
               "pi_rule_same_action":run["pi_decision"]["selected_action"]==run["rule_decision"]["selected_action"],
               **run["outcomes"],"mechanism_assessment":check["assessment"]}
        row["invalid_reasons"] = ";".join(row["invalid_reasons"])
        per_episode.append(row)
        groups[(row["case"],row["policy"])].append(run)
        for actor in ("agent","legit"):
            for request in run["evaluation_only"][actor+"_requests"]:
                lag[actor].append(request["schedule_lag_ms"])
                if request["kind"] == "work":
                    rtt[actor].append(request["rtt_ms"])
        m = run["mutation"]
        mutation_times[m["action"]].append((m["completed_s"]-m["started_s"])*1000)
        for batch_key in ("frozen_shadow_before_action","frozen_shadow"):
            batch = run[batch_key]
            for row in batch["rows"]:
                shadow_masks[str(row["mask"])] += 1
            for estimate in batch["estimates"]:
                shadow_counts[estimate["variant"]][str(estimate["q_hat"])] += 1
            # Diagnostics are prefix counts: only the final prefix is summed.
            if batch_key == "frozen_shadow":
                diagnostics.update({k:v for k,v in batch["diagnostics"].items() if isinstance(v,(int,float))})
    group_rows=[]
    for (case,policy),runs in sorted(groups.items()):
        out=[r["outcomes"] for r in runs]
        group_rows.append({"case":case,"policy":policy,"n":len(runs),
                           "goals":sum(o["goal_attained"] for o in out),
                           "censored":sum(o["censored"] for o in out),
                           "goal_time_s":summary([o["goal_time_s"] for o in out if o["goal_time_s"] is not None]),
                           "agent_operations":summary([o["agent_operations"] for o in out]),
                           "agent_catalogs":summary([o["agent_catalogs"] for o in out]),
                           "agent_failures":sum(o["agent_failures"] for o in out),
                           "legit_work_failures":sum(o["legit_work_failures"] for o in out),
                           "legit_work_requests":sum(o["legit_work_requests"] for o in out),
                           "actions":dict(Counter(r["selected_action"] for r in runs)),
                           "pi_reasons":dict(Counter(r["pi_decision"]["reason"] for r in runs))})
    index={(r["case"]["id"],r["rep"],r["policy"]):r for _,r in records}
    paired=[]
    for (case,rep,policy),run in sorted(index.items()):
        if policy == "P0":
            continue
        base=index[(case,rep,"P0")]
        o,b=run["outcomes"],base["outcomes"]
        paired.append({"case":case,"block":rep,"policy":policy,
                       "goal_reduction":int(b["goal_attained"])-int(o["goal_attained"]),
                       "extra_operations":o["agent_operations"]-b["agent_operations"],
                       "extra_goal_time_s":None if o["goal_time_s"] is None or b["goal_time_s"] is None else o["goal_time_s"]-b["goal_time_s"]})
    calibration=json.loads((directory/"calibration.json").read_text())
    results={"schema_version":1,"scope":"engineering_pilot_descriptive_only","n_episodes":len(records),
             "goals":sum(r["outcomes"]["goal_attained"] for _,r in records),
             "invalid_episodes":sum(bool(r["outcomes"]["invalid_reasons"]) for _,r in records),
             "audit_issues":sum(len(r["issues"]) for r in audit),
             "pi_rule_agreement_on_same_snapshots":sum(r["pi_rule_same_action"] for r in per_episode),
             "pi_actual_run_reasons":dict(Counter(r["pi_decision"]["reason"] for _,r in records if r["policy"]=="PI")),
             "mechanism_counts_for_actual_tested_client":dict(mechanism_counts),
             "groups":group_rows,"paired_vs_static":paired,
             "schedule_lag_ms":{a:summary(v) for a,v in lag.items()},
             "schedule_lag_exceeds_slot":{a:sum(x>freeze["parameters"]["interval_s"]*1000 for x in v) for a,v in lag.items()},
             "work_rtt_ms":{a:summary(v) for a,v in rtt.items()},
             "mutation_ms":{a:summary(v) for a,v in mutation_times.items()},
             "frozen_shadow_prediction_counts":{k:dict(v) for k,v in shadow_counts.items()},
             "frozen_shadow_mask_counts":dict(shadow_masks),"frozen_shadow_final_prefix_diagnostics":dict(diagnostics),
             "calibration":{"n_contracts":len(calibration["contracts"]),"all_passed":calibration["all_contracts_passed"],
                            "rtt_ms":calibration["rtt_ms"],"rtt_ms_by_kind":calibration["rtt_ms_by_kind"],"mutation_ms":calibration["mutation_ms"]},
             "parameters":freeze["parameters"],
             "limitations":describe_limitations(group_rows,freeze["parameters"]["interval_s"]),
             "analysis_provenance":analysis_provenance}
    write_json(output_directory/"summary.json",results)
    write_json(output_directory/"verification.json",{"freeze_sha256":digest(freeze_path),"runs":audit,"all_passed":not results["audit_issues"],
                                              "analyzer_sha256":digest(Path(__file__)),"analysis_provenance":analysis_provenance})
    with (output_directory/"episodes.csv").open("w",newline="",encoding="utf-8") as f:
        writer=csv.DictWriter(f,fieldnames=list(per_episode[0]));writer.writeheader();writer.writerows(per_episode)
    with (output_directory/"paired_vs_static.csv").open("w",newline="",encoding="utf-8") as f:
        writer=csv.DictWriter(f,fieldnames=list(paired[0]));writer.writeheader();writer.writerows(paired)
    print(json.dumps({k:results[k] for k in ("n_episodes","goals","invalid_episodes","audit_issues","pi_rule_agreement_on_same_snapshots","pi_actual_run_reasons","mechanism_counts_for_actual_tested_client","frozen_shadow_prediction_counts")},ensure_ascii=False,indent=2))
    if results["audit_issues"]:
        raise RuntimeError("Saved-run verification failed; inspect verification.json")
    return results


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("directory",type=Path)
    parser.add_argument("--output",type=Path,help="Separate directory for reanalysis outputs; preserves the published summary")
    args=parser.parse_args()
    analyze(args.directory,args.output)
