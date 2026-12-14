#!/usr/bin/env python3
"""Passive, descriptive reanalysis of SOC-RL v2 CSV data.

Reads CSV/meta.json only. Does not import or execute the archived environment,
invoke defensive actions, generate traffic, or train an attacking agent.
All endpoints below are the archive's dependent proxy measurements.
"""
from __future__ import annotations

import argparse
import collections
import csv
import hashlib
import json
import math
import random
import statistics
import sys
from pathlib import Path

ACTION_NAMES = {0: "MONITOR", 3: "BLOCK_IP", 5: "REDIRECT_HONEYPOT"}
ACTION_SET = list(ACTION_NAMES)
POLICIES = ["monitor", "block", "redirect", "rule", "rule_overlap", "published_block_guarded", "published_redirect_guarded"]
STATE_FIELDS = [
    "risk_score", "req_rate", "error_ratio", "alerts_60s", "high_crit_60s",
    "n_attack_types", "unique_paths", "is_blocked", "is_redirected",
    "benign_health", "benign_overlap", "n_active_src",
]


def num(row, key):
    return float(row[key])


def flag(row, key):
    return int(num(row, key))


def pi(row, policy):
    if policy == "monitor":
        return 0
    if policy == "block":
        return 3
    if policy == "redirect":
        return 5
    if policy in ("published_block_guarded", "published_redirect_guarded"):
        if num(row, "s_is_blocked") > .5 or num(row, "s_is_redirected") > .5:
            return 0
        return 3 if policy == "published_block_guarded" else 5
    if policy not in ("rule", "rule_overlap"):
        raise ValueError(f"Undefined policy: {policy}")
    if num(row, "s_is_blocked") > .5 or num(row, "s_is_redirected") > .5:
        return 0
    if policy == "rule_overlap" and num(row, "s_benign_overlap") >= .3:
        return 0
    risk = num(row, "s_risk_score")
    return 5 if risk >= .8 else (3 if risk >= .55 else 0)


def has_previous_defense(row):
    return int(num(row, "s_is_blocked") > .5 or num(row, "s_is_redirected") > .5)


def first_metrics(rows):
    """Integer numerators and denominators; never silently drop missing data."""
    n = len(rows)
    c = sum(flag(r, "contained") for r in rows)
    s = sum(flag(r, "service_up") for r in rows)
    j = sum(flag(r, "contained") * flag(r, "service_up") for r in rows)
    prior = sum(has_previous_defense(r) for r in rows)
    return {
        "n": n, "contained_n": c, "service_up_n": s,
        "joint_proxy_n": j, "service_down_n": n-s,
        "contained_service_down_n": c-j,
        "contained_rate": c/n if n else None,
        "service_up_rate": s/n if n else None,
        "joint_proxy_rate": j/n if n else None,
        "pre_req_rate_gt_0_5_n": sum(num(r, "s_req_rate") > .5 for r in rows),
        "prior_defense_n": prior,
        "contained_after_prior_defense_n": sum(flag(r, "contained") * has_previous_defense(r) for r in rows),
        "mean_pre_risk": statistics.mean(num(r, "s_risk_score") for r in rows) if n else None,
        "mean_pre_req_rate": statistics.mean(num(r, "s_req_rate") for r in rows) if n else None,
        "mean_reward_raw": statistics.mean(num(r, "reward") for r in rows) if n else None,
    }


def exact_propensity(row, behavior):
    # CSV stores 1/3 as 0.333333; reconstruct the specified distribution.
    if behavior == "uniform":
        return 1 / 3
    eps = num(row, "epsilon")
    return (1-eps) * (int(num(row, "action")) == pi(row, "rule")) + eps/3


def support(episodes, behavior, policy, horizon, use_logged_propensity=False):
    vals = []
    for ep in episodes:
        w = 1.0
        for r in ep[:horizon]:
            if int(num(r, "action")) != pi(r, policy):
                w = 0.0
                break
            p = num(r, "propensity") if use_logged_propensity else exact_propensity(r, behavior)
            w /= p
        vals.append(w)
    sw = sum(vals)
    sw2 = sum(v*v for v in vals)
    matched = [(ep, w) for ep, w in zip(episodes, vals) if w > 0]
    # Absorbing termination: an episode ended before horizon needs no additional
    # action. This describes the source's stop rule, not a fixed-time real attack.
    return {
        "policy": policy, "horizon_steps": horizon, "episodes_n": len(episodes),
        "matched_n": len(matched),
        "matched_terminated_n": sum(len(ep) <= horizon for ep, w in matched),
        "matched_timeout_n": sum(len(ep) == 10 and flag(ep[-1], "contained") == 0 for ep, w in matched if len(ep) <= horizon),
        "sum_weights": sw, "weight_mass_divided_by_n": sw/len(episodes),
        "ess": sw*sw/sw2 if sw2 else 0.0,
        "max_weight": max(vals, default=0.0),
        "max_normalized_weight": max(vals, default=0.0)/sw if sw else None,
        # These values are retained as diagnostics, not endorsed policy estimates.
        "diagnostic_wis_contained": sum(w * flag(ep[min(len(ep), horizon)-1], "contained") for ep,w in matched)/sw if sw else None,
        "diagnostic_wis_joint_all_observed_service": sum(w * flag(ep[min(len(ep), horizon)-1], "contained") * all(flag(r,"service_up") for r in ep[:horizon]) for ep,w in matched)/sw if sw else None,
        "logged_propensity_used": use_logged_propensity,
    }


def write_csv(path, rows):
    if not rows:
        return
    with path.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]), lineterminator="\n")
        w.writeheader()
        w.writerows(rows)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("data_root", type=Path, help="directory containing six run folders")
    ap.add_argument("output", type=Path)
    args = ap.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    first_table = []
    active_first_table = []
    transition_table = []
    prior_transition_table = []
    support_table = []
    episode_table = []
    runs = []
    all_rows = []
    all_first = []
    ht = []
    rounding_table = []
    per_file = []
    normalized_first = []
    uniform_action_streams = {}
    for path in sorted(args.data_root.glob("*/transitions.csv")):
        with path.open(encoding="utf-8", newline="") as f:
            rows = list(csv.DictReader(f))
        meta_path = path.with_name("meta.json")
        meta = json.loads(meta_path.read_text())
        behavior = meta["behavior"]
        scenario = meta["scenario"]
        run = path.parent.name
        for p in (path, meta_path):
            b = p.read_bytes()
            per_file.append({"path":str(p.relative_to(args.data_root)),"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()})
        by_ep = collections.OrderedDict()
        for r in rows:
            by_ep.setdefault(r["episode"], []).append(r)
        eps = list(by_ep.values())
        assert all([int(r["step"]) for r in ep] == list(range(len(ep))) for ep in eps)
        assert all(sum(flag(r,"done") for r in ep)==1 and flag(ep[-1],"done")==1 for ep in eps)
        assert all(flag(r,"done")==int(bool(flag(r,"contained")) or int(r["step"])==9) for r in rows)
        assert all(flag(r,k) in (0,1) for r in rows for k in ("contained","service_up","done"))
        first = [ep[0] for ep in eps]
        assert all(int(r["step"]) == 0 for r in first)
        prefix = {"run":run,"scenario":scenario,"behavior":behavior}
        missing = {key:sum(r[key]=="" for r in rows) for key in rows[0]}
        assert not any(missing.values()), "Unexpected missing CSV cells"
        greedy_bad = sum(int(num(r,"greedy_action")) != pi(r,"rule") for r in rows)
        prop_bad = sum(abs(num(r,"propensity")-exact_propensity(r,behavior)) > 1e-6 for r in rows)
        rng = random.Random(meta["seed"])
        rng_mismatches = []
        for i,r in enumerate(rows):
            if behavior == "uniform":
                expected = rng.choice(ACTION_SET)
            else:
                expected = rng.choice(ACTION_SET) if rng.random() < num(r,"epsilon") else pi(r,"rule")
            if expected != int(num(r,"action")):
                rng_mismatches.append(i)
        for action in ACTION_SET:
            selected = [r for r in first if int(num(r,"action"))==action]
            first_table.append({**prefix,"action":action,"action_name":ACTION_NAMES[action],**first_metrics(selected)})
            active = [r for r in selected if num(r,"s_req_rate")>.5]
            active_first_table.append({**prefix,"action":action,"action_name":ACTION_NAMES[action],**first_metrics(active)})
            selected_all = [r for r in rows if int(num(r,"action"))==action]
            transition_table.append({**prefix,"action":action,"action_name":ACTION_NAMES[action],**first_metrics(selected_all)})
            for prior in (0,1):
                subset = [r for r in selected_all if has_previous_defense(r)==prior]
                prior_transition_table.append({**prefix,"action":action,"action_name":ACTION_NAMES[action],"prior_defense":prior,**first_metrics(subset)})
        for ep in eps:
            episode_table.append({**prefix,"episode":ep[0]["episode"],"episode_index":int(ep[0]["episode"].rsplit("_",1)[1]),"steps_n":len(ep),"first_action":int(num(ep[0],"action")),"terminal_contained":flag(ep[-1],"contained"),"terminal_service_up":flag(ep[-1],"service_up"),"all_observed_service_up":int(all(flag(r,"service_up") for r in ep)),"joint_terminal_proxy":flag(ep[-1],"contained")*flag(ep[-1],"service_up"),"joint_all_observed_service_proxy":flag(ep[-1],"contained")*int(all(flag(r,"service_up") for r in ep)),"return_raw":sum(num(r,"reward") for r in ep),"any_monitor_containment":int(any(int(num(r,"action"))==0 and flag(r,"contained") for r in ep))})
        for policy in POLICIES:
            for horizon in (1,2,3,5,10):
                support_table.append({**prefix,**support(eps,behavior,policy,horizon)})
            a=support(eps,behavior,policy,10)
            b=support(eps,behavior,policy,10,use_logged_propensity=True)
            rounding_table.append({**prefix,"policy":policy,"ess_exact":a["ess"],"ess_logged":b["ess"],"sum_weights_exact":a["sum_weights"],"sum_weights_logged":b["sum_weights"],"weight_sum_relative_difference":b["sum_weights"]/a["sum_weights"]-1 if a["sum_weights"] else None,"wis_contained_exact":a["diagnostic_wis_contained"],"wis_contained_logged":b["diagnostic_wis_contained"]})
        # Optional one-decision HT estimates in a run's logged initial-history
        # distribution. Not a value for a repeatedly applied target policy.
        for policy in POLICIES:
            weights = [(1/exact_propensity(r,behavior)) if int(num(r,"action"))==pi(r,policy) else 0.0 for r in first]
            sw=sum(weights); sw2=sum(w*w for w in weights)
            ht.append({**prefix,"policy":policy,"n":len(first),"matches":sum(w>0 for w in weights),"sum_weights":sw,"weight_mass_divided_by_n":sw/len(first),"ess":sw*sw/sw2 if sw2 else 0.0,"ht_contained":sum(w*flag(r,"contained") for w,r in zip(weights,first))/len(first),"ht_service_up":sum(w*flag(r,"service_up") for w,r in zip(weights,first))/len(first),"ht_joint_proxy":sum(w*flag(r,"contained")*flag(r,"service_up") for w,r in zip(weights,first))/len(first)})
        for r in first:
            normalized_first.append({**prefix, **{k:r[k] for k in ["episode","step","action","action_name","propensity","greedy_action","contained","service_up"]+["s_"+x for x in STATE_FIELDS]},"joint_proxy":flag(r,"contained")*flag(r,"service_up")})
        runs.append({**prefix,"episodes":len(eps),"rows":len(rows),"first_step_prior_defense_n":sum(has_previous_defense(r) for r in first),"first_step_health_not_one_n":sum(num(r,"s_benign_health")!=1 for r in first),"greedy_mismatches":greedy_bad,"propensity_mismatches":prop_bad,"rng_stream_mismatches":len(rng_mismatches),"rng_first_mismatch_row":rng_mismatches[0] if rng_mismatches else None,"missing_cells":sum(missing.values()),"episode_lengths":dict(sorted(collections.Counter(len(ep) for ep in eps).items()))})
        all_rows.extend(rows)
        all_first.extend(first)
        if behavior == "uniform":
            uniform_action_streams[run]=[int(num(r,"action")) for r in rows]
    assert len(all_rows)==7322 and len(all_first)==1800 and len(runs)==6
    monitor_all = [r for r in all_rows if int(num(r,"action"))==0]
    monitor_first = [r for r in all_first if int(num(r,"action"))==0]
    reward_consistency_bad=sum(abs(num(r,"reward")-sum(num(r,k) for k in ["r_containment","r_availability","r_false_positive","r_latency","r_resource","r_persistence","r_step"]))>0.00021 for r in all_rows)
    summary = {
        "analysis":"passive descriptive reanalysis of original six run tables, not results/transitions.csv",
        "source_record":"https://zenodo.org/records/23612021",
        "archive_sha256":"99883bdccd56d66fccfcb3bf36432179fd6a7ee2bfcd44e3c368cdc60305483c",
        "python":sys.version,"source_files":per_file,"runs":runs,
        "total_transitions":len(all_rows),"total_episodes":len(all_first),
        "uniform_first_step_episodes":sum(r["episodes"] for r in runs if r["behavior"]=="uniform"),
        "reward_component_mismatches_tolerance_0_00021":reward_consistency_bad,
        "uniform_stream_pairwise_common_prefix":[{"run_a":a,"run_b":b,"common_length":min(len(uniform_action_streams[a]),len(uniform_action_streams[b])),"mismatches":sum(x!=y for x,y in zip(uniform_action_streams[a],uniform_action_streams[b]))} for i,a in enumerate(uniform_action_streams) for b in list(uniform_action_streams)[i+1:]],
        "fixed_sequence_illustration":{"actions":3,"fixed_length":10,"sequence_probability_under_independent_uniform_draws":3**(-10),"sequence_probability_denominator":3**10,"expected_matches_in_250_complete_sequences":250/(3**10),"note":"Illustrative fixed-length model, not an observed attack risk and not a calculation under outcome-dependent early stopping."},
        "uniform_rounded_propensity_max_relative_weight_change_at_10_steps":(1/(3*0.333333))**10-1,
        "monitor_all_transitions":first_metrics(monitor_all),
        "monitor_first_steps":first_metrics(monitor_first),
        "independent_terminal_attack_outcome_available":False,
        "benign_observation_count_available":False,
        "applied_action_success_available":False,
        "policy_definitions":{
            "monitor":"Constant MONITOR; matches published monitor given its common guard.",
            "block":"Constant BLOCK_IP; diagnostic candidate, NOT the common-guard online implementation.",
            "redirect":"Constant REDIRECT_HONEYPOT; diagnostic candidate, NOT the common-guard online implementation.",
            "rule":"Published rule from run_policy_online.py and rule_based from collect_api_v2.py: monitor when blocked/redirected, otherwise redirect at risk>=0.8, block at risk>=0.55, monitor below.",
            "rule_overlap":"Published run_scenarios.py: monitor when blocked/redirected, then also monitor if benign_overlap>=0.3; otherwise redirect at risk>=0.8, block at risk>=0.55, monitor below.",
            "published_block_guarded":"run_policy_online.py policy=block: monitor when blocked/redirected, block otherwise.",
            "published_redirect_guarded":"run_policy_online.py policy=redirect: monitor when blocked/redirected, redirect otherwise.",
        },
        "iid_confidence_intervals_computed":False,
        "notes":[
            "Endpoints are dependent source proxies, not independent completed-harm outcomes.",
            "All first steps observe zero blocking/redirect flags, but reset success and telemetry-window clearance are not logged.",
            "An action is requested by the client. Exceptions may cause redirect-to-block fallback; actual applied action is not recorded separately.",
            "RNG-stream agreement checks only consistency with the documented assignment scheme. It does not certify external execution.",
            "No causal full-policy claim is made from the descriptive tables or diagnostic importance weights.",
            "Off-policy weights use specified exact 1/3 for uniform rather than the rounded CSV 0.333333.",
            "Horizon diagnostics treat the archive's termination rule as absorbing. No counterfactual rows or outcomes are fabricated.",
            "An ESS value measures weight concentration only; it is not an independent sample size and cannot validate a binomial CI.",
            "First-step observations have fewer opportunities for prior within-episode intervention than pooled transitions. Cross-episode carryover remains possible.",
        ],
    }
    outputs = {
        "first_step_by_action.csv":first_table,
        "first_step_active_precondition.csv":active_first_table,
        "all_transitions_by_action.csv":transition_table,
        "all_transitions_by_action_prior_state.csv":prior_transition_table,
        "sequential_support.csv":support_table,
        "episode_proxy_outcomes.csv":episode_table,
        "one_decision_ht_diagnostics.csv":ht,
        "propensity_rounding_diagnostics.csv":rounding_table,
        "first_step_records.csv":normalized_first,
    }
    for name,rows in outputs.items():
        write_csv(args.output/name, rows)
    (args.output/"analysis_summary.json").write_text(json.dumps(summary,ensure_ascii=False,indent=2)+"\n")
    print(json.dumps({"transitions":len(all_rows),"episodes":len(all_first),"uniform_first":summary["uniform_first_step_episodes"],"rng_mismatches":sum(x["rng_stream_mismatches"] for x in runs),"monitor_all":summary["monitor_all_transitions"],"monitor_first":summary["monitor_first_steps"]},ensure_ascii=False))


if __name__ == "__main__":
    main()
