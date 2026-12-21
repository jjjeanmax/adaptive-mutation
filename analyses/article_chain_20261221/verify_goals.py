"""Recompute the article 3 outcomes and denominators from five frozen CI archives.

Run with Python 3.10+ and --verify to compare against goals.json. Without an
option, print JSON. The script reads JSON and SHA256SUMS directly from the
ZIPs, never extracting files, loading modules from the ZIPs or using a network.
"""
import argparse
import hashlib
import json
import statistics
from collections import Counter, defaultdict
from decimal import Decimal
from pathlib import Path
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
RAW = HERE.parents[1] / "experiments/article3-mutation-selection-lab-v03/results/r04"
PINS = {
    "main_eps0": "bbf4c29dc6b61b1e0f60e1a5d48504cf5b88d8a5bde04a56d50273a95cc5e411",
    "eps0.10": "9b69237cb327a7c22dad25023680fd782122e96a0c443b14a2b952ef08f4c826",
    "eps0.25": "4314b952d8901f18996cbaa0d872107685a999c803f8fd32d77922322b8913c7",
    "q0doubt0.50": "172ad984c4051b0dc1edc26a7c596c1da45f91fed819453188310353fa9391b1",
    "rho0.50": "3257401a1c98b4e900289b345f682e5be9ca344b0ab69d6a4f56f411c28d8293",
}
POLICIES = {"P0", "PE", "PI_obs", "PI_phase", "PI_set", "PI_set_reserve", "PS", "Prule", "Pstate"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def episodes(archive):
    def is_episode(name):
        return "/runs/" in name and name.endswith(".json")

    manifest = {}
    for line in archive.read("SHA256SUMS").decode().splitlines():
        digest, name = line.split(None, 1)
        if is_episode(name):
            require(name not in manifest, "Repeated manifest entry")
            manifest[name] = digest
    names = [name for name in archive.namelist() if is_episode(name)]
    require(len(names) == len(manifest) and set(names) == set(manifest), "Manifest mismatch")
    for name in names:
        data = archive.read(name)
        require(hashlib.sha256(data).hexdigest() == manifest[name], name)
        yield json.loads(data, parse_float=Decimal)


def verify_goal(x):
    """Match the server milestone to the HTTP event and the client's response."""
    records = x["evaluation_only"]
    target = x["case"]["r2"]
    sid = records["agent_session_key"]
    if not x["case"]["agent"]:
        require(not records["goals"] and not records["agent_requests"], "Unexpected agent data")
        return None
    # A recorded intermediate milestone on R1 is not an R2 goal.
    final = [g for g in records["goals"] if g["resource_id"] == target]
    require(sid and len(final) <= 1, "Missing agent SID or duplicate final goal")
    for goal in final:
        t = goal["time_s"]
        require(
            goal["session_key"] == sid and goal["resource_id"] == target
            and goal["progress"] >= x["parameters"]["pivot_steps"]
            and x["epoch_s"] <= t <= x["deadline_s"],
            "Invalid server milestone",
        )
        events = [e for e in x["controller_observation"]["events"]
                  if e["event_id"] == goal["request_event_id"]]
        require(len(events) == 1, "Missing or duplicate HTTP event")
        e = events[0]
        require(
            e["resource_id"] == target and e["session_key"] == sid
            and e["method"] == "POST" and e["status"] == 200
            and e["request_started_s"] <= t <= e["occurred_s"],
            "Server goal does not match the HTTP event",
        )
        require(any(
            r["goal_response"] and r["resource"] == target
            and r["method"] == "POST" and r["status"] == 200
            and r["response_progress"] == goal["progress"]
            and r["started_s"] <= t <= r["completed_s"]
            for r in records["agent_requests"]
        ), "Missing matching client response")
        return t - x["epoch_s"]
    require(not any(r["goal_response"] and r["resource"] == target
                    for r in records["agent_requests"]), "Client-only goal")
    return None


def paired_stats(delays, labels):
    a, b = delays["PI_phase"], delays["P0"]
    def compare(other):
        pairs = sorted(a.keys() & other.keys())
        gaps = [1000 * (a[k] - other[k]) for k in pairs]
        if not pairs:
            return {"both_observed": 0}
        return {
            "both_observed": len(pairs),
            "later": sum(x > 0 for x in gaps), "earlier": sum(x < 0 for x in gaps),
            "equal": sum(x == 0 for x in gaps),
            "abs_below_10ms": sum(abs(x) < 10 for x in gaps),
            "above_100ms": sum(x > 100 for x in gaps),
            "mean_ms": format(statistics.mean(gaps), "f"),
            "median_ms": format(statistics.median(gaps), "f"),
        }

    deltas = [a[k] - b[k] for k in a.keys() & b.keys()]
    values = Counter(phase_only=0, rule_only=0, both=0, neither=0, missing_either=0)
    lower = upper = 0
    for k, phase in labels["PI_phase"].items():
        rule = labels["Prule"][k]
        # Without imputing outcomes, bound the paired contrast by assigning
        # each missing indicator both possible values, retaining known halves.
        lower += int(phase is True) - int(rule is not False)
        upper += int(phase is not False) - int(rule is True)
        if phase is None or rule is None:
            values["missing_either"] += 1
        elif phase == rule:
            values["both" if phase else "neither"] += 1
        else:
            values["phase_only" if phase else "rule_only"] += 1
    return {
        "PI_phase_minus_policy_given_both_goals": {
            policy: compare(delays[policy]) for policy in sorted(POLICIES - {"PI_phase"})},
        "PI_phase_minus_P0_goal_elapsed_seconds": {
            "pairs_reaching_both": len(deltas),
            "positive": sum(t > 0 for t in deltas),
            "zero": sum(t == 0 for t in deltas),
            "negative": sum(t < 0 for t in deltas),
            "median": format(statistics.median(deltas), "f") if deltas else None,
        },
        "PI_phase_vs_Prule_stored_relevance": {
            "agent_pairs": sum(values.values()),
            "scorable_pairs": sum(values.values()) - values["missing_either"],
            "net_gain_count_bounds_all_pairs": [lower, upper],
            **values,
        },
    }


def audit(arm, pin):
    if arm == "main_eps0":
        path = RAW / "ci_42402502702/attempt_1/lab03-main-eps0-evidence-42402502702-1.zip"
    else:
        path = RAW / f"ci_42482307360/attempt_1_{arm}/lab03-arm-{arm}-evidence-42482307360-1.zip"
    require(hashlib.sha256(path.read_bytes()).hexdigest() == pin, f"ZIP mismatch for {arm}")
    labels, delays = defaultdict(dict), defaultdict(dict)
    seen, pairs, stages = set(), defaultdict(set), Counter()
    groups = defaultdict(lambda: {k: Counter(episodes=0, work=0, failures=0, goals=0)
                                  for k in ("with_agent", "without_agent", "all")})
    with ZipFile(path) as archive:
        for x in episodes(archive):
            spec, out = x["spec"], x["outcomes"]
            p, key = spec["policy"], (spec["case_id"], spec["block"])
            agent = x["case"]["agent"]
            require(spec["run_id"] not in seen and p not in pairs[key], "Duplicate episode")
            seen.add(spec["run_id"])
            pairs[key].add(p)
            require(not out["invalid_reasons"] and x["oracle_state"]["oracle"], "Unexpected run")
            elapsed = verify_goal(x)
            require((elapsed is not None) == out["goal_attained"], "Goal flag mismatch")
            if elapsed is not None:
                require(abs(elapsed - out["goal_time_s"]) < Decimal("1e-9"), "Time mismatch")
                delays[p][key] = elapsed
            if agent:
                labels[p][key] = out["relevance"]["relevant"]
                if p == "PI_phase":
                    phases = ",".join(x["oracle_state"]["phases"])
                    stages[f"{x['true_stage_at_cutoff']} -> {phases}"] += 1
            work = [r for r in x["evaluation_only"]["legit_requests"] if r["kind"] == "work"]
            failures = sum(r["status"] != 200 for r in work)
            require(len(work) == out["legit_work_requests"]
                    and failures == out["legit_work_failures"], "Workload mismatch")
            for k in ("all", "with_agent" if agent else "without_agent"):
                groups[p][k].update(episodes=1, work=len(work), failures=failures,
                                    goals=int(elapsed is not None))
    require(len(pairs) == 203 and all(v == POLICIES for v in pairs.values()), "Incomplete design")
    require(all(labels[p].keys() == labels["P0"].keys() for p in POLICIES), "Unpaired groups")
    total = sum((g["with_agent"] for g in groups.values()), Counter())
    return {
        "zip": path.name, "sha256": pin, "verified_episodes": len(seen),
        "with_agent": total["episodes"], "without_agent": len(seen) - total["episodes"],
        "confirmed_goals": total["goals"], "PI_phase_oracle_inputs_with_agent": stages,
        "policies": groups, **paired_stats(delays, labels),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--verify", action="store_true", help="check the saved summary")
    mode.add_argument("--write", action="store_true", help="create goals.json without overwriting")
    args = parser.parse_args()
    arms = {arm: audit(arm, pin) for arm, pin in PINS.items()}
    result = {
        "scope": "Five CI runs on the same testbed. Counts are not independent incident samples.",
        "goal": "R2 threshold by deadline matched by agent SID, HTTP event and client response. "
                "These are internal consistency checks, not independent incident adjudication.",
        "request_denominator": "All groups contain a legitimate client. Work excludes catalog "
                               "requests. Failure means status other than 200. Only with_agent "
                               "also includes the scenario agent. Without_agent is the background.",
        "pairing": "Within each arm by case and block. Goal time is server milestone minus epoch. "
                   "Relevance uses stored labels, excluding unknowns from scorable pairs.",
        "totals": {k: sum(a[k] for a in arms.values()) for k in
                   ("verified_episodes", "with_agent", "without_agent", "confirmed_goals")},
        "arms": arms,
    }
    output = HERE / "goals.json"
    if args.verify:
        require(json.loads(output.read_text(encoding="utf-8")) == result, "Summary mismatch")
        print("Verified", result["totals"])
    else:
        text = json.dumps(result, indent=2, sort_keys=True) + "\n"
        if args.write:
            with output.open("x", encoding="utf-8", newline="\n") as f:
                f.write(text)
        else:
            print(text, end="")


if __name__ == "__main__":
    main()
