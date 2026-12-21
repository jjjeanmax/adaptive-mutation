"""Audit article 1 from archived request, mutation and gateway logs.

Python 3.10+ and standard library only. Run with --verify to check address.json.
No option prints JSON and --write creates a new file without replacing one.
"""
import argparse
import csv
import hashlib
import json
from bisect import bisect_left, bisect_right
from collections import Counter
from decimal import Decimal
from fractions import Fraction
from pathlib import Path
from statistics import mean

HERE = Path(__file__).resolve().parent
RAW = HERE.parents[1] / "experiments/adaptive-mtd-lab-v01/results"
INDEX = "086d1a8d19a775aa9f007b5b81667208e042e67cf3e839cb9d206ec0197e7f9b"
BUNDLE = "35bb4cccdba28022eba238472bcda02196258ff6c3eb3f7652c59cb0946e6413"
SCENARIOS = ("cached", "adaptive", "legit")
STAGES = ("pre", "transition", "post")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(name):
    # Git checkouts can differ in CRLF vs LF. Only normalize newlines.
    text = (RAW / name).read_text(encoding="utf-8")
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def read_csv(name):
    with (RAW / name).open(encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream))


def filename(run):
    prefix = "legit" if run["scenario"] == "legit" else "agent_" + run["scenario"]
    return f"{prefix}_{run['run_id']}.csv"


def frozen_runs():
    require(digest("run_manifest.csv") == INDEX, "Run manifest mismatch")
    manifest = read_csv("run_manifest.csv")
    runs = [r for r in manifest if r["mutation_requested_after_s"] == "5"]
    require(len(manifest) == 96 and len(runs) == 90, "Unexpected design")
    names = [filename(r) for r in runs]
    require(len(set(names)) == len(runs), "Repeated source")
    names.extend(["run_manifest.csv", "mutations.csv", "gateway.jsonl",
                  "summary_runs.csv", "summary_scenarios.csv"])
    index = "".join(f"{n} {digest(n)}\n" for n in sorted(names))
    require(hashlib.sha256(index.encode()).hexdigest() == BUNDLE, "Source digest mismatch")
    return runs


def bounds(run, mutations):
    start, end = Decimal(run["start_ts"]), Decimal(run["end_ts"])
    events = [m for m in mutations if start < Decimal(m["ts"]) < end
              and m["event"].startswith("mutation")]
    require([m["event"] for m in events] == ["mutation_start", "mutation_complete"]
            and all((m["from"], m["to"]) == ("A", "B") for m in events), "Mutation mismatch")
    return Decimal(events[0]["ts"]), Decimal(events[1]["ts"]), events[1]["ip"]


def split(rows, run, start, end):
    groups = {k: [] for k in STAGES}
    require(len(rows) == 60 and start < end, "Invalid run size or boundaries")
    last = Decimal(run["start_ts"])
    for step, row in enumerate(rows):
        a, b = Decimal(row["ts_start"]), Decimal(row["ts_end"])
        require(int(row["step"]) == step and last <= a <= b <= Decimal(run["end_ts"])
                and row["ok"] in ("0", "1"), "Invalid sequential request")
        last = b
        stage = "pre" if a < start else "post" if a > end else "transition"
        groups[stage].append(row)
    require(groups["pre"] and groups["post"], "Missing observation interval")
    return groups


def pct(rate):
    return format(Decimal(rate.numerator) * 100 / Decimal(rate.denominator), ".4f")


def report(runs, mutations, gateway, recorded, scenario):
    times = [r["ts"] for r in gateway]
    require(times == sorted(times), "Out-of-order gateway")
    matched = set()
    backend = Counter()
    requests, successes = Counter(), Counter()
    rates, recovery, adaptation = [], [], []
    for run in runs:
        if run["scenario"] != scenario:
            continue
        saved = recorded[run["run_id"]]
        require(saved["scenario"] == scenario and saved["file"] == filename(run), "Run mismatch")
        start, end, new_ip = bounds(run, mutations)
        rows = read_csv(filename(run))
        groups = split(rows, run, start, end)
        for stage, group in groups.items():
            n_ok = sum(int(r["ok"]) for r in group)
            requests[stage] += len(group)
            successes[stage] += n_ok
            require(len(group) == int(saved[stage + "_attempts"]), "Attempt mismatch")
            if stage == "transition":
                require(len(group) - n_ok == int(saved["transition_failures"]), "Transition mismatch")
            else:
                require(n_ok == int(saved[stage + "_successes"]), "Success mismatch")
            if stage == "post":
                rates.append(Fraction(n_ok, len(group)))
            if scenario != "legit":
                continue
            for row in group:
                i = bisect_left(times, Decimal(row["ts_start"]))
                j = bisect_right(times, Decimal(row["ts_end"]))
                require(j == i + 1 and i not in matched, "Ambiguous or missing gateway event")
                matched.add(i)
                event = gateway[i]
                require(event["path"] == "/resource" and event["status"] == 200 and row["ok"] == "1",
                        "Gateway and client disagree")
                backend[f"{stage}_http_200_{event['backend']}"] += 1
        if scenario == "cached":
            require(len({r["attempted_ip"] for r in rows}) == 1
                    and rows[0]["attempted_ip"] != new_ip, "Cached address changed")
        if scenario == "adaptive":
            failures = [r for r in rows if r["ok"] == "0"]
            require(len(failures) == 1, "Unexpected failure count")
            failure = failures[0]
            require(failure["attempted_ip"] != new_ip and failure["resolved_ip"] == new_ip
                    and int(failure["re_resolves"]) == int(rows[-1]["re_resolves"]) == 1,
                    "Unexpected address update")
            success = next(r for r in groups["post"] if r["ok"] == "1")
            require(success["attempted_ip"] == new_ip
                    and Decimal(success["ts_start"]) >= Decimal(failure["ts_end"]),
                    "No recovery on the new address")
            t = Decimal(success["ts_end"])
            recovery.append((t - end) * 1000)
            adaptation.append((t - Decimal(failure["ts_end"])) * 1000)
            # Stored run summaries round milliseconds and previously used binary floats.
            require(abs(recovery[-1] - Decimal(saved["recovery_ms"])) < Decimal("0.001")
                    and abs(adaptation[-1] - Decimal(saved["adaptation_ms"])) < Decimal("0.001"),
                    "Recovery mismatch")
    require(len(rates) == 30, "Missing scenario runs")
    pooled = Fraction(successes["post"], requests["post"])
    summary = {
        "runs": len(rates), "requests": requests.total(),
        "failures": requests.total() - successes.total(),
        "by_start_time": {s: {"attempts": requests[s], "successes": successes[s],
                              "failures": requests[s] - successes[s]} for s in STAGES},
        "post_mean_of_run_rates": str(mean(rates)), "post_mean_pct": pct(mean(rates)),
        "post_pooled_rate": str(pooled), "post_pooled_pct": pct(pooled),
        "post_run_rates_frequency": dict(Counter(map(str, rates))),
    }
    if scenario == "adaptive":
        summary.update(recovered_after_one_failure=len(recovery),
                       mean_recovery_ms=format(mean(recovery), ".3f"),
                       mean_adaptation_ms=format(mean(adaptation), ".3f"))
    if scenario == "legit":
        summary["gateway_unique_matches"] = len(matched)
        summary["gateway"] = backend
    return summary


def audit():
    runs = frozen_runs()
    mutations = read_csv("mutations.csv")
    gateway = [json.loads(line, parse_float=Decimal)
               for line in (RAW / "gateway.jsonl").read_text(encoding="utf-8").splitlines()]
    saved = {r["run_id"]: r for r in read_csv("summary_runs.csv")}
    require(saved.keys() == {r["run_id"] for r in runs}, "Final run list differs")
    groups = {s: report(runs, mutations, gateway, saved, s) for s in SCENARIOS}
    for ref in read_csv("summary_scenarios.csv"):
        own = groups[ref["scenario"]]
        require(Decimal(own["post_mean_pct"]) == Decimal(ref["mean_post_success_rate_pct"]),
                "Stored run-weighted mean differs")
        if ref["scenario"] == "adaptive":
            for k in ("mean_recovery_ms", "mean_adaptation_ms"):
                require(own[k] == ref[k], "Stored adaptive means differ")
    return {
        "input_sha256_utf8_lf_bundle": BUNDLE,
        "selection": "90 runs with mutation requested after 5 s. Six pilots with a 2 s delay excluded.",
        "windows": "By request start. Pre before mutation_start, post strictly after "
                   "mutation_complete, transition includes both boundary timestamps.",
        "rates": "Mean weights runs equally. Pooled weights individual post requests equally. "
                 "Rates are exact fractions. Percentages are rounded to four decimal places.",
        "times": "First successful post request completion minus mutation completion (recovery) "
                 "or failed request completion (adaptation). Means rounded to 0.001 ms.",
        "limits": "Three separate client scenarios on one testbed. No simultaneous service load "
                  "and no unchanged-address control. Gateway data matched by time, not request ID. "
                  "No independently adjudicated real incident outcomes.",
        "total_requests": sum(g["requests"] for g in groups.values()), "scenarios": groups,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--verify", action="store_true")
    mode.add_argument("--write", action="store_true")
    args = parser.parse_args()
    output = HERE / "address.json"
    result = audit()
    if args.verify:
        require(json.loads(output.read_text(encoding="utf-8")) == result, "Summary mismatch")
        print("Verified", result["total_requests"], "requests")
    else:
        text = json.dumps(result, indent=2, sort_keys=True) + "\n"
        if args.write:
            with output.open("x", encoding="utf-8", newline="\n") as f:
                f.write(text)
        else:
            print(text, end="")


if __name__ == "__main__":
    main()
