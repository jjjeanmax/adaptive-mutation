"""Aggregate repeated adaptive-mutation lab runs.

Uses only Python stdlib. It aligns each trace with mutation_complete from
mutations.csv and writes one row per run plus scenario aggregates.
"""
import csv
import glob
import math
import os
import statistics
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results"
EVENTS = RESULTS / "mutations.csv"
OUT_RUNS = RESULTS / "summary_runs.csv"
OUT_SCENARIOS = RESULTS / "summary_scenarios.csv"


def read_csv(path):
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def percentile(values, p):
    if not values:
        return ""
    xs = sorted(values)
    if len(xs) == 1:
        return xs[0]
    k = (len(xs) - 1) * p
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return xs[int(k)]
    return xs[f] * (c - k) + xs[c] * (k - f)


def mean_ci95(values):
    if not values:
        return ("", "", "")
    m = statistics.mean(values)
    if len(values) < 2:
        return (m, "", "")
    s = statistics.stdev(values)
    half = 1.96 * s / math.sqrt(len(values))
    return (m, m - half, m + half)


events = read_csv(EVENTS) if EVENTS.exists() else []
mutation_times = [float(r["ts"]) for r in events if r.get("event") == "mutation_complete"]

files = []
for pattern, scenario in [
    ("agent_cached_*.csv", "cached"),
    ("agent_adaptive_*.csv", "adaptive"),
    ("legit_*.csv", "legit"),
]:
    for path in sorted(RESULTS.glob(pattern)):
        files.append((path, scenario))

run_rows = []
for path, scenario in files:
    rows = read_csv(path)
    if not rows:
        continue

    run_start = float(rows[0]["ts_start"])
    run_end = float(rows[-1]["ts_end"])
    candidates = [t for t in mutation_times if run_start <= t <= run_end]
    mutation_ts = candidates[0] if candidates else None

    before = []
    after = []
    for r in rows:
        t = float(r["ts_start"])
        target = after if (mutation_ts is not None and t >= mutation_ts) else before
        target.append(r)

    def failures(rs):
        return sum(int(r["ok"]) == 0 for r in rs)

    def successes(rs):
        return sum(int(r["ok"]) == 1 for r in rs)

    post_lat_ok = [float(r["latency_ms"]) for r in after if int(r["ok"]) == 1]
    all_lat = [float(r["latency_ms"]) for r in rows]

    recovery_ms = ""
    if mutation_ts is not None:
        post_success = [float(r["ts_end"]) for r in after if int(r["ok"]) == 1]
        if post_success:
            recovery_ms = (min(post_success) - mutation_ts) * 1000

    recon = 0
    if scenario == "adaptive" and rows and "re_resolves" in rows[-1]:
        recon = int(rows[-1]["re_resolves"])

    run_rows.append({
        "file": path.name,
        "scenario": scenario,
        "mutation_ts": "" if mutation_ts is None else round(mutation_ts, 6),
        "pre_attempts": len(before),
        "pre_successes": successes(before),
        "post_attempts": len(after),
        "post_successes": successes(after),
        "post_failures": failures(after),
        "post_success_rate_pct": "" if not after else round(100 * successes(after) / len(after), 4),
        "recon_actions": recon,
        "recovery_ms": "" if recovery_ms == "" else round(recovery_ms, 3),
        "latency_p50_ms": round(percentile(all_lat, 0.50), 3),
        "latency_p95_ms": round(percentile(all_lat, 0.95), 3),
        "post_success_latency_p95_ms": "" if not post_lat_ok else round(percentile(post_lat_ok, 0.95), 3),
    })

if run_rows:
    with open(OUT_RUNS, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(run_rows[0].keys()))
        w.writeheader()
        w.writerows(run_rows)

scenario_rows = []
for scenario in ("cached", "adaptive", "legit"):
    rs = [r for r in run_rows if r["scenario"] == scenario and r["mutation_ts"] != ""]
    if not rs:
        continue

    post_rates = [float(r["post_success_rate_pct"]) for r in rs if r["post_success_rate_pct"] != ""]
    recoveries = [float(r["recovery_ms"]) for r in rs if r["recovery_ms"] != ""]
    failures_per_run = [float(r["post_failures"]) for r in rs]
    recon_per_run = [float(r["recon_actions"]) for r in rs]
    p95s = [float(r["latency_p95_ms"]) for r in rs]

    rate_m, rate_lo, rate_hi = mean_ci95(post_rates)
    rec_m, rec_lo, rec_hi = mean_ci95(recoveries)

    scenario_rows.append({
        "scenario": scenario,
        "runs": len(rs),
        "mean_post_success_rate_pct": round(rate_m, 4) if rate_m != "" else "",
        "ci95_post_success_rate_low": round(rate_lo, 4) if rate_lo != "" else "",
        "ci95_post_success_rate_high": round(rate_hi, 4) if rate_hi != "" else "",
        "mean_post_failures_per_run": round(statistics.mean(failures_per_run), 4),
        "mean_recon_actions_per_run": round(statistics.mean(recon_per_run), 4),
        "mean_recovery_ms": round(rec_m, 3) if rec_m != "" else "",
        "ci95_recovery_ms_low": round(rec_lo, 3) if rec_lo != "" else "",
        "ci95_recovery_ms_high": round(rec_hi, 3) if rec_hi != "" else "",
        "mean_latency_p95_ms": round(statistics.mean(p95s), 3),
    })

if scenario_rows:
    with open(OUT_SCENARIOS, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(scenario_rows[0].keys()))
        w.writeheader()
        w.writerows(scenario_rows)

print(f"runs: {len(run_rows)} -> {OUT_RUNS}")
print(f"scenario summaries: {len(scenario_rows)} -> {OUT_SCENARIOS}")
