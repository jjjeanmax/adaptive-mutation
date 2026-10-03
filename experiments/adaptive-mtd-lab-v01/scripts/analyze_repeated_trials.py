"""Aggregate repeated adaptive-mutation lab runs.

The analyzer aligns each trace with mutation_start/mutation_complete from
mutations.csv. It distinguishes the transition interval from the stable
post-mutation interval, and can filter runs from mixed batches by the requested
mutation delay and expected trial count.

Optional environment filters:
  MUTATE_AFTER_FILTER=5   select run_manifest rows with this delay
  EXPECTED_TRIALS=60      select traces with exactly this many attempts
"""
import csv
import math
import os
import statistics
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results"
EVENTS = RESULTS / "mutations.csv"
MANIFEST = RESULTS / "run_manifest.csv"
OUT_RUNS = RESULTS / "summary_runs.csv"
OUT_SCENARIOS = RESULTS / "summary_scenarios.csv"

MUTATE_AFTER_FILTER = os.getenv("MUTATE_AFTER_FILTER")
EXPECTED_TRIALS = int(os.getenv("EXPECTED_TRIALS", "0"))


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
    lo = math.floor(k)
    hi = math.ceil(k)
    if lo == hi:
        return xs[int(k)]
    return xs[lo] * (hi - k) + xs[hi] * (k - lo)


def mean_ci95(values, bounded=None):
    """Approximate 95% CI for a run-level mean.

    We intentionally suppress CI for n<5 because a normal approximation is not
    informative for the tiny sanity-check batches. For rates, optional bounds
    keep the interval in the physically meaningful range.
    """
    if not values:
        return ("", "", "")
    m = statistics.mean(values)
    if len(values) < 5:
        return (m, "", "")
    s = statistics.stdev(values)
    half = 1.96 * s / math.sqrt(len(values))
    lo, hi = m - half, m + half
    if bounded is not None:
        lo = max(bounded[0], lo)
        hi = min(bounded[1], hi)
    return (m, lo, hi)


def scenario_from_name(name):
    if name.startswith("agent_cached_"):
        return "cached"
    if name.startswith("agent_adaptive_"):
        return "adaptive"
    if name.startswith("legit_"):
        return "legit"
    return None


def run_id_from_name(name, scenario):
    prefix = {
        "cached": "agent_cached_",
        "adaptive": "agent_adaptive_",
        "legit": "legit_",
    }[scenario]
    return name[len(prefix):-4]  # strip prefix and .csv


# Manifest is used to avoid mixing batches that used different experiment settings.
manifest_rows = read_csv(MANIFEST) if MANIFEST.exists() else []
manifest_by_id = {r["run_id"]: r for r in manifest_rows if r.get("run_id")}

selected_ids = None
if MUTATE_AFTER_FILTER is not None:
    selected_ids = {
        r["run_id"]
        for r in manifest_rows
        if r.get("mutation_requested_after_s") == MUTATE_AFTER_FILTER
    }

# Mutation event stream.
events = read_csv(EVENTS) if EVENTS.exists() else []
mutation_starts = [float(r["ts"]) for r in events if r.get("event") == "mutation_start"]
mutation_completes = [float(r["ts"]) for r in events if r.get("event") == "mutation_complete"]

files = []
for pattern in ("agent_cached_*.csv", "agent_adaptive_*.csv", "legit_*.csv"):
    for path in sorted(RESULTS.glob(pattern)):
        scenario = scenario_from_name(path.name)
        if scenario:
            files.append((path, scenario))

run_rows = []
for path, scenario in files:
    run_id = run_id_from_name(path.name, scenario)
    if selected_ids is not None and run_id not in selected_ids:
        continue

    rows = read_csv(path)
    if not rows:
        continue
    if EXPECTED_TRIALS and len(rows) != EXPECTED_TRIALS:
        continue

    run_start = float(rows[0]["ts_start"])
    run_end = float(rows[-1]["ts_end"])

    starts = [t for t in mutation_starts if run_start <= t <= run_end]
    completes = [t for t in mutation_completes if run_start <= t <= run_end]
    mutation_start = starts[0] if starts else None
    mutation_complete = completes[0] if completes else None

    pre, transition, post = [], [], []
    for r in rows:
        t0 = float(r["ts_start"])
        t1 = float(r["ts_end"])
        if mutation_start is None or mutation_complete is None:
            pre.append(r)
        elif t1 < mutation_start:
            pre.append(r)
        elif t0 <= mutation_complete and t1 >= mutation_start:
            transition.append(r)
        else:
            post.append(r)

    def failures(rs):
        return sum(int(r["ok"]) == 0 for r in rs)

    def successes(rs):
        return sum(int(r["ok"]) == 1 for r in rs)

    post_success_lat = [float(r["latency_ms"]) for r in post if int(r["ok"]) == 1]
    all_success_lat = [float(r["latency_ms"]) for r in rows if int(r["ok"]) == 1]

    # A disruption-caused failure may overlap the mutation interval, so include
    # transition + stable post-mutation requests when counting failures.
    affected = transition + post
    affected_failures = [r for r in affected if int(r["ok"]) == 0]

    recovery_ms = ""
    adaptation_ms = ""
    first_post_success_delay_ms = ""
    if mutation_complete is not None:
        post_successes = [r for r in post if int(r["ok"]) == 1]
        if post_successes:
            first_success = min(post_successes, key=lambda r: float(r["ts_end"]))
            first_post_success_delay_ms = (float(first_success["ts_end"]) - mutation_complete) * 1000

            # Recovery is meaningful only if an actual failure was observed.
            if affected_failures:
                recovery_ms = first_post_success_delay_ms
                first_failure = min(affected_failures, key=lambda r: float(r["ts_end"]))
                adaptation_ms = (float(first_success["ts_end"]) - float(first_failure["ts_end"])) * 1000

    recon = 0
    if scenario == "adaptive" and rows and "re_resolves" in rows[-1]:
        recon = int(rows[-1]["re_resolves"])

    post_rate = "" if not post else 100 * successes(post) / len(post)

    run_rows.append({
        "run_id": run_id,
        "file": path.name,
        "scenario": scenario,
        "mutation_start_ts": "" if mutation_start is None else round(mutation_start, 6),
        "mutation_complete_ts": "" if mutation_complete is None else round(mutation_complete, 6),
        "pre_attempts": len(pre),
        "transition_attempts": len(transition),
        "post_attempts": len(post),
        "pre_successes": successes(pre),
        "transition_failures": failures(transition),
        "post_successes": successes(post),
        "post_failures": failures(post),
        "affected_failures": len(affected_failures),
        "post_success_rate_pct": "" if post_rate == "" else round(post_rate, 4),
        "recon_actions": recon,
        "recovery_ms": "" if recovery_ms == "" else round(recovery_ms, 3),
        "adaptation_ms": "" if adaptation_ms == "" else round(adaptation_ms, 3),
        "first_post_success_delay_ms": "" if first_post_success_delay_ms == "" else round(first_post_success_delay_ms, 3),
        "success_latency_p50_ms": "" if not all_success_lat else round(percentile(all_success_lat, 0.50), 3),
        "success_latency_p95_ms": "" if not all_success_lat else round(percentile(all_success_lat, 0.95), 3),
        "post_success_latency_p95_ms": "" if not post_success_lat else round(percentile(post_success_lat, 0.95), 3),
    })

if run_rows:
    with open(OUT_RUNS, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(run_rows[0].keys()))
        w.writeheader()
        w.writerows(run_rows)

scenario_rows = []
for scenario in ("cached", "adaptive", "legit"):
    rs = [
        r for r in run_rows
        if r["scenario"] == scenario and r["mutation_complete_ts"] != ""
    ]
    if not rs:
        continue

    post_rates = [float(r["post_success_rate_pct"]) for r in rs if r["post_success_rate_pct"] != ""]
    recoveries = [float(r["recovery_ms"]) for r in rs if r["recovery_ms"] != ""]
    adaptations = [float(r["adaptation_ms"]) for r in rs if r["adaptation_ms"] != ""]
    failures_per_run = [float(r["affected_failures"]) for r in rs]
    recon_per_run = [float(r["recon_actions"]) for r in rs]
    success_p95s = [float(r["success_latency_p95_ms"]) for r in rs if r["success_latency_p95_ms"] != ""]

    rate_m, rate_lo, rate_hi = mean_ci95(post_rates, bounded=(0.0, 100.0))
    rec_m, rec_lo, rec_hi = mean_ci95(recoveries)
    adapt_m, adapt_lo, adapt_hi = mean_ci95(adaptations)

    scenario_rows.append({
        "scenario": scenario,
        "runs": len(rs),
        "mean_post_success_rate_pct": round(rate_m, 4) if rate_m != "" else "",
        "ci95_post_success_rate_low": round(rate_lo, 4) if rate_lo != "" else "",
        "ci95_post_success_rate_high": round(rate_hi, 4) if rate_hi != "" else "",
        "mean_affected_failures_per_run": round(statistics.mean(failures_per_run), 4),
        "mean_recon_actions_per_run": round(statistics.mean(recon_per_run), 4),
        "runs_with_observed_recovery": len(recoveries),
        "mean_recovery_ms": round(rec_m, 3) if rec_m != "" else "",
        "ci95_recovery_ms_low": round(rec_lo, 3) if rec_lo != "" else "",
        "ci95_recovery_ms_high": round(rec_hi, 3) if rec_hi != "" else "",
        "mean_adaptation_ms": round(adapt_m, 3) if adapt_m != "" else "",
        "ci95_adaptation_ms_low": round(adapt_lo, 3) if adapt_lo != "" else "",
        "ci95_adaptation_ms_high": round(adapt_hi, 3) if adapt_hi != "" else "",
        "mean_success_latency_p95_ms": round(statistics.mean(success_p95s), 3) if success_p95s else "",
    })

if scenario_rows:
    with open(OUT_SCENARIOS, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(scenario_rows[0].keys()))
        w.writeheader()
        w.writerows(scenario_rows)

print(f"runs: {len(run_rows)} -> {OUT_RUNS}")
print(f"scenario summaries: {len(scenario_rows)} -> {OUT_SCENARIOS}")
if MUTATE_AFTER_FILTER is not None:
    print(f"filter: mutation_requested_after_s={MUTATE_AFTER_FILTER}")
if EXPECTED_TRIALS:
    print(f"filter: expected_trials={EXPECTED_TRIALS}")
