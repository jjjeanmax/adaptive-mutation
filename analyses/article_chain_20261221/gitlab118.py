"""Bound possible reuse after a CI job finishes. Local, pseudonymous metadata only."""
import hashlib
from itertools import combinations
import json
from pathlib import Path


HERE = Path(__file__).resolve().parent
SOURCE = (HERE.parents[1] / "experiments/article2-attack-state-lab-v02"
          / "workflow_phase_link_public/parallel_binding/projection.json")
DIGEST = "f1442315ec2578b49f4312a40c2e77be9e88a6b121480e56101697f4f56347eb"
US = 1_000_000
TTL = 250_000
JITTER = 1_000  # Sensitivity only, not a calibration of either clock.


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def envelope(end, start_other, end_other, margin=0):
    """Expand (+margin) or shrink (-margin) both intervals, keeping half-open ends."""
    lo = max(end, start_other) - margin
    hi = min(end + TTL, end_other) + margin
    return lo, max(lo, hi)


def union_length(parts):
    total = 0
    boundary = None
    for start, end in sorted(parts):
        if boundary is None or start >= boundary:
            total += end - start
        elif boundary < end:
            total += end - boundary
        boundary = end if boundary is None else max(boundary, end)
    return total


def counters():
    return dict(pairs=0, pairs_with_window=0, nested=0, runs_with_window=0,
                at_ttl_boundary=0, sum_pair_us=0, union_per_run_us=0,
                core_pairs=0, expanded_pairs=0, core_pair_us=0, expanded_pair_us=0,
                other_sar_marks_in_window=0, other_sar_marks_certain=0,
                other_sar_marks_possible=0, pairs_with_last_sar_window=0)


def analyse(groups):
    runs, ids = set(), set()
    earliest = latest = None
    out = dict(sequential=counters(), parallel=counters(), samples=0,
               jobs_with_sar_ttl_after_finish=0, runs_with_window=0, union_per_run_us=0)
    for scenario, rows in groups.items():
        seen = set()
        for iteration, run, jobs, *_ in rows:
            require(iteration not in seen and run not in runs, "repeated run")
            seen.add(iteration)
            runs.add(run)
            windows = {"sequential": [], "parallel": []}
            for job, start, end, samples in jobs:
                require(job not in ids, "repeated job")
                ids.add(job)
                require(type(start) is int and type(end) is int and
                        end - start > 2 * JITTER and start >= 0 and
                        start % JITTER == end % JITTER == 0, "job interval")
                require(samples and samples == sorted(set(samples)) and
                        all(type(t) is int and start <= t * US < end for t in samples),
                        "invalid SAR marks")
                lead, tail = samples[0] * US - start, end - samples[-1] * US
                earliest = lead if earliest is None else min(earliest, lead)
                latest = tail if latest is None else min(latest, tail)
                out["samples"] += len(samples)
                out["jobs_with_sar_ttl_after_finish"] += tail < TTL

            for a, b in combinations(sorted(jobs, key=lambda row: row[2]), 2):
                _, start, end, old_ticks = a
                _, next_start, next_end, next_ticks = b
                # Reject changes in end ordering or overlap class within the sensitivity range.
                require(next_end - end > 2 * JITTER and abs(next_start - end) > 2 * JITTER,
                        "unstable pair ordering")
                key = "sequential" if next_start >= end else "parallel"
                counts = out[key]
                counts["pairs"] += 1
                counts["nested"] += start > next_start
                counts["at_ttl_boundary"] += next_start == end + TTL
                left, right = envelope(end, next_start, next_end)
                low, high = envelope(end, next_start, next_end, -JITTER)
                early, late = envelope(end, next_start, next_end, JITTER)
                counts["core_pairs"] += low < high
                counts["expanded_pairs"] += early < late
                counts["core_pair_us"] += high - low
                counts["expanded_pair_us"] += late - early
                if left < right:
                    windows[key].append((left, right))
                    counts["pairs_with_window"] += 1
                    counts["sum_pair_us"] += right - left
                counts["pairs_with_last_sar_window"] += left < min(right, old_ticks[-1] * US + TTL)
                for t in next_ticks:
                    stamp = t * US
                    counts["other_sar_marks_in_window"] += left <= stamp < right
                    counts["other_sar_marks_certain"] += low <= stamp - US and stamp + US < high
                    counts["other_sar_marks_possible"] += early < late and early <= stamp + US and stamp - US < late
            for key, parts in windows.items():
                out[key]["runs_with_window"] += bool(parts)
                out[key]["union_per_run_us"] += union_length(parts)
            combined = windows["sequential"] + windows["parallel"]
            out["runs_with_window"] += bool(combined)
            out["union_per_run_us"] += union_length(combined)
    out.update(jobs=len(ids), runs=len(runs), min_start_to_first_sar_us=earliest,
               min_last_sar_to_end_us=latest)
    return out


def calculate():
    raw = SOURCE.read_bytes().replace(b"\r\n", b"\n")
    require(hashlib.sha256(raw).hexdigest() == DIGEST, "projection changed")
    groups = json.loads(raw)
    return dict(source="https://doi.org/10.5281/zenodo.17175371",
                projection_sha256_lf=DIGEST, ttl_us=TTL, job_sensitivity_us=JITTER,
                sar_sensitivity_us=US,
                scope="Conditional upper envelope after finish. No decisions, receipt times or incident labels.",
                total=analyse(groups),
                by_scenario={k: analyse({k: v}) for k, v in groups.items()})


if __name__ == "__main__":
    print(json.dumps(calculate(), indent=2, sort_keys=True))
