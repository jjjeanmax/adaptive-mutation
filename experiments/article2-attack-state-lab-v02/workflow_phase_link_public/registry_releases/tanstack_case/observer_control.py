"""Exercise the project's phase observer on the four registered production job lifetimes.

The public registry supplies a publication time but no authenticated, timely task-purpose
assertion to this observer. Release verdicts and later job outcomes are never inputs.
"""
import argparse
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from workflow_phase_review.evaluate import evaluate
from workflow_phase_review.task_replay import replay


HERE = Path(__file__).resolve().parent
SECOND = 1_000_000_000
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def utc_ns(value):
    dt = datetime.fromisoformat(value)
    if dt.utcoffset() != timedelta(0):
        raise ValueError("expected an explicit UTC time")
    delta = dt - EPOCH
    return (delta.days * 86400 + delta.seconds) * SECOND + delta.microseconds * 1000


def pin(path, obj):
    data = json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    path.write_bytes(data)
    return sha256(data).hexdigest()


def run():
    data = json.loads((HERE / "result.json").read_bytes())
    # Repository, workflow run, attempt and job describe CI execution, not a human identity.
    roster = []
    job_ids = set()
    for release in data["releases"]:
        job = release["attempt"]
        task = str(job["job_id"])
        start = utc_ns(job["job_started_at"])
        end = utc_ns(job["job_completed_at"])
        if task in job_ids or end - start <= SECOND:
            raise ValueError("duplicate or insufficiently observed job")
        job_ids.add(task)
        roster.append({
            "binding": ["TanStack/router", str(job["run_id"]), str(job["number"]),
                        "release-workflow", "GitHub/UTC"],
            "task_id": task, "origin_ns": start, "period_ns": SECOND,
            "tick_count": (end - start - 1) // SECOND, "end_ns": end,
        })
    with TemporaryDirectory() as temp:
        folder = Path(temp)
        roster_hash = pin(folder / "roster.json", roster)
        manifest_hash = pin(folder / "observations.json", {
            "profile": "Lab02-task-observer-input/1", "roster_sha256": roster_hash,
            "sources": {}, "online_evidence": {},
        })
        predictions = list(replay(folder, manifest_hash))
    scores = evaluate(roster, predictions, [], timing_mode="retrospective", task_bound=True)
    stats = scores["by_context"]["all"]
    return {
        "study": "retrospective applicability control, no operational purpose feed",
        "unit": "one-second analysis grid strictly inside the four recorded job intervals",
        "recorded_jobs": len(job_ids),
        "roster_sha256": roster_hash,
        "observer_input_manifest_sha256": manifest_hash,
        "eligible_observation_receipts": 0,
        "ticks": stats["enrolled_ticks"], "answers": stats["recorded_ticks"],
        "singleton_answers": stats["singleton"], "ambiguous_answers": stats["ambiguous"],
        "full_six_candidate_sets": sum(len(row["phases"]) == 6 for row in predictions),
        "independent_known_phase_ticks": stats["known_phase_ticks"],
        "accuracy_on_known_phases": stats["singleton_accuracy_all_known"],
        "historical_delivery_delay": None,
        "per_job": [{"task_id": job["task_id"], "ticks": job["tick_count"]} for job in roster],
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    measured = run()
    if args.check and measured != json.loads((HERE / "observer_result.json").read_bytes()):
        raise SystemExit("observer result differs")
    print(json.dumps(measured, allow_nan=False, indent=2))
