"""One fixed day of completed OpenTelemetry CI jobs. No row-level output or cache."""

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
from gzip import decompress
from hashlib import sha256
import json
from pathlib import Path
from statistics import median
from urllib.request import urlopen


REPO = "open-telemetry/shared-workflows"
REV = "36b36ebd32b52d8a36f01576f6ecf947c4c54f75"
DAY = "2026-12-21"
FOLDER = f"jobs/date={DAY}"
FILES, BYTES = 24, 3951532
IDS = ("repository_id", "run_id", "run_attempt", "job_id")
TIMES = ("run_created_at", "job_created_at", "job_started_at", "job_completed_at", "collected_at")
OUTCOMES = {"success", "failure", "cancelled", "neutral", "skipped", "timed_out",
            "action_required", "stale", "startup_failure"}
EVENTS = {"pull_request", "pull_request_target", "push", "workflow_dispatch", "workflow_call",
          "workflow_run", "schedule", "repository_dispatch", "merge_group", "issue_comment",
          "pull_request_review", "release", "create", "delete", "issues"}


def records(digest):
    url = f"https://api.github.com/repos/{REPO}/contents/{FOLDER}?ref={REV}"
    with urlopen(url, timeout=30) as f:
        listing = json.load(f)
    if (len(listing) != FILES or sum(x["size"] for x in listing) != BYTES
            or len({x["name"] for x in listing}) != FILES):
        raise ValueError("unexpected directory")
    for x in sorted(listing, key=lambda a: a["name"]):
        if x["type"] != "file" or not x["name"].endswith(".jsonl.gz") or "/" in x["name"]:
            raise ValueError("unexpected file")
        with urlopen(f"https://raw.githubusercontent.com/{REPO}/{REV}/{FOLDER}/{x['name']}",
                     timeout=45) as f:
            data = f.read(x["size"] + 1)
        if len(data) != x["size"]:
            raise ValueError("incomplete collection")
        digest.update(data)
        for line in decompress(data).splitlines():
            yield json.loads(line)


def time_utc(raw):
    t = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    if t.utcoffset() is None:
        raise ValueError("missing timezone")
    return t.astimezone(timezone.utc)


def summary(deltas):
    if not deltas:
        return None
    return {"min": min(deltas), "median": median(deltas), "max": max(deltas)}


def timing(rows):
    # Each row has (start, run_id, job_id, event, outcome, creation, completion, finalization).
    windows = Counter()
    queue, lag = [], []
    for start, _, _, _, _, creation, end, collected in rows:
        queue.append((start - creation).total_seconds())
        lag.append((collected - end).total_seconds())
        if collected < start:
            windows["before_start"] += 1
        elif collected < end:
            windows["during"] += 1
        elif collected == end:
            windows["at_end"] += 1
        else:
            windows["after_end"] += 1
    return {
        "n": len(rows),
        "started_other_day": sum(r[0].date().isoformat() != DAY for r in rows),
        "creation_to_start_s": summary(queue),
        "completion_to_collection_s": summary(lag),
        "collection": {k: windows[k] for k in ("before_start", "during", "at_end", "after_end")},
        "outcomes": dict(Counter(r[4] for r in rows)),
    }


def analyze(source):
    stats = Counter()
    unique = {}
    for item in source:
        stats["rows"] += 1
        key = tuple(item.get(k) for k in IDS)
        if any(type(n) is not int or n <= 0 for n in key):
            stats["bad_identity"] += 1
        elif key in unique:
            if unique[key] is not None:
                stats["duplicate_rows"] += 1
            unique[key] = None
            stats["duplicate_rows"] += 1
        else:
            unique[key] = item

    groups = defaultdict(list)
    for (repo, run, attempt, job), item in unique.items():
        if item is None:
            continue
        if attempt != 1:
            stats["retry"] += 1
            continue
        labels = item.get("runner_labels")
        outcome = item.get("job_conclusion")
        if (type(item.get("workflow_id")) is not int or item["workflow_id"] <= 0
                or type(item.get("from_fork")) is not bool
                or not isinstance(labels, list) or not labels
                or not all(isinstance(s, str) and s.strip() for s in labels)
                or not all(isinstance(item.get(s), str) and item[s].strip()
                           for s in ("event", "head_sha", "job_name"))
                or item.get("runner_assigned") is not True):
            stats["missing_fields"] += 1
            continue
        if outcome not in OUTCOMES:
            stats["unknown_outcome"] += 1
            continue
        try:
            requested, created, start, end, collected = (time_utc(item[k]) for k in TIMES)
        except (ValueError, KeyError, TypeError, AttributeError):
            stats["missing_time"] += 1
            continue
        if requested > created or created > start or start > end:
            stats["invalid_order"] += 1
            continue
        if created == start:
            stats["same_creation_start"] += 1
            continue
        key = (repo, item["workflow_id"], item["head_sha"], item["job_name"],
               tuple(sorted(labels)), item["from_fork"])
        groups[key].append((start, run, job, item["event"], outcome, created, end, collected))
        stats["eligible"] += 1

    paired = []
    versions, launches = set(), set()
    triggers, outcomes = Counter(), Counter()
    distinct_events = matching = 0
    for key, rows in groups.items():
        rows.sort()
        a = rows[0]
        if len({r[3] for r in rows}) > 1:
            distinct_events += 1
        b = next((r for r in rows if r[3] != a[3] and r[1] != a[1]), None)
        if b is None:
            continue
        versions.add((key[0], key[2]))
        launches.add((key[0], a[1], b[1]))
        matching += int(a[4] == b[4])
        paired.extend((a, b))
        triggers[" -> ".join(r[3] if r[3] in EVENTS else "other" for r in (a, b))] += 1
        outcomes[a[4] + " -> " + b[4]] += 1
    counts = ("rows", "bad_identity", "duplicate_rows", "retry", "missing_fields",
              "unknown_outcome", "missing_time", "invalid_order", "same_creation_start", "eligible")
    return {
        "filter": {k: stats[k] for k in counts},
        "eligible": timing([r for group in groups.values() for r in group]),
        "groups": len(groups),
        "groups_multiple_events": distinct_events,
        "pair_count": len(paired) // 2,
        "paired_repositories": len({v[0] for v in versions}),
        "paired_repository_versions": len(versions),
        "paired_run_pairs": len(launches),
        "same_outcome": matching,
        "events_in_start_order": dict(triggers),
        "outcomes_in_start_order": dict(outcomes),
        "paired": timing(paired),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fetch", action="store_true", required=True, help="read fixed public files")
    parser.add_argument("--verify", action="store_true", help="compare against saved aggregates")
    args = parser.parse_args()
    digest = sha256()
    result = analyze(records(digest))
    result["source"] = {"revision": REV, "day": DAY, "files": FILES, "bytes": BYTES,
                        "sha256_concatenated_gzip_in_name_order": digest.hexdigest()}
    if args.verify and result != json.loads(Path(__file__).with_suffix(".json").read_text("utf-8")):
        raise SystemExit("aggregates differ")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
