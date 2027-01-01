"""Google Borg trace 2011 v2, CC BY 4.0. In-memory, aggregate timing only."""
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
import gzip
from hashlib import sha256
import io
import json
from pathlib import Path
from statistics import median
from urllib.request import urlopen


ROOT = "https://storage.googleapis.com/clusterdata-2011-2/"


def fetch(kind):
    key = kind + "_events/part-00003-of-00500.csv.gz"
    with urlopen(ROOT + key, timeout=20) as response:
        raw = response.read(2_000_001)
    if len(raw) > 2_000_000:
        raise ValueError("unexpected part size")
    groups = defaultdict(list)
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
        for line in stream:
            row = line.split(b",")
            if row[1]:
                raise ValueError("missing info signal")
            if kind == "job":
                groups[row[2]].append((int(row[0]), int(row[3])))
            else:
                groups[row[2]].append((int(row[0]), int(row[5]), row[3], row[4]))
    return groups, sha256(raw).hexdigest()


def single(rows):
    return ([r[1] for r in rows] == [0, 1, 4]
            and rows[0][0] < rows[1][0] < rows[2][0])


def eligible(job_rows, task_rows):
    tasks = defaultdict(list)
    for r in task_rows:
        tasks[r[2]].append(r)
    if len(tasks) < 2:
        return "singleton", []
    if any(not single(v) or not v[1][3] or v[1][3] != v[2][3]
           for v in tasks.values()):
        return "task_history_excluded", []
    if any(any(j[0] > t[0] for j, t in zip(job_rows[:2], v[:2]))
           or v[2][0] > job_rows[2][0] for v in tasks.values()):
        return "out_of_bounds", []
    return "retained", [(v[1][0], v[2][0], v[2][3]) for v in tasks.values()]


def summary(values):
    return dict(n=len(values), lo=min(values), median=median(values), hi=max(values))


def analyze(jobs, tasks):
    counts = Counter(jobs=len(jobs), jobs_with_task_history=len(jobs.keys() & tasks.keys()),
                     job_rows=sum(map(len, jobs.values())), task_rows=sum(map(len, tasks.values())))
    final_gap, active_tail, last_end, stale = [], [], [], []
    by_job = []
    for k, rows in jobs.items():
        if not single(rows):
            continue
        counts["clean_jobs"] += 1
        state, parts = eligible(rows, tasks[k])
        counts[state] += 1
        if not parts:
            continue
        first = min(t for _, t, _ in parts)
        last = max(t for _, t, _ in parts)
        closed = rows[2][0]
        just_done = {m for _, t, m in parts if t == first}
        active = [(t-first, m in just_done) for s, t, m in parts if s < first < t]
        counts["tasks"] += len(parts)
        counts["jobs_with_active_sibling"] += bool(active)
        counts["jobs_with_active_sibling_at_250ms"] += any(t > 250000 for t, _ in active)
        counts["tasks_ending_first"] += sum(t == first for _, t, _ in parts)
        counts["scheduled_at_or_after_first"] += sum(s >= first for s, _, _ in parts)
        counts["active_same_machine"] += sum(same for _, same in active)
        counts["jobs_same_machine"] += any(same for _, same in active)
        counts["tasks_with_250ms_each_side"] += sum(
            s < first - 250000 and t > first + 250000 for s, t, _ in parts)
        counts["jobs_with_250ms_each_side"] += any(
            s < first - 250000 and t > first + 250000 for s, t, _ in parts)
        earliest = min(s for s, _, _ in parts)
        latest = max(s for s, _, _ in parts)
        choices = Counter(m for _, _, m in parts)
        for label, probe in (("earliest", earliest), ("latest", latest)):
            candidates = [t for s, t, _ in parts if s == probe]
            counts[label+"_tied"] += len(candidates) > 1
            counts[label+"_correct"] += candidates == [first]
        counts["unique_first_machine"] += sum(choices[m] == 1 for m in just_done)
        by_job.append((len(parts), len(active), sum(t > 250000 for t, _ in active),
                       sum(closed-t > 250000 for _, t, _ in parts)))
        counts["largest_task_group"] = max(counts["largest_task_group"], len(parts))
        final_gap.append(closed-last)
        last_end.append(last-first)
        active_tail.extend(t for t, _ in active)
        stale.extend(closed-t for _, t, _ in parts)
    if counts["tasks"] != (counts["tasks_ending_first"] + len(active_tail)
                            + counts["scheduled_at_or_after_first"]):
        raise ValueError("task partition")
    rest = [v for v in by_job if v[0] < counts["largest_task_group"]]
    without_largest = dict(zip(("tasks", "active", "active_after_250ms", "stale_after_250ms"),
                               map(sum, zip(*rest))))
    without_largest["jobs"] = len(rest)
    return dict(counts=dict(counts), after_first_active_us=summary(active_tail),
                without_largest=without_largest,
                first_to_last_us=summary(last_end), last_to_job_end_us=summary(final_gap),
                task_to_job_end_us=summary(stale),
                active_after_250ms=sum(t > 250000 for t in active_tail),
                stale_after_250ms=sum(t > 250000 for t in stale))


def main():
    with ThreadPoolExecutor(max_workers=2) as pool:
        (jobs, j), (tasks, t) = pool.map(fetch, ["job", "task"])
    out = analyze(jobs, tasks)
    out["sha256"] = dict(job=j, task=t)
    path = Path(__file__).with_suffix(".json")
    if path.exists() and json.loads(path.read_text(encoding="utf-8")) != out:
        raise ValueError("aggregate or source changed")
    print(json.dumps(out, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
