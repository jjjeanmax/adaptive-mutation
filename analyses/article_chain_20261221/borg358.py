"""Reassignment of a real Borg task, with controlled ordering of status delivery.

No disk cache. Print aggregates only. See BORG358.md for scope and provenance.
"""
import csv
import gzip
import hashlib
import io
import json
from collections import Counter, defaultdict
from urllib.request import Request, urlopen


ROOT = "https://storage.googleapis.com/clusterdata-2011-2/"
STOP = {2, 3, 4, 5, 6}
END_US = 6_700_000_000
BYTE_LIMIT = 32_000_001


def fetch(name, part, length=None):
    uri = f"{ROOT}{name}/part-{part:05d}-of-00500.csv.gz"
    headers = {"Range": f"bytes=0-{length-1}"} if length else {}
    with urlopen(Request(uri, headers=headers), timeout=55) as resp:
        if length and (resp.status != 206 or not resp.headers.get(
                "Content-Range", "").startswith(f"bytes 0-{length-1}/")):
            raise ValueError("the metadata server did not honor the range")
        raw = resp.read(length or 8_000_001)
        if len(raw) != (length or int(resp.headers["Content-Length"])):
            raise ValueError("input length changed")
    return raw


def records(data):
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
        yield from csv.reader(io.TextIOWrapper(stream, encoding="ascii"))


def first_complete(rows):
    """First consecutive schedule, end, resubmission, schedule, end."""
    if any(x[0] >= y[0] for x, y in zip(rows, rows[1:])):
        return None
    for i in range(len(rows) - 4):
        a, b, c, d, e = rows[i:i+5]
        if (a[1] == d[1] == 1 and c[1] == 0 and b[1] in STOP and e[1] in STOP
                and a[2] and d[2] and a[2] == b[2] and d[2] == e[2]):
            return a, b, d, e
    return None


def resolve(hosts, report_host, rule):
    """No clock, sequence number, exit status or truth is exposed."""
    if rule == "older":
        return 0
    if rule == "newer":
        return 1
    allowed = [i for i, host in enumerate(hosts)
               if report_host is not None and host == report_host]
    if not allowed or rule == "unique_host" and len(allowed) != 1:
        return None
    if rule == "older_host":
        return allowed[0]
    if rule in ("newer_host", "unique_host"):
        return allowed[-1]
    raise ValueError(rule)


def score(pairs):
    # Two distinct trials. Both end reports are delayed until both dispatches
    # are visible. Only one report is supplied per trial, with no prior report.
    result = {}
    for rule in ("older", "newer", "older_host", "newer_host", "unique_host"):
        counts = {}
        for label, index in (("earlier_end", 0), ("later_end", 1)):
            ok = wrong = abstain = 0
            for a, b, d, e in pairs.values():
                pred = resolve((a[2], d[2]), (b[2], e[2])[index], rule)
                ok += pred == index
                abstain += pred is None
                wrong += pred is not None and pred != index
            counts[label] = dict(correct=ok, wrong=wrong, abstain=abstain)
        result[rule] = counts
    return result


def events(part):
    data = fetch("task_events", part)
    tasks, missing = defaultdict(list), set()
    for ts, miss, job, idx, host, kind, *_ in records(data):
        if miss:
            missing.add((job, idx))
        tasks[job, idx].append((int(ts), int(kind), host))
    repeated = [[x[2] for x in rows if x[1] == 1] for rows in tasks.values()]
    pairs = {k: p for k, v in tasks.items()
             if k not in missing and (p := first_complete(v))}
    same = {k for k, (a, _, d, _) in pairs.items() if a[2] == d[2]}
    results = dict(
        sha256=hashlib.sha256(data).hexdigest(),
        rows=sum(map(len, tasks.values())), keys=len(tasks), missing_keys=len(missing),
        rescheduled_keys=sum(len(v) >= 2 for v in repeated),
        moved_keys=sum(len(set(v)) >= 2 for v in repeated),
        reused_machine_keys=sum(len(set(v)) < len(v) for v in repeated),
        eligible=len(pairs), jobs=len({k[0] for k in pairs}),
        same_machine=len(same), same_machine_jobs=len({k[0] for k in same}),
        same_machine_and_status=sum(pairs[k][1][1] == pairs[k][3][1] for k in same),
        same_machine_and_status_jobs=len({k[0] for k in same
                                           if pairs[k][1][1] == pairs[k][3][1]}),
        largest_job=max(Counter(k[0] for k in pairs).values()),
        status_pairs=dict(sorted(Counter(f"{b[1]}-{e[1]}"
                                  for _, b, _, e in pairs.values()).items())),
        simulated_delivery=score(pairs))
    return results, pairs, {k[0] for k in tasks}


def usage(pairs):
    # Keep only complete pairs with observable activity inside the prefix.
    # The trace does not say on which side of a boundary CPU was consumed.
    data = fetch("task_usage", 1, BYTE_LIMIT)
    cohort = {k: v for k, v in pairs.items() if v[3][0] <= END_US}
    seen = defaultdict(set)
    crossings, after, ambiguous = set(), set(), set()
    counts = Counter()
    n = 0
    cutoff_reached = False
    for start, end, job, idx, host, cpu, *_ in records(data):
        if int(start) >= END_US:
            cutoff_reached = True
            break
        n += 1
        key = job, idx
        if key not in cohort or not cpu or not float(cpu) > 0:
            continue
        s, t = int(start), int(end)
        a, b, d, e = cohort[key]
        if not s < t <= END_US:
            continue
        if a[0] <= s and t <= e[0] and host in (a[2], d[2]):
            windows = ((a, b), (d, e))
            candidates = [i for i, (x, y) in enumerate(windows)
                          if s < y[0] and x[0] < t]
            compatible = [i for i in candidates if windows[i][0][2] == host]
            counts["in_envelope"] += 1
            counts[f"time_candidates_{len(candidates)}"] += 1
            counts[f"with_host_candidates_{len(compatible)}"] += 1
            if len(candidates) == 2 and compatible == [0]:
                counts["both_intervals_but_only_older_host"] += 1
        for i, (opened, closed) in enumerate(((a, b), (d, e))):
            if host == opened[2] and opened[0] <= s and t <= closed[0]:
                seen[key].add(i)
        # A report covers more than one candidate attempt interval. Count
        # both candidate intervals from the event stream before using host.
        if host == a[2] and a[0] <= s < b[0] < t:
            crossings.add(key)
            if host != d[2] and d[0] < t:
                after.add(key)
            if d[0] < t:
                ambiguous.add(key)
    if not n or not cutoff_reached:
        raise ValueError("incomplete measurement window")
    return dict(sha256_prefix=hashlib.sha256(data).hexdigest(), bytes=len(data),
                end_us=END_US, rows_before_cut=n, eligible=len(cohort),
                positive_interval_inside_both=sum(len(v) == 2 for v in seen.values()),
                interval_counts=dict(counts),
                spanning_old_end=len(crossings), spanning_two_attempts=len(ambiguous),
                spanning_new_assignment_other_host=len(after),
                spanning_new_assignment_other_host_jobs=len({k[0] for k in after}),
                both_attempts_corroborated_and_crossing=sum(len(seen[k]) == 2 for k in after))


def owner_example():
    # Directly identified in the provider's "Known anomalies" section.
    data = fetch("job_events", 6)
    rows = [r for r in records(data) if r[2] == "6253771429"]
    if [r[3] for r in rows] != ["0", "1", "3", "0", "1", "4"]:
        raise ValueError("the provider's case no longer matches")
    return dict(sha256=hashlib.sha256(data).hexdigest(),
                rows=len(rows), gap_us=int(rows[3][0]) - int(rows[2][0]),
                varying_columns=[i+1 for i, col in enumerate(zip(*rows))
                                 if len(set(col)) > 1])


def main():
    first, a, earlier_jobs = events(1)
    second, b, _ = events(2)
    unseen = {k: v for k, v in b.items() if k[0] not in earlier_jobs}
    result = dict(part1=first, part2=second, usage1=usage(a),
                  documented_reconfiguration=owner_example(),
                  shared_keys=len(a.keys() & b.keys()),
                  shared_jobs=len({k[0] for k in a} & {k[0] for k in b}),
                  part2_jobs_absent_from_part1=dict(
                      eligible=len(unseen), jobs=len({k[0] for k in unseen}),
                      largest_job=max(Counter(k[0] for k in unseen).values()),
                      simulated_delivery=score(unseen)))
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
