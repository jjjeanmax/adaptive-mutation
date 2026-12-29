"""Two local, retrospective timing controls. No data downloads or file writes."""
from collections import Counter
from datetime import datetime, timedelta
import hashlib
import json
from pathlib import Path
from statistics import median

HERE = Path(__file__).resolve().parent
GITLAB = (HERE.parents[1] / 'experiments' / 'article2-attack-state-lab-v02'
          / 'workflow_phase_link_public' / 'parallel_binding' / 'projection.json')
AZURE = HERE / 'external310.json'
MS = 10_000  # 100 ns ticks. Native GitLab offsets are integer seconds and microseconds.
LIMIT = 250 * MS


def require(condition):
    if not condition:
        raise ValueError('inconsistent timing archive')


def load(path, expected):
    raw = path.read_bytes().replace(b'\r\n', b'\n')
    require(hashlib.sha256(raw).hexdigest() == expected)
    return json.loads(raw)


def ticks(s):
    require(s.endswith('Z'))
    whole, _, digits = s[:-1].partition('.')
    dt = datetime.strptime(whole, '%Y-%m-%dT%H:%M:%S')
    require(len(digits) <= 7 and (not digits or digits.isdecimal()))
    seconds = (dt - datetime(1970, 1, 1)) // timedelta(seconds=1)
    return seconds * 10_000_000 + int(digits.ljust(7, '0'))


def elapsed(values):
    require(bool(values))
    return dict(n=len(values), before_start=sum(x < 0 for x in values),
                within_250ms=sum(0 <= x <= LIMIT for x in values),
                min_ms=min(values) / MS, median_ms=median(values) / MS,
                max_ms=max(values) / MS, excess_min_ms=(min(values) - LIMIT) / MS)


def azure():
    data = load(AZURE,'442d0bc708bce47add091e15f80a2813e7180b543a8cf52126dc6cca8867588b')
    require(data['columns'] == ['parent_local','order','startTime','finishTime',
                                'result','log.id','createdOn','lastChangedOn'])
    counts, results = Counter(), Counter()
    seen, jobs, rows = set(), set(), []
    for build, group in data['rows'].items():
        for parent, _, start, finish, status, log_id, created, modified in group:
            counts['tasks'] += 1
            if status == 'skipped':
                counts['skipped'] += 1
                continue
            if not (created and modified and log_id):
                counts['unmatched'] += 1
                continue
            require((build, log_id) not in seen)
            seen.add((build, log_id))
            jobs.add((build, parent))
            results[status] += 1
            t0, end, c, m = map(ticks,(start,finish,created,modified))
            require(t0 <= end and c <= m)
            rows.append((end - t0, c - t0, m - t0))
    ref = data['results']['all']
    require(all(ref[k] == counts[k] for k in ('tasks','skipped','unmatched')))
    require(results == ref['linked_outcomes'] and len(jobs) == ref['jobs_linked'])
    return dict(counts=counts, jobs=len(jobs), outcomes=results,
                created=elapsed([c for d,c,m in rows]),
                modified=elapsed([m for d,c,m in rows]),
                created_long=elapsed([c for d,c,m in rows if d >= LIMIT]),
                created_strictly_after_end=sum(c > d for d,c,m in rows))


def gitlab():
    data = load(GITLAB,'f1442315ec2578b49f4312a40c2e77be9e88a6b121480e56101697f4f56347eb')
    runs, jobs = set(), set()
    delays = []
    for config, group in data.items():
        for attempt, pipeline, tasks, *_ in group:
            key = (config, attempt, pipeline)
            require(key not in runs and len(tasks) == 4)
            runs.add(key)
            for job, begin_us, end_us, samples in tasks:
                require((key, job) not in jobs and begin_us < end_us and samples)
                jobs.add((key, job))
                earliest_us = min(samples) * 1_000_000
                require(earliest_us < end_us)
                delays.append((earliest_us - begin_us) * 10)
    return dict(configurations=len(data), runs=len(runs), first_sar=elapsed(delays),
                within_250ms_if_sar_1s_earlier=sum(0 <= x - 1000*MS <= LIMIT for x in delays))


if __name__ == '__main__':
    print(json.dumps(dict(azure=azure(),gitlab=gitlab()),indent=2))
