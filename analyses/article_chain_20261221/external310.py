"""Azure Pipelines, archived public task/log metadata only. No log text."""
import argparse
from collections import Counter, defaultdict
from datetime import datetime
import json
from pathlib import Path
import statistics
from urllib.request import urlopen


HERE = Path(__file__).with_suffix('.json')
BASE = 'https://dev.azure.com/dnceng-public/public/_apis/build/builds/'
BUILDS = (1749750, 1749587, 1749816)
D = 2_500_000  # 250 ms in 100 ns units. No claim about clock accuracy.


def require(ok, label):
    if not ok:
        raise ValueError(label)


def ticks(s):
    require(s.endswith('Z'), 'UTC timestamp expected')
    seconds, _, subs = s[:-1].partition('.')
    require(len(subs) <= 7 and (not subs or subs.isdigit()), 'precision')
    dt = datetime.strptime(seconds, '%Y-%m-%dT%H:%M:%S')
    day = dt.toordinal() * 86400
    return (day + dt.hour * 3600 + dt.minute * 60 + dt.second) * 10_000_000 + int(subs.ljust(7, '0'))


def metadata(build, endpoint):
    require(build in BUILDS and endpoint in ('timeline', 'logs'), 'metadata only')
    url = f'{BASE}{build}/{endpoint}?api-version=7.1'
    with urlopen(url, timeout=30) as reply:
        require(reply.geturl() == url and reply.headers.get_content_type() == 'application/json',
                'unexpected response')
        return json.loads(reply.read(3_000_000))


def sample(build):
    records = metadata(build, 'timeline')['records']
    cards = metadata(build, 'logs')['value']
    jobs = sorted(r['id'] for r in records if r['type'] == 'Job')
    parents = {job: i for i, job in enumerate(jobs, 1)}
    tasks = sorted((t for t in records if t['type'] == 'Task'), key=lambda t: t['id'])
    require(len(set(t['id'] for t in tasks)) == len(tasks), 'duplicate task')
    require(all(t['state'] == 'completed' and t['attempt'] == 1 for t in tasks), 'task status')
    require(all(t['lastModified'] == '0001-01-01T00:00:00' for t in tasks), 'lastModified changed')
    logs = {x['id']: x for x in cards}
    require(len(logs) == len(cards), 'duplicate card')
    rows = []
    for task in tasks:
        lid = task['log']['id'] if task['log'] else None
        card = logs.get(lid, {})
        rows.append([parents[task['parentId']], task['order'], task['startTime'],
                     task['finishTime'], task['result'], lid, card.get('createdOn'),
                     card.get('lastChangedOn')])
    return rows


def summary(values):
    return {'n': len(values), 'negative': sum(d < 0 for d in values),
            'zero_to_250_ms': sum(0 <= d <= D for d in values),
            'above_250_ms': sum(d > D for d in values),
            'median_ms': round(statistics.median(values) / 10000, 3) if values else None}


def score(snapshot):
    skipped = unmatched = total = 0
    by_job = defaultdict(list)
    assigned = set()
    outcomes = Counter()
    for build, rows in snapshot.items():
        for parent, order, start, end, result, lid, created, modified in rows:
            total += 1
            if result == 'skipped':
                skipped += 1
                continue
            if not created or not modified:
                unmatched += 1
                continue
            require((build, lid) not in assigned, 'log reuse')
            assigned.add((build, lid))
            outcomes[result] += 1
            by_job[build, parent].append((ticks(start), ticks(end), ticks(created), ticks(modified)))
    linked = [x for job in by_job.values() for x in job]
    adjacent = [(a, b) for job in by_job.values() for a, b in zip(sorted(job), sorted(job)[1:])]
    require(all(a[1] <= b[0] for a, b in adjacent), 'overlap')
    pairs = [(a, b) for a, b in adjacent if a[1] < b[0]]
    def by_borderline(col):
        # Conditional illustration only: combined interval error at most 10 ms.
        distances = [x[col] - x[1] for x in linked]
        return [sum(0 <= d - 100000 and d + 100000 <= D for d in distances),
                sum(d + 100000 >= 0 and d - 100000 <= D for d in distances)]
    return {'tasks': total, 'skipped': skipped, 'unmatched': unmatched, 'jobs_linked': len(by_job),
            'linked_outcomes': dict(outcomes), 'created_minus_finish': summary([x[2]-x[1] for x in linked]),
            'modified_minus_finish': summary([x[3]-x[1] for x in linked]),
            'modified_minus_created': summary([x[3]-x[2] for x in linked]),
            'strict_consecutive': len(pairs),
            'equal_consecutive': len(adjacent) - len(pairs),
            'sensitivity_created_10ms': by_borderline(2),
            'sensitivity_modified_10ms': by_borderline(3),
            'next_starts_before_creation': sum(b[0] < a[2] for a, b in pairs),
            'next_starts_before_last_change': sum(b[0] < a[3] for a, b in pairs)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--live', action='store_true', help='Compare against current metadata')
    modes.add_argument('--capture', action='store_true', help='Initial capture only')
    args = parser.parse_args()
    if args.capture or args.live:
        current = {str(b): sample(b) for b in BUILDS}
    if not args.capture:
        saved = json.loads(HERE.read_text(encoding='utf8'))
        rows = saved['rows']
        if args.live:
            require(current == rows, 'metadata changed')
    else:
        rows = current
    require(list(rows) == list(map(str, BUILDS)), 'selection')
    result = {k: score({k: v}) for k, v in rows.items()}
    result['all'] = score(rows)
    if args.capture:
        with HERE.open('x', encoding='utf8', newline='\n') as f:
            json.dump(dict(columns=['parent_local', 'order', 'startTime', 'finishTime',
                                    'result', 'log.id', 'createdOn', 'lastChangedOn'],
                           rows=rows, results=result), f, separators=(',', ':'))
            f.write('\n')
    else:
        require(result == saved['results'], 'stored calculation differs')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
