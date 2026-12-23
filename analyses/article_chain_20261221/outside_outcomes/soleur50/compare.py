"""Anonymous workflow equality and time-cut checks. No workflow logs or network."""
from collections import defaultdict
from datetime import datetime
import json
from pathlib import Path


def load():
    return json.loads(Path(__file__).with_name('events.json').read_text(encoding='utf-8'))


def time(stamp):
    return datetime.strptime(stamp, '%Y-%m-%dT%H:%M:%SZ')


def require(condition):
    if not condition:
        raise ValueError('inconsistent temporal or task metadata')


def groups(data):
    require((data['repository'], data['workflow'], data['event'], data['period']) ==
            (1143547205, 278767383, 'workflow_dispatch', ['2026-11-29','2026-12-12']))
    rows = data['runs']
    require(sorted(r['run_number'] for r in rows) == list(range(93,99)))
    seen = set()
    jobs = set()
    by_start = defaultdict(list)
    by_finish = defaultdict(list)
    for r in rows:
        number = r['run_number']
        require(r['id'] not in seen and r['run_attempt'] == 1)
        seen.add(r['id'])
        begin, active, end = [time(r[k]) for k in ('created_at','run_started_at','updated_at')]
        require(datetime(2026,11,29) <= begin < datetime(2026,12,13))
        require(begin <= active <= end and len(r['jobs']) == 2)
        entry = tuple(r[k] for k in ('account','initiator','branch','path','run_attempt'))
        by_start[entry].append(number)
        profile = []
        for job, start, finish, status, name, steps, sequence in r['jobs']:
            require(job not in jobs and active <= time(start) <= time(finish) <= end)
            jobs.add(job)
            require(status == 'success' and len(sequence) > 0 and set(sequence) <= {'+','-'})
            profile.append((status,name,steps,sequence))
        by_finish[entry, r['conclusion'], tuple(profile)].append(number)
    return dict(start=sorted(sorted(v) for v in by_start.values()),
                final=sorted(sorted(v) for v in by_finish.values()))


def compare(data):
    # Build both projections before reading the reports. The latter projection
    # includes future evidence and can only be used as a retrospective check.
    partitions = groups(data)
    runs = {r['id']:r for r in data['runs']}
    references = {}
    for source in data['reports']:
        rid = source['run']
        require(rid in runs and rid not in references)
        row = runs[rid]
        require(source['label'] in ('reported_approved','reported_unauthorized'))
        before = source['before']
        begin = time(row['created_at'])
        end = time(row['updated_at'])
        observed = time(source['recorded'])
        require(before and len({c[0] for c in before}) == len(before))
        last = max(time(c[1]) for c in before)
        require(last < begin)
        references[rid] = dict(
            number=row['run_number'], report=source['label'],
            earlier_comments=len(before), last_prior_s=int((begin-last).total_seconds()),
            start_to_report_s=int((observed-begin).total_seconds()),
            status_to_report_s=int((observed-end).total_seconds()),
            available_before_start=observed < begin, available_before_update=observed < end,
            same_account=source['account']==row['account'])
    require(len(references)==2)
    return dict(partitions=partitions, linked=references,
                unclassified=sorted(r['run_number'] for i,r in runs.items() if i not in references))


if __name__ == '__main__':
    print(json.dumps(compare(load()), indent=2))
