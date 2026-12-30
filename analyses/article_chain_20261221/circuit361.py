"""Exploratory timing at 44 upload steps. Read public metadata only."""
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).absolute().parent))
from circuit357 import CASES, STEPS, delta, get

DELAYS = (0, 1, 30, 60, 150)


def recorded(pr, run, rev):
    rows = get(f'issues/{pr}/timeline')
    approvals = [r['submitted_at'] for r in rows if r.get('event') == 'reviewed'
                 and r.get('state') == 'approved' and r.get('commit_id') == rev
                 and r.get('author_association') in ('OWNER', 'MEMBER')]
    # This is an upper bound on past publication of an approval event,
    # never evidence that a grant remained effective or reached the monitor.
    first = min(approvals, default=None)
    record = get(f'actions/runs/{run}/jobs')
    jobs = record['jobs']
    assert len(jobs) == record['total_count'] == len({j['id'] for j in jobs}) == 4
    assert len({j['run_attempt'] for j in jobs}) == 1
    gaps = []
    for job in jobs:
        assert job['head_sha'] == rev and job['run_id'] == run
        ticks = [job['started_at']]
        for name in STEPS:
            step, = [s for s in job['steps'] if s['name'] == name]
            assert step['conclusion'] == 'success'
            ticks.extend((step['started_at'], step['completed_at']))
        ticks.append(job['completed_at'])
        assert all(ticks) and ticks == sorted(ticks)
        if first:
            gaps.append(tuple(delta(t, first) for t in (ticks[0], ticks[3], ticks[5])))
    return sorted(j['name'] for j in jobs), sorted(gaps, key=lambda x:x[2])


def summary(groups):
    counts = {}
    for padding in (0, 1):
        for lag in DELAYS:
            available = [[sum(x[i] > lag + padding for x in group) for i in range(3)]
                         for group in groups]
            start, build, upload = zip(*available)
            counts[f'{padding}+{lag}'] = dict(start=sum(start), build=sum(build),
                upload=sum(upload), all_four=upload.count(4), any_four=len(groups)-upload.count(0),
                missed_if_first=sum(x for x in upload if x != 4),
                extra_if_last=sum(4-x for x in upload if x))
    return dict(versions=len(groups), jobs=4*len(groups), counts=counts)


if __name__ == '__main__':
    data = [recorded(*case) for case in CASES]
    assert all(names == data[0][0] for names, gaps in data)
    print(json.dumps(dict(gaps={pr:gaps for (pr,_,_),(_,gaps) in zip(CASES,data) if gaps},
        control=summary([data[0][1]]), affected=summary([g for _,g in data[1:]]))))
