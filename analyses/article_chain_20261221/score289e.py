"""External time linkage. Inputs to the online matcher are delivered boundaries only."""
from collections import Counter
import json
from pathlib import Path
from capture289e import DEST, HERE, DAY, check, ms, save, sys


SCORES = HERE/'scores289e.json'
TRUTH = ((25613093674,4), (25691781302,1))   # Owner timeline, scoring only
DELAYS = (0,1,5,10,30,60)


class Timeline:
    """Track in-order observations from a trusted source with unique task keys."""
    def __init__(self):
        self.last = -1
        self.open = set()
        self.seen = set()

    def update(self, at, key, start):
        check(type(at) is int and at>=0 and at>=self.last and type(start) is bool)
        if start:
            check(key not in self.seen)
            self.seen.add(key)
            self.open.add(key)
        else:
            check(key in self.open)
            self.open.remove(key)
        self.last = at

    def snapshot(self, at):
        check(type(at) is int and at>=0 and at>self.last)
        return frozenset(self.open)


def prefix(jobs, times, field, lag, discard):
    # The simulation schedules observations. The observer never sees the schedule.
    events = []
    for job in jobs:
        key = job['run'],job['attempt']
        events.append((ms(job[field])+lag, key, True))
        if not discard:
            events.append((ms(job['closed'])+lag, key, False))
    queue = sorted(events,reverse=True)
    view = Timeline()
    out = {}
    for at in sorted(set(times)):
        while queue and queue[-1][0]<at:
            view.update(*queue.pop())
        # No within-tick precedence assumed.
        out[at] = None if queue and queue[-1][0]==at else view.snapshot(at)
    return out


def retrospective(jobs, at, field):
    if any(at in (ms(row[field]),ms(row['closed'])) for row in jobs):
        return None
    return frozenset((r['run'],r['attempt']) for r in jobs if ms(r[field])<at<ms(r['closed']))


def summary(choices, ref):
    cell = Counter()
    for candidate,target in zip(choices,ref,strict=True):
        cell['n'] += 1
        if candidate is None:
            cell['tie'] += 1
        elif not candidate:
            cell['missing'] += 1
        elif len(candidate)>1:
            cell['ambiguous'] += 1
        elif target in candidate:
            cell['consistent'] += 1
        else:
            cell['wrong'] += 1
    return dict(cell)


def score(data):
    jobs = data['jobs']
    check(len(jobs)==len({(j['run'],j['attempt']) for j in jobs})==len({j['job'] for j in jobs}))
    check(all(ms(j['created'])<=ms(j['started'])<=ms(j['active'])<ms(j['closed']) for j in jobs))
    check(set(data['created_day'])=={j['run'] for j in jobs if j['created'][:10]==DAY})
    check(all(len(p)==2 and ms(p[0])<ms(p[1]) for p in data['receipts']))
    waves = [list(map(ms,group)) for group in zip(*data['receipts'],strict=True)]
    check(len(waves)==2 and max(waves[0])<min(waves[1]))
    check(len(waves[0])==len(waves[1])==42)
    times = waves[0]+waves[1]
    result = {}
    for name,pool in [('day',[j for j in jobs if j['run'] in data['created_day']]),('wide',jobs)]:
        check(pool)
        for field in ('started','active'):
            actual = [retrospective(pool,t,field) for t in times]
            for delay,discard in [(d,False) for d in DELAYS]+[(0,True)]:
                views = prefix(pool,times,field,1000*delay,discard)
                choices = [views[t] for t in times]
                if not delay and not discard:
                    check(choices==actual)
                ref = [k for k,group in zip(TRUTH,waves,strict=True) for _ in group]
                group = name+'/'+field+'/'+('no_stop' if discard else str(delay))
                result[group] = dict(total=summary(choices,ref),
                                     first=summary(choices[:42],ref[:42]),
                                     second=summary(choices[42:],ref[42:]))
    return dict(created_day=len(data['created_day']),created_wide=len({j['run'] for j in jobs}),
                attempts=len(jobs), one_incident=True, packages=len(data['receipts']),
                groups=result,phase_accuracy=None,autonomy=None,receipt_delay_measured=None)


if __name__=='__main__':
    data = json.loads(DEST.read_text('utf8'))
    save(SCORES,score(data),sys.argv[1:])
