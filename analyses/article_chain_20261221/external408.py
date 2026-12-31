"""Aggregate public retrospective CI metadata only. See EXTERNAL408.md for layout.

No job is classified as malicious or routine. Joins are supplied by collector.
Times are integer seconds. Creation is not a measurement of delivery.
"""
from collections import Counter
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from overlap407 import overlaps


def check(ok):
    if not ok:
        raise ValueError('inconsistent observation set')


def audit(data):
    starts, approvals, rows = data
    check(len(starts) == len(approvals) == 6)
    attempts = set()
    grouped = {k:Counter() for k in ('pr','incident','comparison','push')}
    windows = {k:[] for k in ('incident','comparison')}
    counts, by_request = Counter(), Counter()
    seen = set()
    for header, children in rows:
        i, run, latest, revision, kind, same, close, created, attempt, begin = header
        key = i, run, attempt
        check(i in range(6) and key not in attempts and kind in (0,1,2))
        check(attempt == 1 or (i,run,attempt-1) in attempts)
        attempts.add(key)
        if attempt == 1:
            check((i,run) not in seen)
            seen.add((i,run))
            counts.update(flows=1, pr_flows=int(kind != 0),
                          inside_flows=int(bool(kind) and 0 < created < close),
                          empty=int(not children))
        for assigned, start, end, first, skipped, cancelled, runner, prior in children:
            counts.update(rows=1, latest=latest)
            check(bool(runner) == (first is not None))
            targets = ('pr','incident' if i < 3 else 'comparison') if kind else ('push',)
            for tag in targets:
                g = grouped[tag]
                g['rows'] += 1
                if skipped:
                    check(not runner)
                    g['skipped'] += 1
                    continue
                if not runner:
                    check(cancelled)
                    g['unconfirmed'] += 1
                    g['unconfirmed_late'] += int(start < close < end)
                    continue
                check(start <= first <= end)
                if assigned >= start or start < begin:
                    check(end < assigned and end < begin and prior and attempt > 1)
                    g['old_intervals'] += 1
                    continue
                check(created <= begin <= assigned < start)
                g['executions'] += 1
                if start >= close:
                    g['after'] += 1
                    continue
                if start <= 0:
                    g['early_or_tied'] += 1
                    continue
                check(first < close)
                g.update(inside=1, head=latest, same_actor=same, repeated=int(attempt>1),
                         crossed=int(end>close), tied_first=int(first==start),
                         origin_after_open=int(created>0))
                valid = [t for rev,t in approvals[i] if revision == rev and 0 < t < close]
                g['visible_review'] += int(any(t < start for t in valid))
                g['eventual_review'] += int(bool(valid))
                for d in (0,1,2,5):
                    ready = max(0, created, begin, assigned)+d < start
                    g['job_'+str(d)] += int(ready)
                    g['parent_'+str(d)] += int(max(0, created, begin)+d < start)
                    g['approved_'+str(d)] += int(ready and any(t+d < start for t in valid))
                if tag in windows:
                    by_request[str(i+1)] += 1
                    windows[tag].append((starts[i]+start, starts[i]+end))
                    check(created > 0 and same)
    check(counts['rows']==500 and counts['latest']==269 and len(attempts)==99)
    counts['attempts'] = len(attempts)
    for k in grouped['pr']:
        check(grouped['pr'][k] == grouped['incident'][k]+grouped['comparison'][k])
    return dict(counts=counts, groups=grouped, by_request=by_request,
                concurrency={k:[overlaps(v,d) for d in (0,1)] for k,v in windows.items()})


if __name__ == '__main__':
    result = audit(json.load(sys.stdin))
    path = HERE/'external408.json'
    if sys.argv[1:] == ['--verify']:
        check(json.loads(path.read_bytes()) == result)
    else:
        check(not sys.argv[1:])
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(result,f,indent=2,sort_keys=True)
            f.write('\n')
    print(json.dumps(result['counts']))
