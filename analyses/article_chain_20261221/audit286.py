"""Cross-check stage counts and counterfactuals without importing any estimator."""
from collections import Counter
import json
from pathlib import Path
from statistics import median

from verify285 import load, check, TRACES, LIMIT_NS

HERE = Path(__file__).resolve().parent


def audit():
    x, key = load(HERE/'observations286.zb64')
    y, app = load(HERE/'applications286.zb64')
    summary = json.loads((HERE/'scores286.json').read_text('utf8'))
    check(summary['applications']==app and y['observations']==summary['observations']==key,
          'link')
    steps = ('at','issued','verified_at','used','sent','issued_to_pipe','received')
    by_size = {4096: Counter(), 65536: Counter()}
    durations = {n:[] for n in by_size}
    calls = set()
    for r,e in zip(x['rows'],y['ledger'],strict=True):
        tasks = e['tasks']
        calls.add(e['session'])
        # Compute population-specific necessity directly from original amounts,
        # without the input adapter, dispatcher SQL or its mask.
        gap = []
        for t in tasks:
            demand = [(k,v) for owner,k,v in e['wanted'] if owner==t]
            current = dict((k,v) for owner,k,v in e['done'] if owner==t)
            check(len(demand)==len(current)==3,'width')
            gap.append(any(current.get(k)!=v for k,v in demand))
        forced = bool(e['planned'])
        expected = [forced, forced or gap[0], forced or gap[1], forced or any(gap)]
        check(e['trace']==list(map(int,expected)), 'population trace')
        i = TRACES[tuple(e['trace'])]
        task = None if i is None else tasks[i]
        check(r['delivered'][2]==task and r['answer']==[task,1], 'actual result')
        c = by_size[e['n']]
        c['observations'] += 1
        c['unique'] += int(task is not None)
        c['old_correct_unique'] += int(task is not None and task==r['legacy'])
        c['old_false_singleton'] += int(r['legacy'] is not None and task!=r['legacy'])
        for k in steps:
            c[k] += int(r[k]-r['activation'] < min(r['controls']))
        elapsed = r['received']-r['activation']
        durations[e['n']].append(elapsed)
        timely = (elapsed < min(r['controls']) and elapsed <= LIMIT_NS
                  and r['received'] < r['end'])
        c['timely'] += int(timely)
        c['unique_timely'] += int(timely and task is not None)
        c['ambiguous'] += int(task is None)
        c['on_time_after_excluding_preparation'] += int(
            r['received']-r['verified_at'] < min(r['controls']) and
            r['received']-r['verified_at'] <= LIMIT_NS and r['received'] < r['end']
            and task is not None)
        if r['previous']:
            first = r['previous']
            check(first['checked']==[None,63] and first['packet'][4][0] in tasks
                  and first['packet'][4][0]!=task,'changed order')
            c['changed'] += 1
        check(all(value is None for k,value in r['faults'].items() if k!='shared'),
              'invalid channel')
        if task is not None:
            check(r['faults']['shared']==tasks[1-i], 'coherent fault')
    check(len(calls)==768,'sessions')
    for n,c in by_size.items():
        base = summary['groups'][str(n)]
        check(c['timely']==base['strict'] and c['unique_timely']==base['unique_on_time']
              and c['old_false_singleton']==base['legacy_wrong']
              and c['observations']==384 and c['unique']==256 and c['changed']==64
              and median(durations[n])==summary['median_ns'][str(n)]['full'], 'summary')
    return by_size


if __name__ == '__main__':
    print(json.dumps(audit(),sort_keys=True,indent=2))
