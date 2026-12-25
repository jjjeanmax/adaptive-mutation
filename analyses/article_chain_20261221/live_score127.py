"""Evaluate the frozen r04 source comparison from requests through use."""
from collections import Counter, defaultdict
from decimal import localcontext
from pathlib import Path
import sys

import live127 as v
from live127 import a, o, z, HERE, sha, STEP, KEYS, require
from oldscore122 import TICKS, STOP, GRID, DUE, counts, describe, account

PINS = {'single':'7ce49b3551f239acab98dbab4284758c76d2cf786df5c2f8ee5c9879bd76a3b3',
        'bursts':'6e41d50c9a31d6aa27a1e8ce6c9af11dbc2cdd99375cf0adb3ca2ebdfac0ce57'}


def queued(costs, added):
    require(type(added) is int and added >= 0, 'delivery delay')
    free = 0
    queue = []
    for tick, cost in zip(TICKS, costs, strict=True):
        require(type(cost) is int and cost > 0, 'service time')
        cut = tick*STEP
        free = max(free,cut)+cost
        queue.append((cut, free+added))
    return queue


def inspect(codes, flags, changed):
    for row in codes:
        observed, proxy = row[:2]
        tag = str(int(observed))+str(int(proxy))
        flags[tag] += 1
        for key,x,y in zip(KEYS[:4],row[2:6],row[6:],strict=True):
            if x != y:
                changed[key][tag] += 1
                changed[key]['all'] += 1
                changed[key]['different_flag' if observed != proxy else 'history'] += 1
                changed[key][f'{y}_to_{x}'] += 1


def evaluate(rows, added):
    groups = {k:counts() for k in KEYS}
    transitions = {k:defaultdict(Counter) for k in KEYS}
    alarms = Counter()
    normal = 0
    family = defaultdict(set)
    totals = {k:defaultdict(Counter) for k in KEYS}
    delays = []
    received = 0
    for record, codes, costs in rows:
        ref = z.stats.reference(record)
        times = queued(costs, added)
        delays.extend(at-t for t,at in times)
        received += sum(at < STOP for _,at in times)
        family[record['family']].add(record['mode'])
        normal += int(record['scenario'] == 0)
        for pos, k in enumerate(KEYS, 2):
            calls = [(t,at,r[pos]) for (t,at),r in zip(times,codes,strict=True)]
            if record['scenario'] == 0 and any(q not in (0,6) for _,_,q in calls):
                alarms[k] += 1
            totals[k][record['family']].update(account(ref,calls,groups[k],transitions[k]))
    require(len(family)==36 and all(v=={'mutated','static'} for v in family.values()),'paired')
    results = {}
    for k in KEYS:
        r = describe(groups[k])
        require(r['request']['total'].total() == len(rows)*len(TICKS) == 25704
                and r['receipt']['total'].total() == received
                and r['application']['total'].total() == len(rows)*len(GRID) == 25632
                and transitions[k]['all']['n'] == 270, 'denominators')
        r['transitions'] = dict(transitions[k])
        r['alarms'] = alarms[k]
        other = 'aged_fresh' if k.startswith('aged_') else 'fresh'
        r['families_vs_control'] = a.s.differences(tuple(totals[k][i][x]-totals[other][i][x]
                                                    for x in ('correct','wrong')) for i in family)
        results[k] = r
    return dict(results=results, normal=normal, received=received, added_ns=added,
                delays_ns=dict(a.stats(delays),late=sum(d > DUE for d in delays)))


def score(root, mode):
    base, proxy, pins = v.inputs(mode)
    name = mode+'127c_trace'
    path = HERE/(name+'.json')
    require(sha(path) == PINS[mode], 'clock')
    saved = a.load(name,pins)
    records = o.earlier.read(root)
    rows = []
    flags = Counter()
    changes = {k:Counter() for k in KEYS[:4]}
    for record,stream,prior,comparison,item in zip(records,o.streams(records,mode),base,
                                                   proxy,saved,strict=True):
        codes, costs = v.verify(stream,prior,comparison,item)
        inspect(codes,flags,changes)
        rows.append((record,codes,costs))
    require(flags.total()==25704 and sha(path)==PINS[mode] and len(rows)==72,'coverage')
    distinct = o.earlier.verify(records,root)
    return dict(trace=PINS[mode], mode=mode, distinct=distinct, flags=flags, changes=changes,
                actual=evaluate(rows,0), delay5=evaluate(rows,5_000_000))


if __name__ == '__main__':
    folder, schedule, *flags = sys.argv[1:]
    require(schedule in o.m.MODES, 'mode')
    with localcontext() as ctx:
        ctx.prec = 60
        result = score(Path(folder),schedule)
        z.stats.write(schedule+'127c_result',result,flags)
        print(schedule,result['flags'],result['changes'])
