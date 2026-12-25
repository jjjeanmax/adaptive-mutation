"""Matched controls on r04 and r06 with the same application grid as series 127."""
from bisect import bisect_right
from collections import Counter, defaultdict
from decimal import localcontext
from hashlib import sha256
from pathlib import Path
import sys
import measure127b as r
from measure127b import q, z, m, CONTROL, ALL, NAMES, HERE, sha, require, old
from family122 import differences
from stale117 import visible, classify, GRID, STATES

PINS = {'single':'118ca80174be24727c30597a690a2a892dbe770a6d496ce0e25cd1ef9cf2f12a',
        'bursts':'5f409eebfa482155d1b63223d8840a269e944df1ee90d3a588b35e9729fd4002'}


def frozen(root, archive, mode):
    name = mode+'127b_trace'
    log = z.read(name)[archive]
    require(sha(HERE/(name+'.json')) == PINS[mode] and
            log['meta'] == r.pins(archive, mode), 'inputs')
    for (requests, data), saved in zip(r.cases(root, archive, mode), log['runs'], strict=True):
        codes, extra = r.unpack(saved, requests)
        yield requests, data, codes, extra


def older(root, mode):
    keys = ('fresh', 'matched', 'boundary', *NAMES)
    groups = {k: old.s.counts() for k in keys}
    transitions = {k: defaultdict(Counter) for k in keys}
    totals = {k: defaultdict(Counter) for k in keys}
    alerts = {k:set() for k in keys}
    costs = []
    for i, (args, (record, series, times), codes, extra) in enumerate(frozen(root,'r04',mode)):
        costs.extend(extra)
        ref = z.stats.reference(record)
        free = 0
        calls = {k: [] for k in keys}
        for msg, (cut, _, choices), elapsed, added, row in zip(
                args, series, times, extra, codes, strict=True):
            free = max(free, cut) + elapsed + added
            fresh = choices[old.FRESH]
            matched = fresh if msg[-1] else 6
            for key, label in zip(keys, [fresh, matched, choices[-3], *row], strict=True):
                calls[key].append((cut, free, label))
                if record['scenario'] == 0 and label not in (0,6):
                    alerts[key].add(i)
        for key in keys:
            totals[key][record['family']].update(
                old.s.account(ref, calls[key], groups[key], transitions[key]))
    result = {}
    for key in keys:
        v = old.s.describe(groups[key])
        require(len(totals[key]) == 36 and v['application']['total'].total() == 25632
                and v['request']['total'].total() == 25704, 'coverage')
        v['transitions'] = dict(transitions[key])
        v['alarms'] = len(alerts[key])
        v['families_vs_matched'] = differences(tuple(totals[key][fid][k]-control[k]
                                for k in ('correct','wrong')) for fid,control in totals['matched'].items())
        result[key] = v
    return dict(results=result, extra_ns=old.stats(costs))


def restore(root, mode):
    group, costs = [], []
    for _, (record, calls, raw, messages), codes, extra in frozen(root, 'r06', mode):
        costs.extend(extra)
        rows = [[a+e, b+e, *v] for (a, b, *v), e in zip(raw, extra, strict=True)]
        group.append((record, calls, rows, messages, codes))
    costs.sort()
    n = len(costs)
    require(n == 103032, 'population')
    return group, dict(n=n, median=costs[n//2-1:n//2+1], p95=costs[(95*n-1)//100],
                       maximum=max(costs))


def compare(group, data):
    controls = ('fresh', 'ten')
    tables = {k: {s: Counter() for s in STATES} for k in controls}
    changes = {name: Counter() for name in NAMES}
    phase = {name: [Counter() for _ in range(6)] for name in NAMES}
    families = defaultdict(set)
    totals = {k: defaultdict(Counter) for k in (*controls, *NAMES)}
    for record, calls, _ in group:
        fid = record['profile'], record['family']
        families[fid].add(record['mode'])
        ref = ts, labels = z.stats.reference(record)
        views = {}
        for k in totals:
            output = [(t, at, label) for t, at, _, _, label in calls[k]]
            views[k] = [classify(ref, use, answer)[0]
                        for use, answer in zip(GRID, visible(output, GRID), strict=True)]
            totals[k][fid].update(views[k])
        for k in controls:
            for a, b in zip(views[k], views['selective'], strict=True):
                tables[k][a][b] += 1
        for k in NAMES:
            for use, a, b in zip(GRID, views['fresh'], views[k], strict=True):
                if a != b:
                    index = bisect_right(ts, use)-1
                    changes[k][a+'/'+b] += 1
                    phase[k][labels[index]][a+'/'+b] += 1
    require(len(families) == 108 and all(v == {'mutated', 'static'} for v in families.values()),
            'family coverage')
    for k, table in tables.items():
        require(sum(table.values(), Counter()) == data['selective']['grid']['total']
                and Counter({key: v.total() for key, v in table.items()}) == data[k]['grid']['total'],
                'matrix')
    families_vs_fresh = {}
    for k in NAMES:
        change = differences(tuple(totals[k][i][x]-totals['fresh'][i][x]
                                   for x in ('correct','wrong')) for i in families)
        require(all(change[x] == data[k]['grid']['total'][x]-data['fresh']['grid']['total'][x]
                    for x in ('correct', 'wrong')), 'paired sum')
        families_vs_fresh[k] = change
    return dict(matrix=tables, changes=changes, by_phase=phase, families=families_vs_fresh)


def repeated(data,pad):
    group=[]
    for record,base,rows,_,codes in data:
        raw=[[a+pad,b+pad,*v] for a,b,*v in rows]
        times=z.score.risk.clocks(raw)['total']
        calls={name:[] for name in ALL}
        for i,row in enumerate(codes):
            for name,label in zip(ALL,(*(base[k][i][4] for k in CONTROL),*row),strict=True):
                off=base[name][i][3] if name=='agree' else 0
                t=(i+4)*q.STEP
                at=times[i+off]
                calls[name].append((t,at,z.s.old.guarded(label,t,at,i+off==476),off,label))
        group.append((record,calls,raw))
    return group


def evaluate(group):
    exposure = z.score.risk.aggregate(group, ALL)['total']
    data = z.score.evaluate(group, ALL, 0, exposure)
    matrices = compare(group, data)
    normal = {row['run_id'] for row, _, _ in group if row['scenario'] == 0}
    require(len(normal) == 36, 'normal runs')
    alarms = {k: {row['run_id'] for row, calls, _ in group if row['run_id'] in normal
                  and any(v[4] not in (0, 6) for v in calls[k])} for k in ALL}
    main, fresh = data['selective'], data['fresh']
    gate = q.s.gate(dict(data, mix=main), dict(exposure, mix=exposure['selective']),
                    dict(mix=dict(new_alarms_vs_ten=len(alarms['selective']-alarms['ten']))))
    a, b = main['grid']['total'], fresh['grid']['total']
    gate['conditions'].update(
        more_correct_vs_fresh=a['correct'] > b['correct'],
        no_more_wrong_vs_fresh=a['wrong'] <= b['wrong'],
        no_new_alarms_vs_fresh=not (alarms['selective'] - alarms['fresh']),
        more_groups_vs_fresh=main['grid']['passed'] > fresh['grid']['passed']
        or sum(main['passed']) > sum(fresh['passed']))
    gate['passed'] = all(gate['conditions'].values())
    transitions = {k: [Counter() for _ in range(6)] for k in ALL}
    for record, calls, _ in group:
        ref = z.stats.reference(record)
        for name in ALL:
            for (_, phase), lag in z.score.transitions(ref, calls[name]).items():
                transitions[name][phase].update(n=1, timely=int(z.score.hit(lag)))
    require(all(sum(row['n'] for row in items) == 2594 for items in transitions.values()),
            'transition population')
    return dict(results=data, paired=matrices, transitions=transitions,
                exposure=exposure, gate=gate)


def score(root,mode):
    data,cost=restore(root,mode)
    rows=repeated(data,0)
    result=evaluate(rows)
    result.update(trace=PINS[mode],extra_ns=cost,earlier=older(root,mode))
    pairs={k:{name:{} for name in ALL} for k in (3,5)}
    for (record,calls,_),(_,_,_,messages,_) in zip(rows,data,strict=True):
        q.s.match(record,calls,messages,pairs)
    result['pairs']={}
    for k,n in ((3,26),(5,7)):
        items=pairs[k]
        ids=sorted(items['fresh'])
        require(len(ids)==n and all(v.keys()==set(ids) for v in items.values()),'cohort')
        result['pairs'][str(k)]=dict(cohort=sha256(m.pack(ids)).hexdigest(),
                                    data={name:[items[name][i] for i in ids] for name in ALL})
    result['delay5']=evaluate(repeated(data,q.SLOW))
    return result


def joint():
    a,b=(z.read(mode+'127b_result') for mode in m.MODES)
    out={}
    for phase in ('3','5'):
        one,two=(r['pairs'][phase] for r in (a,b))
        require(one['cohort']==two['cohort'] and set(one['data'])==set(two['data'])==set(ALL),'match')
        out[phase]={name:{k:sum(v[k] and w[k] for v,w in zip(one['data'][name],two['data'][name],
                      strict=True)) for k in q.s.pairs.FIELDS} for name in ALL}
    return out


if __name__=='__main__':
    root,mode,*flags=sys.argv[1:]
    require(mode in (*m.MODES,'joint'),'schedule')
    with localcontext() as ctx:
        ctx.prec=60
        result=joint() if mode=='joint' else score(Path(root),mode)
        z.stats.write(mode+'127b_result',result,flags)
        print(mode,result.get('gate','paired'))
