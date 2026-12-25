"""Check the frozen outputs before joining held-out replay labels."""
from bisect import bisect_left
from collections import Counter
from decimal import localcontext
from hashlib import sha256
from pathlib import Path
import sys
import measure126 as r
from measure126 import q, z, m, CONTROL, ALL, NAMES, HERE, sha, require
from compare126 import compare

PINS = {'single': '929664e25ae5a6763bf41d643154266ed0bdbac20f65baa0a92879a724c713f6',
        'bursts': '2f50108d01b38bdc865bcb0f9c0e21bde270fc267243cede7f18cc0aeb6b0403'}


def restore(root, mode):
    name = mode + '126_trace'
    log = z.read(name)
    require(sha(HERE/(name+'.json')) == PINS[mode] and log['mode'] == mode
            and log['files'] == r.pins(mode) and log['names'] == list(NAMES), 'input')
    data, _ = q.restore(root, mode)
    group, costs = [], []
    confidence = [Counter() for _ in range(10)]
    for (_, calls, _), (record, _, raw, messages, _), saved in zip(
            q.repeated(data, 0), data, log['runs'], strict=True):
        codes, extra = r.unpack(saved)
        costs.extend(extra)
        rows = [[a+e, b+e, *v] for (a, b, *v), e in zip(raw, extra, strict=True)]
        ts, labels = z.stats.reference(record)
        for msg, row in zip(messages, codes, strict=True):
            tick, *_, ok = msg
            require(ok or row == [6, 6, 6, 6, 0], 'empty observation')
            top, probability = row[3:]
            if top != 6:
                idx = bisect_left(ts, tick*q.STEP)-1
                require(idx >= 0, 'unlabelled')
                hit = int(top == labels[idx])
                confidence[min(9, probability//100)].update(
                    n=1, correct=hit, sum_milli=probability, square_micro=(probability-1000*hit)**2)
        group.append((record, calls, rows, messages, [v[:3] for v in codes]))
    costs.sort()
    n = len(costs)
    require(n == 103032, 'population')
    return group, dict(n=n, median=costs[n//2-1:n//2+1], p95=costs[(95*n-1)//100],
                       maximum=max(costs), request_confidence=confidence)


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
    matrices = compare(group, data, exposure, ALL)
    normal = {row['run_id'] for row, _, _ in group if row['scenario'] == 0}
    require(len(normal) == 36, 'normal runs')
    alarms = {k: {row['run_id'] for row, calls, _ in group if row['run_id'] in normal
                  and any(v[4] not in (0, 6) for v in calls[k])} for k in ALL}
    main, fresh = data['tempo'], data['fresh']
    gate = q.s.gate(dict(data, mix=main), dict(exposure, mix=exposure['tempo']),
                    dict(mix=dict(new_alarms_vs_ten=len(alarms['tempo']-alarms['ten']))))
    a, b = main['grid']['total'], fresh['grid']['total']
    gate['conditions'].update(
        more_correct_vs_fresh=a['correct'] > b['correct'],
        no_more_wrong_vs_fresh=a['wrong'] <= b['wrong'],
        no_new_alarms_vs_fresh=not (alarms['tempo'] - alarms['fresh']),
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
    result.update(trace=PINS[mode],extra_ns=cost)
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
    a,b=(z.read(mode+'126_result') for mode in m.MODES)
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
        z.stats.write(mode+'126_result',result,flags)
        print(mode,result.get('gate','paired'))
