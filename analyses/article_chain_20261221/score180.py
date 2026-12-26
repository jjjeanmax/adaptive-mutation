"""Audit both the original and the co-located ordinary-use deadlines."""
from collections import Counter, defaultdict
from pathlib import Path
from random import Random
import sys
import capture180 as run
import score179t as s
from score179t import (PROJECT, a, c, check, digest, HERE, save, absolute, add,
                       bounds, compare, durations, matching, readings, reference, summary)

TIME = '0e667c801d8a19f08d3cd26b59db4ccce8237a910e60fd6dc4c1f3e6053d5585'
ROUTES = ('pipe0', 'local0', 'local5')


def local_meta(meta, returned, rows):
    issued, decoded, published, sent, arrived, before, closed, ready = meta
    check(sent == arrived == 0 and decoded <= returned <= issued <= ready
          <= published <= rows[0][0] <= before <= closed)
    for row in rows:
        check(ready <= row[1] and row[11] == int(row[2] < 250000000))


def controls(record, n, order):
    actual, first, second = record
    check(actual == order)
    for arm in (first, second):
        a.validate(arm, 0, (63,)*n)
        check(arm[0][3:5] == [0,0])
    return first[1],second[1]


def verify():
    doc = c.read('times180')
    check(doc['extra'] == run.EXTRA)
    rng, local_rng = Random(run.SEED), Random(run.EXTRA)
    total = 0
    for i,tag,lost,expected,tape in s.verified(run, 'times180', TIME):
        local = a.c.p.p.unpack(doc['local'].pop(f'{tag}/{i}'))
        data = []
        for (r0,r4,messages), record in zip(tape,local,strict=True):
            order = run.arrange(rng,local_rng)
            r5,r6 = controls(record,len(r0),order)
            meta, started, cols = messages[1]
            local_meta(meta,started,cols[0][1])
            data.append((order,(r0,r4,r5,r6),messages))
            total += 6*len(r0)
        yield i,tag,lost,expected,data
    check(not doc['local'] and total == 219168)


def gate(scores,joint,path):
    names = [path+'/'+route for route in ROUTES]
    cells = [[scores[k+f'/q{q}'] for q in range(6)] for k in names]
    primary = [absolute(z) for z in cells]
    quality = {}
    check(all(joint[k+'/all']['n']==328 for k in names))
    for k,values in enumerate(cells[1:],1):
        gain = [y['primary']-x['primary'] for x,y in zip(cells[0],values,strict=True)]
        pairs = joint[names[k]+'/all']['primary'] - joint[names[0]+'/all']['primary']
        harm = {field:scores[names[k]+'/all'][field]-scores[names[0]+'/all'][field]
                for field in ('timely_exclusions','timely_false_quiet')}
        relative = min(gain)>0 and pairs>0 and max(harm.values())<=0
        quality[ROUTES[k]] = dict(gain=gain,pairs=pairs,harm=harm,relative=relative,
                                   passed=relative and all(primary[k]))
    return dict(thresholds=primary,changes=quality,
                accepted=all(x['passed'] for x in quality.values()))


def report(root):
    check(digest(HERE/'score179.json') == s.QUALITY)
    prior = c.read('score179')
    check(prior['seal'] == s.PIN)
    a.c.p.p.provenance(root)
    records = iter(c.model.b.m.source(root))
    scores, joint, changes, runs, windows, gaps = (defaultdict(Counter) for _ in range(6))
    times = defaultdict(list)
    last = -1
    for i, tag, lost, expected, tape in verify():
        if i != last:
            check(i == last+1)
            last,rec = i,next(records)
            groups,refs = c.r.batches(c.model.b.m.incoming(rec)),reference(rec)
            matches = list(matching(refs,False))
        flags = []
        check(len(refs) == len(expected))
        for step, ((tick,batch),(order,raw,messages)) in enumerate(zip(groups,tape,strict=True)):
            remaining = groups[step+1][0]-tick if step+1<len(groups) else None
            durations(tag, messages, times, gaps, remaining)
            check(len(raw[0]) == len(batch))
            for j,(index,_,_) in enumerate(batch):
                check(index == len(flags))
                q = refs[index][3]
                position = 'first' if not j else 'later'
                kind = 'missing' if lost[index] else 'visible'
                for code,arm in zip((0,4,5,6),raw,strict=True):
                    times[f'{tag}/ordinary{code}/{position}'].append(arm[j][7])
                flags.append({})
                for route,idx,ordinary,start in zip(ROUTES,(1,2,2),(0,0,5),(0,0,2),strict=True):
                    cols = messages[idx-1][2]
                    where = 'earlier' if order.index(idx)<order.index(ordinary) else 'later_arm'
                    x,y = raw[start][j][7],raw[start+1][j][7]
                    observed = cols[0][1][j]
                    windows[f'{tag}/{route}'].update(bounds(observed,x,y))
                    times[f'{tag}/{route}/sample_minus_use/{position}'].append(observed[2]-x)
                    for col,(name,answer) in enumerate(zip(PROJECT,expected[index],strict=True)):
                        key = f'{tag}/{name}/{route}'
                        hits,counts = readings(cols[col][1][j],q,x,y,answer)
                        flags[-1][name,route] = hits
                        for label in ('all',f'q{q}',kind,where,position):
                            cell = scores[f'{key}/{label}']
                            add(cell,hits)
                            cell.update(counts)
                        add(runs[f'{key}/{i}'],hits)
                        if route != ROUTES[0]:
                            compare(changes[key],flags[-1][name,ROUTES[0]][1],hits[1])
        for q,left,right in matches:
            check(refs[left][3] == 0 and refs[right][3] == q)
            for name in PROJECT:
                for route in ROUTES:
                    for label in ('all',f'q{q}'):
                        add(joint[f'{tag}/{name}/{route}/{label}'],
                            flags[left][name,route],flags[right][name,route])
    check(next(records,None) is None and all(g['n']==5108 for g in gaps.values()))
    for key,cell in scores.items():
        mode,size,name,route,label = key.split('/')
        if label == 'all' or label.startswith('q'):
            ref = prior['scores'][f'r08b/{mode}/{name}'][label]
            check(cell['issue_right']==ref['right'] and cell['issue_excluded']==ref['excluded']
                  and cell['issue_false_quiet']==ref['false_quiet'] and cell['n']==ref['total'])
        if label == 'all':
            check(cell['delivered']==windows[f'{mode}/{size}/{route}']['delivered'])
    criteria = {key:gate(scores,joint,key) for key in
                (f'{m}/{size}/{name}' for m in c.MODES for size in a.SIZES for name in PROJECT)}
    return dict(time=TIME,quality=s.QUALITY,n=219168,scores=scores,joint=joint,per_run=runs,
                changes=changes,gaps=gaps,windows=windows,ns={k:summary(v) for k,v in times.items()},
                criteria=criteria,accepted=all(criteria[m+'/256/last']['accepted']
                                                for m in ('single','bursts')),
                corporate_validation=None)


if __name__ == '__main__':
    save('score180',report(Path(sys.argv[1])),sys.argv[2:])
