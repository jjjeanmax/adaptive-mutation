"""Time from intake to in-statement receipt at ordinary use deadlines."""
from collections import Counter, defaultdict
from pathlib import Path
from random import Random
import sys
import capture181t as run
from score164 import validate
from score179t import (a, c, check, digest, HERE, save, absolute, add,
                       bounds, compare, matching, readings, reference, summary)

TIME = '3b9c8d92f864a52cf5c1f35523c10f9ab22502d185215fd0fdd274bec9913bfd'
QUALITY = '3b7d87ab216f344c659ca26638d963eaa30199349341d8fdc16c0289517fb320'
PROJECT = ('projected',)
ROUTES = ('python0','native0','native5','python5')


def decode(arm,active,expected):
    (issued,submitted,before,closed),rows = arm
    check(type(submitted) is int and (issued is not None)==active)
    validate(([issued,None,None,submitted,submitted,before,closed],rows),2 if active else 0,expected)
    return rows


def verify():
    check(digest(HERE/'times181.json')==TIME)
    doc = c.read('times181')
    check(doc['forecasts']==run.PIN and doc['pins']==run.pins() and
          doc['seed']==run.SEED and tuple(doc['arms'])==run.ARMS and
          doc['sqlite']==a.SOURCES and doc['dll']==run.worker.LIBRARY and
          doc['native']==run.NATIVE)
    frozen = run.forecasts()
    rng, total, groups = Random(run.SEED), 0, 0
    for i in range(12):
        for mode in c.MODES:
            n,*trace = frozen['entries'][f'r08b/{i}'][1][mode]
            answers = c.recover(trace,len(run.NAMES))[4]
            lost = tuple(c.r.losses(len(answers),mode,i))
            check(len(lost)==len(answers) and sum(lost)==n)
            for size in a.SIZES:
                tag = f'{mode}/{size}'
                rows = a.c.p.p.unpack(doc['batches'].pop(f'{tag}/{i}'))
                data,pos = [],0
                for seq,arms in rows:
                    check(seq==run.order(rng))
                    by_id = dict(zip(run.ARMS,arms,strict=True))
                    width = len(arms[0][1])
                    expect = answers[pos:pos+width]
                    check(len(expect)==width)
                    raw = [decode(by_id[j],False,expect) for j in (0,4,5,6)]
                    messages = []
                    for j in (1,2):
                        arm = by_id[j]
                        decode(arm,True,expect)
                        messages.append(arm)
                    data.append((seq,raw,messages))
                    pos += width
                    groups += 1
                    total += 6*width
                check(pos==len(answers))
                yield i,tag,lost,answers,data
    check(not doc['batches'] and groups==30720 and total==219168)


def durations(tag,messages,times,gaps,remaining):
    for method, (meta,_) in zip(('python','native'),messages,strict=True):
        issued,submitted,before,closed = meta
        for key,value in dict(issue=issued,submit=submitted,finish=closed-before,cycle=closed).items():
            times[f'{tag}/{method}/{key}'].append(value)
        if remaining is not None:
            check(remaining>0)
            gaps[f'{tag}/{method}'].update(n=1,overrun=int(closed>remaining))


def gate(scores,joint,path):
    names = [path+'/'+route for route in ROUTES]
    cells = [[scores[k+f'/q{q}'] for q in range(6)] for k in names]
    primary = [absolute(z) for z in cells]
    quality = {}
    check(all(joint[k+'/all']['n']==328 for k in names))
    for k,values in enumerate(cells[1:3],1):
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
    check(digest(HERE/'score181.json') == QUALITY)
    prior = c.read('score181')
    check(prior['seal'] == run.PIN)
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
                for route,idx,ordinary,start in zip(ROUTES,(1,2,2,1),(0,0,5,5),(0,0,2,2),strict=True):
                    observed = messages[idx-1][1][j]
                    where = 'earlier' if order.index(idx)<order.index(ordinary) else 'later_arm'
                    x,y = raw[start][j][7],raw[start+1][j][7]
                    windows[f'{tag}/{route}'].update(bounds(observed,x,y))
                    times[f'{tag}/{route}/sample_minus_use/{position}'].append(observed[2]-x)
                    for name,answer in zip(PROJECT,(expected[index],),strict=True):
                        key = f'{tag}/{name}/{route}'
                        hits,counts = readings(observed,q,x,y,answer)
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
    return dict(time=TIME,quality=QUALITY,n=219168,scores=scores,joint=joint,per_run=runs,
                changes=changes,gaps=gaps,windows=windows,ns={k:summary(v) for k,v in times.items()},
                criteria=criteria,accepted=all(criteria[m+'/256/projected']['accepted']
                                                for m in ('single','bursts')),
                corporate_validation=None)


if __name__ == '__main__':
    save('score181t',report(Path(sys.argv[1])),sys.argv[2:])
