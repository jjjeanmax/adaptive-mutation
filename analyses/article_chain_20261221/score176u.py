"""Reconcile observer receipts including sensor work before applying labels."""
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
from random import Random
import sys

import capture176u as r
from capture176u import HERE, SEED, PROJECT, ARMS, a, c, check, digest, save
from score176t import reference, matching, separate, outcomes, topic, add, compare, bounds, summary
from score176t import QUALITY as CLEAN

TIME = '366d1dae608cabb4c0d63c6d6febdd79f40617397632ebd224674c8a1d162f11'
QUALITY = '8d8ed4493c32a578af289f2ba9a0d8b87a66f41fd2212d78ed99aa026a59f931'


def verified():
    check(digest(HERE/'times176u.json')==TIME)
    doc, forecasts = c.read('times176u'), r.forecasts()
    check(doc['forecasts']==r.PIN and doc['clean']==r.old.PIN and doc['pins']==r.pins())
    check(doc['seed']==SEED and tuple(doc['arms'])==ARMS and doc['sqlite']==a.SOURCES
          and tuple(doc['names'])==PROJECT and doc['dll']==r.worker.LIBRARY)
    rng, groups, count = Random(SEED), 0, 0
    for i in range(12):
        for mode in c.MODES:
            n, expected = r.expected(forecasts, i, mode)
            lost = tuple(c.r.losses(len(expected),mode,i))
            check(sum(lost)==n)
            for size in a.SIZES:
                tag = f'{mode}/{size}'
                key = f'{tag}/{i}'
                check(doc['issued_hash'].pop(key)==sha256(r.flatten(expected)).hexdigest())
                pos = 0
                tape = []
                for order,arms,back in a.c.p.p.unpack(doc['batches'].pop(key)):
                    planned = list(ARMS)
                    rng.shuffle(planned)
                    check(planned==order and len(arms)==3)
                    first, combined, second = arms
                    width = len(first[1])
                    for plain in (first,second):
                        a.validate(plain,0,(63,)*width)
                    masks = separate(combined)
                    for k, part in enumerate(masks):
                        a.validate(part,2,tuple(v[k] for v in expected[pos:pos+width]),back)
                    tape.append((first[1],second[1],combined[0],back,masks))
                    groups += 1
                    count += 3*width
                    pos += width
                check(pos==len(expected))
                yield i,tag,lost,expected,tape
    check(groups==30720 and count==109584 and not doc['batches'] and not doc['issued_hash'])


def gates(scores,joint):
    results = {}
    for mode in c.MODES:
        for size in a.SIZES:
            tag = f'{mode}/{size}'
            for name in PROJECT:
                key = tag+'/'+name
                cells = [scores[key+f'/q{q}'] for q in range(6)]
                check(sum(row['n'] for row in cells)==scores[key+'/all']['n']==6088)
                check(joint[key+'/all']['n']==328)
                valid = [5*v['primary']>=4*v['n'] and 20*v['issue_excluded']<=v['n'] for v in cells]
                result = dict(absolute=all(valid),by_phase=valid)
                for earlier in PROJECT[:PROJECT.index(name)]:
                    old = tag+'/'+earlier
                    delta = [v['primary']-scores[old+f'/q{q}']['primary'] for q,v in enumerate(cells)]
                    diff = joint[key+'/all']['primary']-joint[old+'/all']['primary']
                    cell = scores[key+'/all']
                    result[earlier] = dict(delta=delta,pair=diff,relative=(
                        min(delta)>0 and diff>0 and not cell[earlier+'_new_exclusions']
                        and not cell[earlier+'_new_quiet']))
                results[key] = result
    return results


def report(root):
    check(digest(HERE/'score176b.json')==QUALITY and digest(HERE/'score176.json')==CLEAN)
    audit, full = c.read('score176b'), c.read('score176')
    check(audit['seal']==r.PIN and full['seal']==r.old.PIN)
    a.c.p.p.provenance(root)
    records = iter(c.model.b.m.source(root))
    scores,own,joint,changes,runs,windows,gaps = (defaultdict(Counter) for _ in range(7))
    times = defaultdict(list)
    last = -1
    for i,tag,lost,expected,tape in verified():
        if i != last:
            check(i==last+1)
            last, rec = i, next(records)
            groups, refs = c.r.batches(c.model.b.m.incoming(rec)), reference(rec)
            matches = list(matching(refs,False))
        flags = []
        check(len(refs)==len(expected))
        for step, ((tick,batch),(first,second,meta,back,arms)) in enumerate(zip(groups,tape,strict=True)):
            issue,_,_,_,_,_,closed,ready = meta
            times[tag+'/compute'].append(issue-back)
            times[tag+'/ready'].append(ready)
            if step+1<len(groups):
                gaps[tag].update(n=1,overrun=int(closed>groups[step+1][0]-tick))
            check(len(first)==len(batch))
            for j,(index,_,_) in enumerate(batch):
                check(index==len(flags))
                q = refs[index][3]
                phase, split = f'q{q}', 'missing' if lost[index] else 'visible'
                x,y = first[j],second[j]
                limit = bounds(arms[0][1][j],x[7],y[7])
                labels = ('all',phase,split)
                for k in labels:
                    windows[tag+'/'+k].update(limit)
                results = []
                offered = expected[index]
                check(offered[0]==63 if lost[index] else len(set(offered))==1)
                for pos,(name,answer,(_,rows)) in enumerate(zip(PROJECT,offered,arms,strict=True)):
                    key = f'{tag}/{name}'
                    row = rows[j]
                    hits = outcomes(row,q,x[7],y[7])
                    check(not hits[1] or limit['delivered'])
                    for label in labels:
                        cell = scores[key+'/'+label]
                        check(tuple(topic(cell,row,q,x,y,answer,meta,2))==hits[1:4])
                        cell['timely_exclusions'] += int(limit['delivered'] and not answer & (1<<q))
                        for k, earlier in enumerate(PROJECT[:pos]):
                            error = bool(offered[k] & (1<<q)) and not answer & (1<<q)
                            cell[earlier+'_new_exclusions'] += int(error)
                            cell[earlier+'_new_timely_exclusions'] += int(error and limit['delivered'])
                            cell[earlier+'_new_quiet'] += int(q!=0 and offered[k]!=1 and answer==1)
                            compare(changes[f'{key}/{earlier}/{label}'],results[k][1],hits[1])
                        add(own[key+'/'+label],hits)
                    add(runs[f'{key}/{i}'],hits)
                    results.append(hits)
                flags.append(results)
        check(len(flags)==len(refs))
        for q,left,right in matches:
            check(refs[left][3]==0 and refs[right][3]==q)
            for pos,name in enumerate(PROJECT):
                for label in ('all',f'q{q}'):
                    add(joint[f'{tag}/{name}/{label}'],flags[left][pos],flags[right][pos])
    check(next(records,None) is None and all(len(v)==5120 for v in times.values()))
    for key,cell in scores.items():
        mode,_,name,label = key.split('/')
        if label not in ('missing','visible'):
            ref = (full['scores']['r08b/clean/base'] if mode=='clean'
                   else audit['scores'][mode+'/'+name])[label]
            check(cell['issue_right']==ref['right'] and cell['issue_excluded']==ref['excluded']
                  and cell['n']==ref['total'])
        check(cell['primary']==own[key]['primary'])
    return dict(time=TIME,quality=QUALITY,n=109584,scores=scores,own=own,joint=joint,per_run=runs,
                changes=changes,gaps=gaps,windows=windows,ns={k:summary(v) for k,v in times.items()},
                criteria=gates(scores,joint),corporate_validation=None)


if __name__=='__main__':
    save('score176u',report(Path(sys.argv[1])),sys.argv[2:])
