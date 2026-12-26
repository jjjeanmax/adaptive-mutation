"""Paired local comparison of two implementations issuing the same phase sets."""
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
from random import Random
import sys

from score176u import (HERE, a, c, check, digest, save, PROJECT, reference, matching,
                       separate, outcomes, add, compare, bounds, summary, QUALITY, CLEAN)
from capture176u import PIN, old, flatten

TIME = '4467551c91ee0f74ef599b57454b3f8098bc970252dcf6d16a47cf6123c79ea0'
METHODS = ('original', 'fast')
ARMS = (0,1,2,4)
SEED = 177301


def decode(order, arms, back, expected, rng):
    planned = list(ARMS)
    rng.shuffle(planned)
    check(order == planned and len(arms)==4 and len(back)==2)
    first, original, fast, second = arms
    for arm in (first,second):
        a.validate(arm,0,(63,)*len(expected))
    decoded = []
    for triple, returned in zip((original,fast),back,strict=True):
        columns = separate(triple)
        for col, values in zip(columns,zip(*expected,strict=True),strict=True):
            a.validate(col,2,values,returned)
        decoded.append((triple[0], returned, columns))
    before = 'original_first' if order.index(1)<order.index(2) else 'fast_first'
    return first[1],second[1],decoded,before


def verified():
    import capture177 as r
    check(digest(HERE/'times177.json')==TIME)
    doc, forecasts = c.read('times177'), r.forecasts()
    check(doc['forecasts']==PIN and doc['clean']==old.PIN and doc['pins']==r.pins())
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
                check(doc['issued_hash'].pop(key)==[sha256(flatten(expected)).hexdigest()]*2)
                pos, tape = 0, []
                for order,arms,back in a.c.p.p.unpack(doc['batches'].pop(key)):
                    end = pos+len(arms[0][1])
                    tape.append(decode(order,arms,back,expected[pos:end],rng))
                    groups += 1
                    count += 4*(end-pos)
                    pos = end
                check(pos==len(expected))
                yield i,tag,lost,expected,tape
    check(groups==30720 and count==146112 and not doc['batches'] and not doc['issued_hash'])


def readings(row,q,first,second,answer):
    """Count harmful delivered decisions independently of timely correct answers."""
    hit = outcomes(row,q,first,second)
    window = bounds(row,first,second)
    check(row[10]==(answer if row[11] else 63))
    delivered = bool(window['delivered'])
    right, excluded, quiet = answer==1<<q, not answer & (1<<q), answer==1 and q!=0
    check(hit[1]==(right and delivered))
    counts = dict(issue_right=int(right), issue_excluded=int(excluded), issue_false_quiet=int(quiet),
                  present=row[11], correct=int(right and row[11]), delivered=int(delivered),
                  timely_exclusions=int(excluded and delivered), timely_false_quiet=int(quiet and delivered))
    return hit,counts


def absolute(cells):
    check(len(cells)==6 and sum(z['n'] for z in cells)==6088)
    return [5*v['primary']>=4*v['n'] and 20*v['issue_excluded']<=v['n'] for v in cells]


def gates(scores,joint):
    results = {}
    for mode in c.MODES:
        for size in a.SIZES:
            for name in PROJECT:
                tag = f'{mode}/{size}/{name}'
                keys = [f'{tag}/{m}' for m in METHODS]
                phases = [[scores[key+f'/q{q}'] for q in range(6)] for key in keys]
                valid = [absolute(z) for z in phases]
                deltas = [v['primary']-u['primary'] for u,v in zip(*phases, strict=True)]
                a1,b1 = (joint[key+'/all'] for key in keys)
                check(a1['n']==b1['n']==328)
                diff = b1['primary']-a1['primary']
                harm = {field:scores[keys[1]+'/all'][field]-scores[keys[0]+'/all'][field]
                        for field in ('timely_exclusions','timely_false_quiet')}
                results[tag] = dict(by_phase=dict(zip(METHODS,valid,strict=True)),
                                    absolute=dict(zip(METHODS,map(all,valid),strict=True)),
                                    delta=deltas, pair=diff, relative=min(deltas)>0 and diff>0,
                                    errors_delta=harm, errors_increased=max(harm.values())>0)
    results['speed_win'] = all(results[f'{mode}/256/repeat']['relative']
                               for mode in ('single','bursts'))
    return results


def durations(tag, messages, times, gaps, remaining):
    elapsed = []
    for method, (meta,returned,_) in zip(METHODS,messages,strict=True):
        issued,_,published,_,_,before,closed,ready = meta
        values = dict(compute=issued-returned, ready=ready, publication=published-issued,
                      complete=closed-before, cycle=closed)
        for name,value in values.items():
            check(value>=0)
            times[f'{tag}/{method}/{name}'].append(value)
        if remaining is not None:
            check(remaining>0)
            gaps[f'{tag}/{method}'].update(n=1,overrun=int(closed>remaining))
        elapsed.append(values)
    original, fast = elapsed
    for name in original:
        times[f'{tag}/fast_minus_original/{name}'].append(fast[name]-original[name])


def report(root):
    check(digest(HERE/'score176b.json')==QUALITY and digest(HERE/'score176.json')==CLEAN)
    audit, full = c.read('score176b'), c.read('score176')
    check(audit['seal']==PIN and full['seal']==old.PIN)
    a.c.p.p.provenance(root)
    records = iter(c.model.b.m.source(root))
    scores,joint,changes,runs,windows,gaps,pair_runs = (defaultdict(Counter) for _ in range(7))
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
        for step, ((tick,batch),(first,second,messages,order)) in enumerate(zip(groups,tape,strict=True)):
            remaining = groups[step+1][0]-tick if step+1<len(groups) else None
            durations(tag, messages, times, gaps, remaining)
            check(len(first)==len(batch))
            for j,(index,_,_) in enumerate(batch):
                check(index==len(flags))
                q = refs[index][3]
                labels = ('all',f'q{q}','missing' if lost[index] else 'visible',order)
                x,y = first[j][7],second[j][7]
                offered = expected[index]
                check(offered[0]==63 if lost[index] else len(set(offered))==1)
                for method, (_,_,cols) in zip(METHODS,messages,strict=True):
                    window = bounds(cols[0][1][j],x,y)
                    for label in labels:
                        windows[f'{tag}/{method}/{label}'].update(window)
                flags.append({})
                for pos,(name,answer) in enumerate(zip(PROJECT,offered,strict=True)):
                    path = f'{tag}/{name}'
                    decisions = []
                    for method, (_,_,cols) in zip(METHODS,messages,strict=True):
                        key = f'{path}/{method}'
                        hits, counts = readings(cols[pos][1][j],q,x,y,answer)
                        flags[-1][name,method] = hits
                        for label in labels:
                            cell = scores[f'{key}/{label}']
                            add(cell,hits)
                            cell.update(counts)
                        per_run = runs[f'{key}/{i}']
                        add(per_run,hits)
                        per_run.update(counts)
                        decisions.append((hits[1],counts['timely_exclusions'],counts['timely_false_quiet']))
                    for label in labels:
                        for kind,values in zip(('primary','exclusion','false_quiet'),zip(*decisions),strict=True):
                            compare(changes[f'{path}/{kind}/{label}'],*values)
        check(len(flags)==len(refs))
        for name in PROJECT:
            for method in METHODS:
                # Preserve a zero denominator when no matched pair exists.
                for q in range(1,6):
                    joint[f'{tag}/{name}/{method}/q{q}'].update(n=0,primary=0)
                pair_runs[f'{tag}/{name}/{method}/{i}'].update(n=0,primary=0)
        for q,left,right in matches:
            check(refs[left][3]==0 and refs[right][3]==q)
            for name in PROJECT:
                decisions = []
                for method in METHODS:
                    hits = tuple(x and y for x,y in zip(flags[left][name,method],
                                                        flags[right][name,method],strict=True))
                    decisions.append(hits[1])
                    for label in ('all',f'q{q}'):
                        add(joint[f'{tag}/{name}/{method}/{label}'],hits)
                    add(pair_runs[f'{tag}/{name}/{method}/{i}'],hits)
                compare(changes[f'{tag}/{name}/primary/pairs'],*decisions)
    check(next(records,None) is None and all(len(v)==5120 for v in times.values()))
    check(all(v['n']==5108 for v in gaps.values()))
    for key,cell in scores.items():
        mode,size,name,method,label = key.split('/')
        if label=='all' or label.startswith('q'):
            ref = (full['scores']['r08b/clean/base'] if mode=='clean'
                   else audit['scores'][mode+'/'+name])[label]
            check(cell['issue_right']==ref['right'] and cell['issue_excluded']==ref['excluded']
                  and cell['issue_false_quiet']==ref['false_quiet'] and cell['n']==ref['total'])
        check(cell['delivered']==windows[f'{mode}/{size}/{method}/{label}']['delivered'])
    return dict(time=TIME,quality=QUALITY,n=146112,scores=scores,joint=joint,per_run=runs,
                pair_runs=pair_runs,changes=changes,gaps=gaps,windows=windows,
                ns={k:summary(v) for k,v in times.items()},criteria=gates(scores,joint),
                corporate_validation=None)


if __name__=='__main__':
    save('score177',report(Path(sys.argv[1])),sys.argv[2:])
