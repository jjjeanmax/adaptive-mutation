"""Paired scoring of masks sampled by the same instruction, never by a later replay."""
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
from random import Random
import sys

from score138 import reference, matching
from score167t import summary
from score168t import topic
from receipt173 import outcomes, add
import capture174 as run
from capture174 import (check, HERE, read, save, digest, a, c, PROJECT, split,
                        NAMES, OBSERVERS, TRIPLE, SEED, PIN, LIBRARY)

TIME = 'f2acc7de152d3c3796934591cc5346c9e5ce02e487ec7d7807a2fab3c812b140'
QUALITY = '1a49ed6520e541877463c2f5aea289b240b2f27a34d8fe3f6a025851aea308d7'
COMPARE = ((0,1),(2,3),(2,4),(3,4))


def separate(triple):
    meta, rows = triple
    result = [(meta,[]) for _ in range(3)]
    for row in rows:
        masks = split(row[10])
        check(row[11] in (0,1) and (row[11] or masks==(63,63,63)))
        for k,mask in enumerate(masks):
            result[k][1].append([*row[:10],mask,row[11]])
    return result


def compare(cell,x,y):
    cell.update(n=1,both=int(x and y),gain=int(not x and y),
                loss=int(x and not y),neither=int(not x and not y))


def tally_changes(table,tag,results,scope):
    for i,j in COMPARE:
        for index,name in ((0,'live'),(1,'primary'),(3,'both')):
            compare(table[f'{tag}/{PROJECT[i]}-{PROJECT[j]}/{name}/{scope}'],
                    results[i][index],results[j][index])


def checks(doc):
    values = {}
    for case in c.MODES:
        for n in a.SIZES:
            prefix = f'{case}/{n}/'
            def stat(name, label='all'):
                return doc['scores'][prefix+name+'/'+label]
            def pairs(name):
                return doc['joint'][prefix+name+'/all']['primary']
            for name in PROJECT:
                target = [stat(name,f'q{q}') for q in range(6)]
                check(sum(row['n'] for row in target)==stat(name)['n']==6088)
                complete = [5*x['primary']>=4*x['n'] and 20*x['issue_excluded']<=x['n']
                            for x in target]
                values[prefix+name] = dict(absolute=all(complete),by_phase=complete)
            for name in ('missing_only','chosen','compact'):
                earlier = 'standard' if name=='compact' else 'base'
                delta = [stat(name,f'q{q}')['primary']-stat(earlier,f'q{q}')['primary']
                         for q in range(6)]
                pair = pairs(name)-pairs(earlier)
                check(sum(delta)==stat(name)['primary']-stat(earlier)['primary'])
                if name=='compact':
                    d,e = (doc['ns'][prefix+kind+'/ready_after_issue'] for kind in (earlier,name))
                    test = (min(delta)>=0 and sum(delta)>0 and pair>=0
                            and sum(e['middle'])<sum(d['middle']) and e['p95']<d['p95']
                            and stat(name)['missing_correct']<stat(earlier)['missing_correct']
                            and not doc['gaps'][prefix+name]['overrun'])
                else:
                    test = (min(delta)>=0 and sum(delta)>0 and delta[3]>0 and pair>0
                            and not stat(name)['new_quiet'] and not stat(name)['new_exclusions'])
                values[prefix+name].update(relative=test,delta=delta,pair=pair)
    return values


def report(root):
    check(digest(HERE/'times174.json')==TIME and digest(HERE/'score173.json')==QUALITY)
    x, predictions, quality = read('times174'),run.forecasts(),read('score173')
    a.c.p.p.provenance(root)
    check(x['pins']==run.pins() and x['forecasts']==quality['seal']==PIN and x['seed']==SEED)
    check(x['sqlite']==a.SOURCES and tuple(x['names'])==NAMES and x['dll']==LIBRARY)
    rng = Random(SEED)
    scores,own,joint,changes,gaps,per_run = (defaultdict(Counter) for _ in range(6))
    durations = defaultdict(list)
    count = 0
    for i, record in enumerate(c.model.b.m.source(root)):
        groups = c.c.r.batches(c.model.b.m.incoming(record))
        refs = reference(record)
        matches = list(matching(refs,False))
        for case in c.MODES:
            lost,*trace = predictions['entries'][f'r08b/{i}'][1][case]
            hidden = list(c.c.r.losses(len(refs),case,i))
            check(len(refs)==len(hidden) and sum(hidden)==lost)
            masks = c.recover(trace,3)
            expected = (masks[0],masks[0],*masks)
            hashes = [sha256(z).hexdigest() for z in run.expected(trace)]
            for n in a.SIZES:
                tag = f'{case}/{n}'
                k = f'{tag}/{i}'
                check(x['issued_hash'].pop(k)==hashes)
                tape = a.c.p.p.unpack(x['batches'].pop(k))
                results = []
                for step,((tick,items),(order,arms,back)) in enumerate(zip(groups,tape,strict=True)):
                    order_check = list(range(5))
                    rng.shuffle(order_check)
                    check(order==order_check and len(arms)==5 and len(back)==3)
                    variants = [arms[1],arms[2],*separate(arms[TRIPLE])]
                    for raw in (0,4):
                        a.validate(arms[raw],0,(63,)*len(items))
                    for pos,(head,rows) in enumerate(variants):
                        vals = tuple(expected[pos][j] for j,_,_ in items)
                        a.validate((head,rows),2,vals,back[min(pos,2)])
                    count += len(arms)*len(items)
                    for idx in OBSERVERS:
                        key = tag+'/'+NAMES[idx]
                        (issued,decoded,published,sent,arrived,before,closed,ready),_ = arms[idx]
                        for kind,duration in dict(ready_after_issue=ready-issued,ready=ready,
                                compute=issued-back[idx-1],publication=published-issued,
                                cycle=closed,complete=closed-before,decode=decoded-arrived).items():
                            check(duration>=0)
                            durations[key+'/'+kind].append(duration)
                        if step+1<len(groups):
                            gaps[key].update(n=1,overrun=int(closed>groups[step+1][0]-tick))
                    for j,(index,_,_) in enumerate(items):
                        check(index==len(results))
                        q = refs[index][3]
                        raw, other = (arms[h][1][j] for h in (0,4))
                        before = expected[2][index]
                        check((hidden[index] and before==63) or
                              (not hidden[index] and all(z[index]==before for z in expected)))
                        row_results = []
                        for pos,(head,rows) in enumerate(variants):
                            key = tag+'/'+PROJECT[pos]
                            obs = rows[j]
                            issued = expected[pos][index]
                            flags = outcomes(obs,q,raw[7],other[7])
                            row_results.append(flags)
                            for group in ('all',f'q{q}'):
                                cell = scores[key+'/'+group]
                                hits = topic(cell,obs,q,raw,other,issued,head,2)
                                check(tuple(hits)==flags[1:4])
                                cell.update(new_quiet=int(issued==1 and q!=0 and before!=1),
                                    new_exclusions=int(bool(before & (1<<q)) and not issued & (1<<q)))
                                add(own[key+'/'+group],flags)
                            per_run[key+f'/{i}'].update(n=1,primary=int(flags[1]),live=int(flags[0]))
                        tally_changes(changes,tag,row_results,'all')
                        tally_changes(changes,tag,row_results,f'q{q}')
                        results.append(row_results)
                check(len(results)==len(refs))
                for q,left,right in matches:
                    check(refs[left][3]==0 and refs[right][3]==q)
                    pair_results = []
                    for name,u,v in zip(PROJECT,results[left],results[right],strict=True):
                        both = tuple(l and r for l,r in zip(u,v,strict=True))
                        pair_results.append(both)
                        add(joint[tag+'/'+name+'/all'],both)
                        add(joint[tag+'/'+name+f'/q{q}'],both)
                    tally_changes(changes,tag,pair_results,'pairs')
    check(count==182640 and not x['batches'] and not x['issued_hash'])
    check(all(len(seq)==5120 for seq in durations.values()))
    check(all(cells['n']==5108 for cells in gaps.values()))
    for key,cell in scores.items():
        case,_,name,group = key.split('/')
        Q = quality['scores'][f'r08b/{case}/'+(name if name in PROJECT[2:] else 'base')][group]
        check(Q['right']==cell['issue_right']==cell['correct']+cell['missing_correct']
              and Q['excluded']==cell['issue_excluded'] and Q['total']==cell['n'])
        check(cell['primary']==own[key]['primary'])
        if name in PROJECT[2:]:
            check(cell['present']==scores[key.replace('/'+name+'/', '/base/')]['present'])
        if group=='all':
            check(joint[key]['n']==328)
    doc = dict(time=TIME,quality=QUALITY,n=count,scores=scores,own=own,joint=joint,
               ns={k:summary(v) for k,v in durations.items()},changes=changes,gaps=gaps,
               per_run=per_run,corporate_validation=None)
    doc['criteria'] = checks(doc)
    return doc


if __name__=='__main__':
    save('score174',report(Path(sys.argv[1])),sys.argv[2:])
