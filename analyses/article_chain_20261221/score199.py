"""Only after freezing: phase errors, interior pairs, changes and first requests."""
from collections import defaultdict, Counter
from pathlib import Path
import sys
import predict199 as p
from predict199 import PARTS, NAMES, digest, HERE, check, c, save, archives
from score138 import reference
from score198 import adverse, count, phase_gate
from pairs183 import strata, align
from pairs198 import both

SEAL = '2771bf0763a1049e0085fc25433fd290a4fa72b89f6a2ed127f578afb2dfa876'
TRAINED = 'bf929e0ec8f92dc20827f4bb9ce50c5caeaaf6a8e2442ad6a98fc7c604b8135f'


def groups(refs):
    pairs = []
    for (q,_,sig),(left,right) in strata(refs,'inside').items():
        pairs.extend((q,x,y,sig[2]) for x,y in align(refs,left,right,False))
    first = {}
    for j,row in enumerate(refs):
        if row[2]=='agent' and row[7]>0 and not row[5]:
            first.setdefault(row[7],j)
    return pairs,set(first.values())


def record(cell, labels, pred, refs, first, before, previous):
    run = Counter(added=0,correct=0,wrong=0)
    for j,(q,(a,b)) in enumerate(zip(labels,pred,strict=True)):
        truth = 1<<q
        x,y = count(a,truth), adverse(a,b,truth)
        keys = ['all',f'q{q}']
        if refs:
            if refs[j][5]:
                keys.append('edge')
            if j in first:
                keys.append('first')
                keys.append(f'first_q{q}')
        if previous[j]!=(a,b):
            check(previous[j]==(63,63) and a==b and a.bit_count()==1)
            run.update(added=1,correct=int(a==truth),wrong=int(a!=truth))
            keys.append('added')
            if j in before:
                keys.append('distant')
        for k in keys:
            cell[k].update(n=1,correct=x['correct'],excluded=x['excluded'],wrong=x['wrong'],
                           worst=y['correct'],max_excluded=y['excluded'])
    return run


def gates(cell):
    return [int(5*v['worst']>=4*v['n']>0 and 20*v['max_excluded']<=v['n'])
            for v in (cell['q'+str(i)] for i in range(6))]


def apply(prev,rows,index):
    out = list(prev)
    last = -1
    for row in rows:
        pos = row[0]
        check(last<pos<len(prev) and prev[pos]==(63,63) and len(row)==6)
        last = pos
        v = row[index+1]
        check(v in (1,2,4,8,16,32,63))
        out[pos] = v,v
    return out


def evaluate(folder,root):
    check(digest(HERE/'sealed199.json')==SEAL and digest(HERE/'model199.json')==TRAINED)
    doc = c.read('sealed199')
    check(doc['model']==TRAINED and doc['pins']==p.pins() and tuple(doc['names'])==NAMES)
    baseline = p.baseline()
    scores = defaultdict(lambda:defaultdict(Counter))
    runs = defaultdict(list)
    paired = defaultdict(lambda:defaultdict(Counter))
    missed = Counter()
    for part in PARTS:
        for i,rec in enumerate(archives.series(folder,root,part)):
            refs, matched, first = [],[],set()
            if part=='r08b':
                refs = reference(rec)
                labels = [r[3] for r in refs]
                matched,first = groups(refs)
            else:
                raw,labels,no = archives.frozen.c.model.w.p.assigned(rec)
                check(raw==archives.historical_inputs(rec))
                missed[part] += no
            for mode in ('single','bursts'):
                prefix = f'{part}/{mode}'
                path = f'{prefix}/{i}'
                prev = baseline.pop(path)
                rows = doc['records'].pop(path)
                distant = {row[0] for row in rows if row[-1]}
                for idx,name in enumerate((*NAMES,'base')):
                    pred = prev if name=='base' else apply(prev,rows,idx)
                    tag = prefix+'/'+name
                    delta = record(scores[tag],labels,pred,refs,first,
                                   distant if name=='object' else set(),prev)
                    runs[tag].append([delta[k] for k in ('added','correct','wrong')])
                    for q,l,r,m in matched:
                        for k in ('all',f'q{q}/{m}'):
                            paired[tag][k].update(n=1,correct=both(pred,l,r,q,False),
                                 worst=both(pred,l,r,q,True),
                                 excluded=int(not pred[l][0]&pred[l][1]&1
                                              or not pred[r][0]&pred[r][1]&(1<<q)))
        print(part,i+1,flush=True)
    check(not doc['records'] and not baseline)
    old = c.read('score198b')['counts']
    prior = c.read('score198')['counts']
    for k,cell in scores.items():
        part,mode,name = k.split('/')
        base = scores[f'{part}/{mode}/base']
        changes = cell.get('added',Counter())
        check(cell['all']['correct']==base['all']['correct']+changes['correct'])
        check(cell['all']['excluded']==base['all']['excluded']+changes['excluded'])
        for q in range(6):
            key = 'q'+str(q)
            oldrow = (prior[mode+'/paired/worst'] if part=='r08b'
                      else old[part+'/'+mode+'/eligible/worst'])[key]
            check(base[key]['worst']==oldrow['correct'] and
                  base[key]['max_excluded']==oldrow['excluded'] and base[key]['n']==oldrow['n'])
        if part=='r08b':
            check(paired[k]['all']['n']==524 and paired[k]['q2/POST']['n']==203
                  and paired[k]['q4/POST']['n']==20 and cell['edge']['n']==138)
    accepted = {}
    for name in NAMES:
        outcomes = []
        for mode in ('single','bursts'):
            tag = f'r08b/{mode}/'
            before = paired[tag+'base']['q4/POST']
            after = paired[tag+name]['q4/POST']
            outcomes.append(all(after[k]>before[k] for k in ('correct','worst'))
                            and not scores[tag+name].get('added',Counter())['excluded'])
        accepted[name] = all(outcomes) and all(all(gates(scores[f'{a}/{m}/{name}']))
                                for a in PARTS for m in ('single','bursts'))
    return dict(model=TRAINED,seal=SEAL,counts=scores,pairs=paired,changes_by_run=runs,
                unbound=missed,passes=accepted,phase_only={k:gates(v) for k,v in scores.items()},
                external_incidents=None,received_before_use=None)


if __name__ == '__main__':
    save('score199',evaluate(*map(Path,sys.argv[1:3])),sys.argv[3:])
