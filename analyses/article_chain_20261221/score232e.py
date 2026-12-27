"""Evaluate counters under all *joint* allocations of the two historical roles.

No authenticated owner-at-use channel exists in these archives. The matching
and swapped cases are retrospective sensitivity analyses, not observations.
"""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

import capture232e as h
import limits232d as diag
from capture232e import HERE,MODES,a,check,verify_or_write
from score232 import b,bounds

LOCK = '5f25ec39906987d7d8a8fbb2db6c1de4b7d0248dce174da355bc3c46f2a8d890'
DEST = HERE/'score232e.json'
NAMES = ('ordinary','union','matched','swapped')
FIELDS = ('n','six','all_pass','min_gain','max_extra','max_repaired','max_drop',
          'lost_pairs','gained_pairs','lost_first','gained_first')


def split(rec,refs):
    """Keep distinct owner variants, even where phase tuples are identical."""
    where = {k:i for i,k in enumerate(k for _,k,e in a.ARCH.p.events(rec) if e['target']!='peer')}
    unique,coupled = [],[]
    for keys,possible in bounds.blocks(a.REF.direct(rec),rec['clients']):
        kept = [(j,where[k]) for j,k in enumerate(keys) if k in where]
        if not kept:
            continue
        choices = []
        for j,i in kept:
            values = {row[j] for row in possible}
            known = refs[i][0]
            check(values==({0,1} if known is None else {known}))
            if known is not None:
                unique.append((i,known))
            else:
                choices.append((j,i))
        if choices:
            coupled.append((tuple(i for j,i in choices),
                            sorted({tuple(r[j] for j,i in choices) for r in possible})))
    check(sorted([i for i,_ in unique]+[j for ix,_ in coupled for j in ix])==list(range(len(refs))))
    return unique,coupled


def columns(row,lane):
    return row.ordinary,row.choose(),row.choose(lane),row.choose(1-lane)


def row_effect(old,new,q):
    bit = 1<<q
    return (int(new==bit)-int(old==bit),int(bool(old&bit) and not new&bit),
            int(bool(new&bit) and not old&bit),int(old==bit and new!=bit))


def evaluate(refs,unique,coupled,rows,k):
    fixed = [[0,0,0] for _ in range(6)]
    effects = [0]*4
    known_outputs = {}
    for i,lane in unique:
        pred = rows[i]
        check(pred[lane+1]!=0)
        q = refs[i][1]
        new = columns(pred,lane)[k]
        known_outputs[i] = new
        bounds.add(fixed[q],bounds.contribution(q,new))
        for j,v in enumerate(row_effect(pred.ordinary,new,q)):
            effects[j] += v
    result = [[v.copy() for _ in bounds.FIELDS] for v in fixed]
    for indices,variants in coupled:
        sums = []
        affected = {0,*(refs[i][2] for i in indices)}
        choices = {q:[] for q in affected}
        for owners in variants:
            totals = {q:[0,0,0] for q in affected}
            local = [0]*4
            for i,lane in zip(indices,owners,strict=True):
                pred = rows[i]
                check(pred[lane+1]!=0)
                new = columns(pred,lane)[k]
                q = lane*refs[i][2]
                bounds.add(totals[q],bounds.contribution(q,new))
                for j,v in enumerate(row_effect(pred.ordinary,new,q)):
                    local[j] += v
            sums.append(local)
            for q,v in totals.items():
                choices[q].append(v)
        for q,values in choices.items():
            for j,acc in enumerate(result[q]):
                bounds.add(acc,min(values,key=lambda v:(bounds.objective(v,j),v)))
        for j,op in enumerate((min,max,max,max)):
            effects[j] += op(v[j] for v in sums)
    return result,known_outputs,effects


def audit(folder):
    data = json.loads(h.SEAL.read_bytes())
    check(verify_or_write(h.SEAL,data,False)==LOCK and data['pins']==h.pins())
    prior = json.loads(diag.previous.DEST.read_bytes())
    check(prior['seal']==h.PREV and prior['script']==a.c.digest(HERE/'score232.py'))
    diagnosis = json.loads(diag.DEST.read_bytes())
    check(diagnosis['seal']==h.PREV and diagnosis['script']==a.c.digest(HERE/'limits232d.py'))
    totals = defaultdict(lambda:bounds.extrema([],[],[]))
    diffs = defaultdict(Counter)
    cells = defaultdict(Counter)
    runs = defaultdict(list)
    counts = defaultdict(Counter)
    for part in a.PARTS:
        for i,rec in enumerate(a.source(folder,part)):
            refs = list(b.prev.reference(rec))
            allocation = split(rec,refs)
            groups = [(f'pair_q{q}',(x,y)) for q,x,y in b.paired(refs,list(b.observations(rec)))]
            groups.extend((f'first_q{q}',(j,)) for j,(_,q,_,onset,_) in enumerate(refs)
                          if onset=='strict' and q)
            for mode in MODES:
                prefix = f'{part}/{mode}'
                rows = h.decode(data['records'].pop(f'{part}/{i}/{mode}'))
                check(len(rows)==len(refs))
                counts[prefix].update(n=len(rows),unresolved=len(rows)-len(allocation[0]),
                                      two=sum(1 for r in rows if r.left and r.right))
                for k,method in enumerate(NAMES):
                    key = f'{prefix}/{method}'
                    estimate,answers,eff = evaluate(refs,*allocation,rows,k)
                    bounds.integrate(totals[key],estimate)
                    six = int(all(row[4][0] for row in estimate))
                    passed = int(six and all(bounds.robust(row) for row in estimate))
                    run = Counter(dict(zip(FIELDS,(len(refs),six,passed,*eff,0,0,0,0),strict=True)))
                    for g,ids in groups:
                        actual = tuple(1<<refs[j][1] for j in ids)
                        col = tuple(answers[j] for j in ids)
                        good = col==actual
                        old = tuple(rows[j].ordinary for j in ids)==actual
                        dest = cells[f'{prefix}/{g}/{method}']
                        dest.update(diag.maximum(col,actual))
                        dest.update(gained=int(good and not old),lost=int(old and not good))
                        suffix = 'pairs' if len(ids)==2 else 'first'
                        run['gained_'+suffix] += int(good and not old)
                        run['lost_'+suffix] += int(old and not good)
                    runs[key].append([run[x] for x in FIELDS])
                    diffs[key].update(run)
        print(part,flush=True)
    check(not data['records'])
    limits = {k:bounds.summarize(v) for k,v in totals.items()}
    for prefix,v in counts.items():
        check(v['n']==a.N[prefix.split('/')[0]] and v['unresolved']==prior['counts'][prefix]['unresolved'])
        check(limits[prefix+'/ordinary']==prior['limits'][prefix+'/every'])
        check(diffs[prefix+'/ordinary']['all_pass']==prior['delta'][prefix+'/every']['all_pass'])
    for k,v in diagnosis['cells'].items():
        name = k.split('/')[-1]
        if name in ('every','owner81'):
            method = 'ordinary' if name=='every' else 'matched'
            observed = cells[k.rsplit('/',1)[0]+'/'+method]
            check(all(observed[field]==v[field] for field in ('n','correct','locked','possible')))
    return dict(seal=LOCK,script=a.c.digest(Path(__file__)),counts=counts,delta=diffs,limits=limits,
                known_lane=cells,runs=runs,run_fields=FIELDS,
                observed_owner_at_use=False,timely=None,corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,audit(Path(sys.argv[1])),len(sys.argv)==3))
