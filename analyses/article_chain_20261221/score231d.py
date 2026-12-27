"""Evaluate the frozen comparisons under complete two-line matching blocks."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

import capture231d as h
from capture231d import HERE,a,check,MODES,NAMES,verify_or_write
from score231c import b,bounds,change,FIELDS

LOCK = 'cadeef1cc9e3d3819ad90c9b5f68f3205861ed3cda525d18b7f42412d424596b'
DEST = HERE/'score231d.json'


def grade(refs,pairs,split,rows):
    known,coupled,info = split
    base = [r[0] for r in rows]
    check(all(all(m==r[0] or m.bit_count()==1 and m&r[0]==m for m in r) for r in rows))
    for k,col in zip(NAMES,zip(*rows,strict=True),strict=True):
        cells = defaultdict(Counter)
        diff = Counter(change(known,coupled,base,col))
        diff['n'] = len(refs)
        diff['changed'] = sum(x!=y for x,y in zip(base,col,strict=True))
        for j,(lane,y,_,onset,_) in enumerate(refs):
            if lane is None:
                continue
            b.tally(cells[f'q{y}'],col[j],y,base[j])
            if onset=='strict':
                b.tally(cells[f'first_q{y}'],col[j],y,base[j])
        for q,left,right in pairs:
            correct = col[left]==1 and col[right]==1<<q
            prior = base[left]==1 and base[right]==1<<q
            cells[f'pairs_q{q}'].update(n=1,both=int(correct),
                routine_excluded=int(not col[left]&1),target_excluded=int(not col[right]&(1<<q)),
                gained=int(correct and not prior),lost=int(prior and not correct))
            diff['lost_pairs'] += int(prior and not correct)
            diff['gained_pairs'] += int(correct and not prior)
        estimate = bounds.extrema(known,coupled,col)
        diff['six'] = int(all(row[4][0] for row in estimate))
        diff['all_pass'] = int(diff['six'] and all(bounds.robust(row) for row in estimate))
        diff['improved_runs'] = int(diff['min_gain']>0)
        diff['at_risk'] = int(diff['max_extra']>0)
        yield k,diff,cells,estimate


def score(folder):
    data = json.loads(h.SEAL.read_bytes())
    check(verify_or_write(h.SEAL,data,False)==LOCK and data['pins']==h.pins())
    check(data['names']==list(NAMES) and data['modes']==list(MODES))
    prior = json.loads(h.frozen.DEST.read_bytes())
    check(prior['lock']==h.frozen.LOCK and prior['script']==a.c.digest(HERE/'score224d.py'))
    totals = defaultdict(lambda:bounds.extrema([],[],[]))
    diffs = defaultdict(Counter)
    results = defaultdict(lambda:defaultdict(Counter))
    counts = defaultdict(Counter)
    runs = defaultdict(list)
    for part in a.PARTS:
        for i,rec in enumerate(a.source(folder,part)):
            refs = list(b.prev.reference(rec))
            pairs = list(b.paired(refs,list(b.observations(rec))))
            split = bounds.split(rec)
            for mode in MODES:
                prefix = f'{part}/{mode}'
                rows = h.decode(data['records'].pop(f'{part}/{i}/{mode}'))
                check(len(rows)==len(refs)==split[2]['n'])
                batch = counts[prefix]
                batch.update(split[2])
                batch.update(runs=1,conflict=sum(x!=y and x!=v and y!=v for v,x,y,_,_ in rows))
                for name,diff,cells,estimate in grade(refs,pairs,split,rows):
                    k = f'{prefix}/{name}'
                    bounds.integrate(totals[k],estimate)
                    diffs[k].update(diff)
                    for cell,values in cells.items():
                        results[k][cell].update(values)
                    runs[k].append([diff[n] for n in FIELDS])
        print(part,flush=True)
    check(not data['records'])
    limits = {k:bounds.summarize(v) for k,v in totals.items()}
    for prefix,count in counts.items():
        check(count['n']==a.N[prefix.split('/')[0]])
        for name,old in (('fixed','base_fixed'),('supported','supported')):
            k = f'{prefix}/{name}'
            check(limits[k]==prior['extrema'][f'{prefix}/{old}'])
            check(diffs[k]['all_pass']==prior['runs'][f'{prefix}/{old}']['passing_six'])
    return dict(seal=LOCK,script=a.c.digest(Path(__file__)),counts=counts,delta=diffs,
                known_lane=results,limits=limits,runs=runs,run_fields=FIELDS,
                timely=None,corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,score(Path(sys.argv[1])),len(sys.argv)==3))
