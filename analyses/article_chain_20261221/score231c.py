"""Audit one-line support, phase changes and new exclusions against whole blocks."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

import capture231c as h
import score231 as prior
from capture231c import HERE,a,check,MODES,NAMES,verify_or_write
from score231 import b,bounds

LOCK = 'fcb8dd1ed0b96205836dc28637768105c999f3980b5fdf6fbb83b40e1368033e'
DEST = HERE/'score231c.json'
FIELDS = ['n','changed','min_gain','max_gain','min_q4','max_extra','lost_pairs',
          'gained_pairs','six','all_pass']


def change(known,coupled,old,new):
    """Min/max net correct, max new exclusions over joint assignments."""
    def value(rows):
        v = [0]*4
        for i,q in rows:
            if old[i]==new[i]:
                continue
            bit = 1<<q
            d = int(new[i]==bit)-int(old[i]==bit)
            v[0] += d
            v[1] += d
            v[2] += int(bool(old[i]&bit) and not new[i]&bit)
            v[3] += d if q==4 else 0
        return v

    v = value(known)
    for indices,variants in coupled:
        outcomes = [value(zip(indices,ys,strict=True)) for ys in variants]
        for j,op in enumerate((min,max,max,min)):
            v[j] += op(row[j] for row in outcomes)
    return dict(zip(('min_gain','max_gain','max_extra','min_q4'),v,strict=True))


def grade(refs,pairs,split,rows):
    known,coupled,info = split
    *cols,slots = zip(*rows,strict=True)
    by = dict(zip(NAMES,cols,strict=True))
    for k,col in by.items():
        old = by['base' if k=='unique' else k.split('_')[0]]
        cells = defaultdict(Counter)
        diff = Counter(change(known,coupled,old,col))
        diff['n'] = len(refs)
        diff['changed'] = sum(x!=y for x,y in zip(old,col,strict=True))
        for j,(lane,y,_,onset,_) in enumerate(refs):
            if lane is None:
                continue
            b.tally(cells[f'q{y}'],col[j],y,old[j])
            if onset=='strict':
                b.tally(cells[f'first_q{y}'],col[j],y,old[j])
        for q,left,right in pairs:
            correct = col[left]==1 and col[right]==1<<q
            prior = old[left]==1 and old[right]==1<<q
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
    check(data['names']==[*NAMES,'slot'] and data['modes']==list(MODES))
    baseline = json.loads(prior.DEST.read_bytes())
    check(baseline['seal']==h.PREV and baseline['script']==a.c.digest(HERE/'score231.py'))
    totals = defaultdict(lambda:bounds.extrema([],[],[]))
    diffs = defaultdict(Counter)
    results = defaultdict(lambda:defaultdict(Counter))
    counts = defaultdict(Counter)
    runs = defaultdict(list)
    slots = defaultdict(Counter)
    for part in a.PARTS:
        for i,rec in enumerate(a.source(folder,part)):
            refs = list(b.prev.reference(rec))
            pairs = list(b.paired(refs,list(b.observations(rec))))
            split = bounds.split(rec)
            for mode in MODES:
                prefix = f'{part}/{mode}'
                encoded = data['records'].pop(f'{part}/{i}/{mode}')
                rows = h.decode(encoded)
                check(len(rows)==len(refs)==split[2]['n'])
                batch = counts[prefix]
                batch.update(split[2])
                batch.update(runs=1,stops=int(bool(encoded[3])))
                batch['peak'] = max(batch['peak'],encoded[4])
                for row,(lane,y,*_) in zip(rows,refs,strict=True):
                    choice = row[-1]
                    if not choice:
                        continue
                    outcome = 'unknown' if lane is None else 'correct' if lane+1==choice else 'wrong'
                    slots[prefix][outcome]+=1
                    slots[prefix]['total']+=1
                for name,diff,cells,estimate in grade(refs,pairs,split,rows):
                    k = f'{prefix}/{name}'
                    bounds.integrate(totals[k],estimate)
                    diffs[k].update(diff)
                    for cell,values in cells.items():
                        results[k][cell].update(values)
                    runs[k].append([diff[n] for n in FIELDS])
    check(not data['records'] and counts==baseline['counts'])
    for prefix in counts:
        for name in ('base','fixed','common'):
            k = f'{prefix}/{name}'
            ref = baseline['limits'][k] if name=='base' else baseline['controls'][k]['limits']
            check(bounds.summarize(totals[k])==ref)
    return dict(seal=LOCK,script=a.c.digest(Path(__file__)),slots=slots,counts=counts,
                delta=diffs,known_lane=results,limits={k:bounds.summarize(v) for k,v in totals.items()},
                runs=runs,run_fields=FIELDS,timely=None,corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,score(Path(sys.argv[1])),len(sys.argv)==3))
