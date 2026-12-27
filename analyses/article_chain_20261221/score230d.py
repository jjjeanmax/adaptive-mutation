"""Audit pre-recorded estimates under all admissible retrospective assignments."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

import capture230d as h
from capture230d import HERE, a, check, MODES, NAMES, verify_or_write
import score222 as b
import bounds224 as bounds

LOCK = '16159843dcc860b315080e2020ff7f58b2ece55b89c9411dd2e2fb1a1adcddd0'
DEST = HERE/'score230d.json'


def delta(known, coupled, old, new):
    """Minimum new correct q4 and maximum newly excluded truths, per whole block."""
    def count(rows):
        gained = lost = 0
        for i,q in rows:
            if old[i] == new[i]:
                continue
            check(new[i]&old[i] == new[i] and new[i]&16)
            gained += int(q == 4 and new[i] == 16)
            lost += int(bool(old[i]&(1<<q)) and not new[i]&(1<<q))
        return gained,lost

    gain,extra = count(known)
    for indices,variants in coupled:
        outcomes = [count(zip(indices,ys,strict=True)) for ys in variants]
        gain += min(x for x,_ in outcomes)
        extra += max(y for _,y in outcomes)
    return gain,extra


def compare(col,old,refs,pairs,known,coupled):
    gain,extra = delta(known,coupled,old,col)
    diff = Counter(n=len(refs),min_gain=gain,max_extra=extra,
                   runs_gain=int(gain>0),runs_extra=int(extra>0))
    cells = defaultdict(Counter)
    for j,(lane,y,_,onset,_) in enumerate(refs):
        v = col[j]
        if v != old[j]:
            diff['changed'] += 1
            diff['to_q4'] += int(v==16)
        if lane is None:
            diff['unresolved'] += 1
            continue
        b.tally(cells[f'q{y}'],v,y,old[j])
        if y == 4 and onset == 'strict':
            b.tally(cells['strict_q4'],v,y,old[j])
    for q,left,right in pairs:
        both = col[left]==1 and col[right]==1<<q
        prior = old[left]==1 and old[right]==1<<q
        cells[f'pairs_q{q}'].update(n=1,both=int(both),
            routine_excluded=int(not col[left]&1),target_excluded=int(not col[right]&(1<<q)),
            gained=int(both and not prior),lost=int(prior and not both))
        diff['lost_pairs'] += int(prior and not both)
        diff['gained_pairs'] += int(both and not prior)
    return diff,cells


def score(folder):
    data = json.loads(h.SEAL.read_bytes())
    check(verify_or_write(h.SEAL,data,False)==LOCK and data['pins']==h.pins())
    check(data['names']==list(NAMES) and data['modes']==list(MODES))
    baseline = json.loads(h.base.SEAL.read_bytes())
    check(verify_or_write(h.base.SEAL,baseline,False)==b.LOCK and baseline["pins"]==h.base.pins())
    check(baseline['methods'][2:4]==['fixed','common'])
    totals = defaultdict(lambda:bounds.extrema([],[],[]))
    diffs = defaultdict(Counter)
    results = defaultdict(lambda:defaultdict(Counter))
    counts = defaultdict(Counter)
    runs = defaultdict(list)
    for part in a.PARTS:
        for i,rec in enumerate(a.source(folder,part)):
            refs = list(b.prev.reference(rec))
            pairs = list(b.paired(refs,list(b.observations(rec))))
            known,coupled,info = bounds.split(rec)
            for mode in MODES:
                key = f'{part}/{i}/{mode}'
                encoded = data['records'].pop(key)
                rows = h.decode(encoded)
                raw = h.base.decode(baseline["jobs"][key])
                check(len(raw)==5*len(rows)==5*len(refs)==5*info['n'])
                batch = counts[f'{part}/{mode}']
                batch.update(info)
                batch.update(runs=1,stops=int(bool(encoded[3])))
                batch['peak'] = max(batch['peak'],encoded[4])
                columns = dict(zip(NAMES,zip(*rows,strict=True),strict=True))
                columns.update(fixed=raw[2::5],common=raw[3::5])
                for name,col in columns.items():
                    src = columns[name.split('_')[0]]
                    k = f'{part}/{mode}/{name}'
                    estimate = bounds.extrema(known,coupled,col)
                    bounds.integrate(totals[k],estimate)
                    diff,cells = compare(col,src,refs,pairs,known,coupled)
                    diff['all_pass'] = int(all(row[4][0] and bounds.robust(row) for row in estimate))
                    diff['q4_pass'] = int(estimate[4][4][0]>0 and bounds.robust(estimate[4]))
                    diffs[k].update(diff)
                    if src is not col:
                        runs[k].append([diff[n] for n in ('n','changed','min_gain','max_extra',
                                                          'lost_pairs','gained_pairs')])
                    for cell,values in cells.items():
                        results[k][cell].update(values)
    check(not data['records'])
    for k,d in diffs.items():
        check(d['n']==a.N[k.split('/')[0]])
    return dict(seal=LOCK,base=b.LOCK,script=a.c.digest(Path(__file__)),
                counts=counts,delta=diffs,known_lane=results,
                limits={k:bounds.summarize(v) for k,v in totals.items()},
                runs=runs,run_fields=['n','changed','min_gain','max_extra','lost_pairs','gained_pairs'],
                transfer={k:bool(d['min_gain'] and not d['max_extra'] and not d['lost_pairs'])
                          for k,d in diffs.items() if k in runs})


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,score(Path(sys.argv[1])),len(sys.argv)==3))
