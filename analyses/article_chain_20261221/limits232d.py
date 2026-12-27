"""Bounds for narrowing and an optimistic, *offline* current-owner diagnostic.

Only for scoring. Never pass the evaluator's retrospective lane to a live
estimator. Its history includes only earlier, unlabelled observations.
"""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

import score232 as previous
from score232 import HERE,MODES,a,b,h,check,verify_or_write
import capture222 as base
from fit222 import examples, HandlerHistory, HandlerPhase

DEST = HERE/'limits232d.json'
NAMES = ('fixed','every','common','owner81','owner50')


def maximum(values,truth):
    """Simultaneous correctness for all sides of one match."""
    check(len(values)==len(truth) in (1,2))
    good = values==truth
    excluded = [not (v&t) for v,t in zip(values,truth,strict=True)]
    wrong = [v.bit_count()==1 and v!=t for v,t in zip(values,truth,strict=True)]
    tally = dict(n=1,correct=int(good),possible=int(not any(excluded)),
                 locked=int(any(wrong)),sides=sum(excluded),single_errors=sum(wrong))
    if len(values)==2:
        left,right = excluded
        tally.update(left_only=int(left and not right),right_only=int(right and not left),
                     both_out=int(left and right),equal=int(values[0]==values[1]))
    return tally


def alternatives(model,options,kind):
    # Evaluate each hypothetical line. Actual owner supplied only to tally().
    rows = []
    for lane in (0,1):
        possible = {(x[lane],None) for x in options if x[lane] is not None}
        rows.append(model.decisions(possible,kind)[1:3] if possible else None)
    return rows


def tally(cells,key,indices,refs,answers,options):
    labels = tuple(1<<refs[j][1] for j in indices)
    scores = []
    guesses = []
    for j in indices:
        who = refs[j][0]
        check(who in (0,1) and options[j][who] is not None)
        guesses.append((*answers[j],*options[j][who]))
    for name,col in zip(NAMES,zip(*guesses,strict=True),strict=True):
        counts = maximum(col,labels)
        scores.append(counts['correct'])
        cells[key+'/'+name].update(counts)
    for start,method in ((0,'owner81'),(2,'owner50')):
        before = scores[start]
        after = scores[NAMES.index(method)]
        cells[key+'/'+method].update(gained=int(after and not before),lost=int(before and not after))
        for j,label in zip(indices,labels,strict=True):
            votes = {x[int(start==2)] for x in options[j] if x is not None}
            check(votes)
            both = None not in options[j]
            identical = both and len(votes)==1
            base_mask = answers[j][start]
            cells[key+'/'+method].update(
                one_candidate=int(not both),two_same=int(identical),two_different=int(len(votes)==2),
                same_and_wrong=int(identical and base_mask in votes and not base_mask&label),
                no_correct_line=int(label not in votes))

def audit(folder):
    seal = json.loads(h.SEAL.read_bytes())
    check(verify_or_write(h.SEAL,seal,False)==previous.LOCK and seal['pins']==h.pins())
    prior = json.loads(base.SEAL.read_bytes())
    check(verify_or_write(base.SEAL,prior,False)==h.prev.prev.CONTROL)
    check(prior['pins']==base.pins())
    model = HandlerPhase(h.models()[0])
    check(model.common==50)
    totals = defaultdict(Counter)
    count = Counter()
    for part in a.PARTS:
        for i,rec in enumerate(a.source(folder,part)):
            refs = list(b.prev.reference(rec))
            pairs = list(b.paired(refs,list(b.observations(rec))))
            groups = [(f'pair_q{q}',(x,y)) for q,x,y in pairs]
            groups.extend((f'first_q{y}',(j,)) for j,(_,y,_,onset,_) in enumerate(refs)
                          if onset=='strict' and y)
            needed = {j for key,ids in groups for j in ids}
            stream = list(h.timed(rec))
            for mode in MODES:
                prefix = f'{part}/{mode}'
                key = f'{part}/{i}/{mode}'
                old = base.decode(prior['jobs'].pop(key))
                now = h.decode(seal['records'].pop(key))
                check(len(now)==len(refs)==len(old)//5)
                forecasts = [(r[0],r[2],common) for r,common in zip(now,old[3::5],strict=True)]
                check(bytes(v[0] for v in forecasts)==old[2::5])
                options = {}
                tracker = HandlerHistory()
                for j,(_,kind,paths) in enumerate(examples(stream,i,mode,tracker)):
                    if j in needed:
                        check(model.decisions(paths,kind)[1:3]==(forecasts[j][0],forecasts[j][2]))
                        options[j] = alternatives(model,paths,kind)
                check(tracker.reason is None and set(options)==needed)
                count[prefix] += len(refs)
                for key,ids in groups:
                    tally(totals,prefix+'/'+key,ids,refs,forecasts,options)
        print(part,flush=True)
    check(not seal['records'] and not prior['jobs'])
    score = json.loads(previous.DEST.read_bytes())
    check(score['seal']==previous.LOCK)
    for k,v in totals.items():
        p,m,g,name = k.split('/')
        if name in ('fixed','every'):
            row = score['known_lane'][f'{p}/{m}/{name}'][g.replace('pair_','pairs_')]
            check(v['n']==row['n'])
            check(v['correct']==row['both' if g.startswith('pair_') else 'correct'])
        check(v['correct']<=v['possible']<=v['n']-v['locked'])
        v['min_recover_for_80'] = max(0,(4*v['n']+4)//5-v['possible'])
    return dict(plan=a.c.digest(HERE/'PLAN232D.md'),script=a.c.digest(Path(__file__)),
                seal=previous.LOCK,base=h.prev.prev.CONTROL,counts=count,cells=totals,
                owner_available_at_decision=False,timely=None,corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,audit(Path(sys.argv[1])),len(sys.argv)==3))
