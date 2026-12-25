"""Count necessary answer changes at fixed labels and fixed observation times.

A retrospective best case, with no restriction that an estimator could
realize the changes. No predictions, labels or timings are rewritten.
"""
from collections import Counter, defaultdict
from pathlib import Path
import sys

from scored144 import PIN, verify, trial, p, read, save, digest, check, HERE, ref, edges

PARTS = ('tie','first','later','routine','separate')
TARGETS = ('logical','local1','local256','archive_room')


def positions(run, refs):
    # Same actor, same episode, same phase interval as handover144.
    parts = ['routine' if x[2]=='legit' else 'separate' for x in refs]
    for event in edges.segments(run,refs,Counter()):
        first = None
        for k in event.calls:
            stamp = refs[k][0]
            check(parts[k]=='separate' and event.start<=stamp)
            if stamp==event.start:
                parts[k] = 'tie'
            elif first is None:
                parts[k] = 'first'
                first = stamp
            else:
                check(first<stamp)
                parts[k] = 'later'
    for k,x in enumerate(refs):
        check((parts[k]=='tie')==(x[5] and x[2]=='agent'))
    return parts


def counts(cell, q, mask, available):
    check(type(mask) is int and 0<mask<64 and type(q) is int and 0<=q<6)
    right = mask==1<<q
    excluded = not mask & (1<<q)
    cell['n'] += 1
    cell['single'] += int(mask.bit_count()==1)
    cell['right'] += int(right)
    cell['excluded'] += int(excluded)
    cell['ambiguous'] += int(mask.bit_count()>1)
    cell['covered_ambiguous'] += int(not right and not excluded)
    cell['available'] += int(available)
    cell['timely'] += int(right and available)
    cell['overlap'] += int(excluded and available)


def minimum(n, need, excessive, unused, exclusions, shared):
    """Minimum unit-cost edits meeting both deficits, None if impossible.

    Each edit can recover one singleton when eligible, remove one
    exclusion, or both. Count the joint edits only once.
    """
    check(need>=0 and excessive>=0)
    check(0<=shared<=min(unused,exclusions) and unused+exclusions-shared<=n)
    if unused<need or exclusions<excessive:
        return None
    return max(need,excessive,need+excessive-shared)


def quantify(total, free):
    """All allowed rows within the specified subset have zero edit cost."""
    n = total['n']
    check(n>0 and free['n']<=n)
    required = (4*n+4)//5
    cap = n//20
    potential = total['timely']+free['available']-free['timely']
    lowest = total['excluded']-free['excluded']
    gain = max(0,required-potential)
    remove = max(0,lowest-cap)
    remain = total['available']-potential
    outside = minimum(n-free['n'],gain,remove,remain,lowest,total['overlap']-free['overlap'])
    return dict(required=required, cap=cap, possible_right=potential,
                remaining_exclusions=lowest, minimum_outside=outside,
                enough=outside==0, widen_only=total['timely']>=required and lowest<=cap)


def describe(groups):
    total = Counter()
    for cell in groups.values():
        total.update(cell)
    by_zone = {}
    for key,parts in (('none',()),('ties',('tie',)),('ties_first',('tie','first'))):
        subset = sum((groups[k] for k in parts),Counter())
        by_zone[key] = quantify(total,subset)
    return dict(parts={k:{field:g[field] for field in total} for k,g in groups.items()},
                total=total, limits=by_zone)


def extract(data, mode, i):
    masks = None
    ok = {}
    for size in trial.SIZES:
        n,encoded,clock,_ = data['batches'].pop(f'{size}/{mode}/{i}')
        rows = p.unpack(encoded)
        current, flags = [],[]
        for row,times in zip(rows,p.unpack(clock),strict=True):
            verify(row)
            check(row[0]==row[1])
            current.append(row[1])  # checked field only
            control,_,_,ready,end = times
            flags.append(ready < min(control,end,ref.LIMIT))
        check(n==len(rows) and (masks is None or masks==current))
        masks = current
        ok[f'local{size}'] = flags
    return masks,ok


def audit(root):
    p.provenance(root)
    check(digest(HERE/'times144.json')==PIN)
    data = read(trial.NAME)
    check(data['seed']==trial.SEED and data['pins']==trial.pins())
    prior = read('scored144')
    check(prior['trace']==PIN)
    results = defaultdict(lambda:{name:Counter() for name in PARTS})
    totals = Counter()
    for i,run in enumerate(p.m.source(root)):
        refs = ref.reference(run)
        parts = positions(run,refs)
        totals.update(parts)
        totals['coincident_routine'] += sum(x[5] and x[2]=='legit' for x in refs)
        for mode in trial.MODES:
            masks,ok = extract(data,mode,i)
            for k,(x,part,m) in enumerate(zip(refs,parts,masks,strict=True)):
                q = x[3]
                for kind in TARGETS:
                    available = x[0]<x[1] if kind=='archive_room' else kind=='logical' or ok[kind][k]
                    counts(results[f'{mode}/{kind}/q{q}'][part],q,m,available)
    check(i==11 and not data['batches'])
    cases = {tag:describe(groups) for tag,groups in results.items()}
    for mode in trial.MODES:
        for q in range(6):
            for size in trial.SIZES:
                key = f'{size}/{mode}/checked/q{q}'
                old = prior['groups'][key]
                visits = prior['transitions'][key]
                case = cases[f'{mode}/local{size}/q{q}']
                check(all(case['total'][k]==old[k] for k in
                          ('n','right','excluded','ambiguous','available','timely')))
                check(visits['tied_calls']==case['parts']['tie']['n'])
                check(visits['followup']==case['parts']['first']['n'])
                check(visits['first_right']==case['parts']['first']['right'])
                check(visits['first_excluded']==case['parts']['first']['excluded'])
    return dict(source=PIN, positions=totals, cases=cases)


if __name__=='__main__':
    save('boundary145',audit(Path(sys.argv[1])),sys.argv[2:])
