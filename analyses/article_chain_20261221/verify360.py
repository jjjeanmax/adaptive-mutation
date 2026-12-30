"""Independent check of role counts and deadline totals from aggregate files.

Recreate enrolments only, never service actions, machine timing or forecasts.
Explicitly enumerate possible remaining role assignments, without the observer.
"""
from collections import Counter, defaultdict
from itertools import combinations
import json
from pathlib import Path
from random import Random
import sys

HERE = Path(__file__).absolute().parent
sys.path.insert(0,str(HERE))
from trial359 import MODES, assignment


def require(condition):
    if not condition:
        raise ValueError('incompatible counts')


def load(name):
    return json.loads((HERE/name).read_bytes())


def complete(roles, dropped):
    remaining = sum(roles[i] for i in dropped)
    alternatives = list(combinations(dropped,remaining))
    return [{int(i in chosen) for chosen in alternatives} if i in dropped
            else {roles[i]} for i in range(6)]


def check_owners():
    actual = load('owner360.json')
    pins = actual['pins']
    rng = Random(int(pins['commit'],16))
    total = defaultdict(Counter)
    homogeneous = changed = 0
    for mode in MODES:
        for _ in range(12):
            design = assignment(rng,mode,3)
            truth = [int(bool(t.ticket)) for t in design[3]]
            shift, order = design[6:8]
            wrong = truth.copy()
            for a,b in zip(shift,shift[1:]+shift[:1]):
                wrong[a] = truth[b]
                require(a!=b)
                changed += int(wrong[a]!=truth[a])
            homogeneous += int(len({truth[i] for i in order[:3]})==1)
            for case in ('clean','common','miss1','miss3','miss6','owner_bad','both_bad','revision'):
                drop = order[:int(case[-1])] if case.startswith('miss') else []
                a = truth if case in ('clean','revision','owner_bad') else wrong
                b = wrong if case in ('both_bad','owner_bad') else truth
                inferred = complete(b,drop)
                for i,t in enumerate(truth):
                    variants = dict(channels={a[i]},direct={0,1} if i in drop else {b[i]},
                                    owner=inferred[i],either=inferred[i] | {a[i]})
                    for method,possible in variants.items():
                        counts = total[case+'/'+method]
                        if case=='revision' and method!='channels':
                            possible = {0,1}
                            counts['stopped_groups'] += int(i==0)
                        key = 'excluded' if t not in possible else (
                              'correct' if len(possible)==1 else 'ambiguous')
                        counts[key] += 1
                        if i in drop:
                            counts['absent_'+key] += 1
    require(set(total)==set(actual['counts']))
    require(all(v==Counter(actual['counts'][key]) for key,v in total.items()))
    require(len(actual['futures'])==8 and all(
        v==({'correct':360} if k.startswith('aligned/') else {'excluded':360})
        for k,v in actual['futures'].items()))
    print('owners',len(total), 'groups with 3 equal remaining roles',homogeneous,
          'changed roles after permutation',changed)


def check_timing():
    timing = load('timing360.json')
    rows = timing['results']
    for arm in ('prefix','joint'):
        summary = rows[arm+'/all']
        for field in ('jobs','correct','next_control','next_live','phase_control','phase',
                      'before_last_input','revoked','excluded','abstained'):
            for partition in (['q'+str(i) for i in range(6)],['pos'+str(i+1) for i in range(6)],
                              ['0','4','64']):
                require(sum(rows[arm+'/'+p][field] for p in partition)==summary[field])
    diff = timing['paired']
    values = [x for v in diff['deltas'].values() for x in v]
    require(len(values)==60 and sum(values)==diff['delta']==
            rows['prefix/all']['next_control']-rows['joint/all']['next_control'])
    print('timing, per-group differences',dict(Counter(values)))


def check_choices():
    totals = load('kt_bundles356.json')['totals']
    use = load('kt_use355.json')['rules']['by_phase']
    require(sum(v['n'] for v in use.values())==1152)
    require(sum(v['control'] for v in use.values())==totals['none'][0])
    require(all(v['reverse']==0 and v['control']-v['changed']==v['delayed']
                and v['later']<=v['delayed'] for v in use.values()))
    expected = [sum(v[key] for v in use.values()) for key in
                ('changed','later','regular_late','regular_n')]
    at_deadline,later_on_delayed,late,n = expected
    on_time,final,late2,n2 = totals['by_phase']
    require((at_deadline,late,n)==(on_time,late2,n2))
    # at_end for jobs already late in control is absent from the stratified
    # table. It cannot be inferred by assuming they all finished afterwards.
    residual = final-on_time-later_on_delayed
    require(0<=residual<=1152-totals['none'][0])
    print('later among tasks already late in control',residual)
    print('phase, by observed use in control',[(k,v['n'],v['delayed']) for k,v in use.items()])


if __name__=='__main__':
    check_owners()
    check_timing()
    check_choices()
