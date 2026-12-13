#!/usr/bin/env python3
"""Supplementary reconstruction / property checks, separate from the 1600-case grid."""
import csv
import itertools
import json
from collections import Counter
from dataclasses import replace
from fractions import Fraction

import reproduce as r


def selected_score(result):
    return Fraction(result['G'][result['action']]) if result['action'] != 'a0' else Fraction(0)


def flip_action(action):
    return {'aE': 'aS', 'aS': 'aE', 'a0': 'a0'}[action]


def flip_paths(paths):
    translation=str.maketrans('ES', 'SE')
    return tuple(tuple(p.translate(translation) for p in h) for h in paths)


def flip_status(status):
    return {'E_stale': 'S_stale', 'S_stale': 'E_stale'}.get(status,status)


def no_secondary_cost(x):
    result=r.select(x)
    if result['reason'] != 'selected':
        return result['action']
    return min(result['front'], key=lambda a: (-Fraction(result['G'][a]),r.ORDER[a]))


def main():
    original=list(r.grid(r.ORIGINAL_STATUSES))
    expanded=list(r.grid(r.EXPANDED_STATUSES))
    expanded_rows=r.evaluate(r.EXPANDED_STATUSES)
    expanded_summary=r.summarize(expanded_rows)
    expanded_summary['status']='Supplementary analysis: original 1600 rows plus 320 S_stale rows, not independent samples.'
    (r.HERE/'summary_expanded.json').write_text(json.dumps(expanded_summary,ensure_ascii=False,indent=2)+'\n')
    r.write_rows(r.HERE/'decisions_expanded_1920.csv',expanded_rows)

    # Does the secondary criterion or Pareto filter actually affect this design?
    ablation_rows=[]
    for i,x in enumerate(original,1):
        standard=r.select(x)
        no_c=no_secondary_cost(x)
        no_p=r.select(x,pareto=False)
        reverse_tie=r.select(x,action_order={'aS':0,'aE':1})
        ablation_rows.append(dict(case_id=i,family=x.family,profile=x.profile,status=x.status,
            limits=';'.join(map(str,x.limits)),standard=standard['action'],
            without_C=no_c,without_Pareto=no_p['action'],reverse_tie=reverse_tie['action']))
    with (r.HERE/'selection_ablation_1600.csv').open('w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=list(ablation_rows[0]));w.writeheader();w.writerows(ablation_rows)
    criterion_checks={key:sum(z['standard'] != z[key] for z in ablation_rows)
                      for key in ('without_C','without_Pareto','reverse_tie')}

    # Monotonicity when only constraints are relaxed, comparing all strict ordered
    # comparable pairs in the 2^4 grid (3^4 - 2^4 = 65 per fixed other input).
    limit_list=list(itertools.product(*r.LIMIT_LEVELS))
    ordered=[(b1,b2) for b1 in limit_list for b2 in limit_list
             if b1 != b2 and all(u <= v for u,v in zip(b1,b2))]
    pairs=feasibility_failures=coverage_failures=0
    for family,profile,status in itertools.product(r.FAMILIES,r.PROFILES,r.EXPANDED_STATUSES):
        for b1,b2 in ordered:
            x1=r.Input(family,profile,status,b1);x2=replace(x1,limits=b2)
            z1=r.select(x1);z2=r.select(x2)
            pairs+=1
            feasibility_failures+=not set(z1['feasible']).issubset(z2['feasible'])
            coverage_failures+=selected_score(z1)>selected_score(z2)
    assert feasibility_failures==coverage_failures==0

    # Rename the full physical problem, including the algorithm's arbitrary
    # tie-order. Fixed E-first order is intentionally label-dependent at a tie.
    mirror_results={}
    for numeric,label in ((True,'full'),(False,'without_numeric')):
        bad_transported=bad_fixed=0
        for x in expanded:
            U=r.PROFILES[x.profile]
            mirrored={'a0':U['a0'],'aE':U['aS'],'aS':U['aE']}
            mirrored_paths=flip_paths(r.FAMILIES[x.family])
            mx=replace(x,status=flip_status(x.status))
            expected=flip_action(r.select(x,numeric_checks=numeric)['action'])
            transported=r.select(mx,numeric_checks=numeric,forecasts=mirrored,
                                 paths=mirrored_paths,action_order={'aS':0,'aE':1})['action']
            fixed=r.select(mx,numeric_checks=numeric,forecasts=mirrored,
                           paths=mirrored_paths)['action']
            bad_transported+=transported!=expected
            bad_fixed+=fixed!=expected
        assert bad_transported==0
        mirror_results[label]=dict(pairs=len(expanded),transported_order_mismatches=bad_transported,
                                    fixed_E_first_mismatches=bad_fixed)

    # Three constructed cases exercise a mechanism absent from the original grid.
    cases=[]
    def case(name,x,U,expected,scales=r.SCALES):
        z=r.select(x,forecasts=U,scales=scales)
        ref=r.reference(x,forecasts=U,scales=scales)
        assert z['action']==ref==expected
        cases.append(dict(name=name,input=dict(family=x.family,profile='constructed',status=x.status,
            limits=x.limits,forecasts=U,scales=scales),expected=expected,result=z,reference=ref))
    case('known_violating_baseline_with_feasible_mutation',
         r.Input('E_more','overloaded','all_current',(0,110,65,4)),
         {'a0':(2,140,80,0),'aE':(0,100,60,2),'aS':(1,105,65,4)},'aE')
    tradeoff={'a0':(0,95,50,0),'aE':(0,110,70,4),'aS':(1,105,60,6)}
    x=r.Input('equal','equal_forecasts','all_current',(1,130,75,8))
    case('equal_coverage_nondominated_vectors_default_scales',x,tradeoff,'aS')
    case('equal_coverage_nondominated_vectors_CPU_scale_20',x,tradeoff,'aE',scales=(1,20,20,4))

    # Weighted continuation bookkeeping. Duplicating a record at full weight is
    # a changed model; splitting its weight between aliases preserves coverage.
    def weighted_g(records,symbol):
        return sum(weight for requirements,weight in records if symbol in requirements)/sum(
            weight for _,weight in records)
    original_records=(('E',Fraction(1)),('S',Fraction(1)))
    duplicate_records=(('E',Fraction(1)),('E',Fraction(1)),('S',Fraction(1)))
    split_records=(('E',Fraction(1,2)),('E',Fraction(1,2)),('S',Fraction(1)))
    representations={name:{symbol:str(weighted_g(records,symbol)) for symbol in ('E','S')}
        for name,records in [('original',original_records),('duplicated_full_weight',duplicate_records),
                            ('split_weight',split_records)]}
    assert representations['original']==representations['split_weight']
    alias_x=r.Input('equal','S_lower','all_current',(1,130,75,8))
    alias_decisions=dict(original=r.select(alias_x,paths=(('E','S'),))['action'],
        duplicated_full_weight=r.select(alias_x,paths=(('E','E','S'),))['action'])
    assert alias_decisions=={'original':'aS','duplicated_full_weight':'aE'}

    summary=dict(
        analysis_status='Supplementary, deterministic and stipulated. No service experiments or statistical samples.',
        original_selection_ablation=dict(n=len(original),changed_decisions=criterion_checks),
        relaxed_limits=dict(ordered_pairs_per_fixed_input=len(ordered),comparisons=pairs,
            feasible_set_inclusion_failures=feasibility_failures,selected_G_decreases=coverage_failures,
            caveat='G(a0)=0 only for this check; no claim about actual attack success or actual service quality.'),
        label_mirror=mirror_results,
        constructed_selection_cases=dict(n=len(cases),passed=len(cases),cases=cases),
        representation_check=dict(coverage=representations,decisions=alias_decisions,
            conclusion='Weights measure stipulated continuation mass. Splitting a weight preserves coverage; duplicating full weight changes the model.'))
    (r.HERE/'supplementary_checks.json').write_text(json.dumps(summary,ensure_ascii=False,indent=2)+'\n')
    print(json.dumps(summary,ensure_ascii=False,indent=2))


if __name__=='__main__':
    main()
