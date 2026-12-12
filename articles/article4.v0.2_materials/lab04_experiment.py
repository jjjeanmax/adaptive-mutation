"""Reproduce the finite forecasting experiment with Python's standard library."""
from collections import Counter, defaultdict
from fractions import Fraction
import csv
import hashlib
import itertools
import json
from pathlib import Path
import sys

FILES = Path(__file__).resolve().parent
ACTIONS = ('AE','AS')

def available(action, flag):
    return flag not in ('all_stale','missing_A0_forecast','no_independent_evidence') and not (flag=='AE_stale' and action=='AE')

def select(paths, forecasts, flag, limits, scales, enforce_limits=True):
    """Return one decision and its reason on a finite validated catalog."""
    if flag=='missing_A0_forecast':
        return 'A0','missing_reference'
    if flag=='no_independent_evidence':
        return 'A0','insufficient_evidence'
    eligible=[]
    positive=[]
    for action,upper in zip(ACTIONS, forecasts[1:]):
        if not available(action,flag):
            continue
        if enforce_limits and any(u>b for u,b in zip(upper,limits)):
            continue
        eligible.append(action)
        coverage=min(Fraction(sum(action[-1] in route for route in hyp),len(hyp)) for hyp in paths)
        if coverage:
            load=max(Fraction(max(0,u-u0),s) for u,u0,s in zip(upper, forecasts[0],scales))
            positive.append((action,(-coverage,*upper),(-coverage,load,action)))
    if not eligible:
        return 'A0','no_admissible_mutation'
    if not positive:
        return 'A0','no_positive_coverage'
    frontier=[]
    for action,vector,key in positive:
        if not any(other!=vector and all(x<=y for x,y in zip(other,vector)) for _,other,_ in positive):
            frontier.append((key,action))
    return min(frontier)[1],'chosen'

def oracle(paths, forecasts, flag, limits, scales):
    """Independent two-candidate truth table using integer cross products.

    All normalized costs share one integer denominator. Coverage scores share
    the product of path counts. A point satisfying the service constraints
    remains eligible even if the no-change baseline violates a constraint.
    """
    from math import prod
    if flag in ('missing_A0_forecast','no_independent_evidence','all_stale'):
        return 'A0'
    rows={}
    denominator=prod(len(h) for h in paths)
    cost_den=prod(scales)
    for i, key in enumerate(('E','S'),1):
        bounds=forecasts[i]
        if i==1 and flag=='AE_stale' or any(b-x<0 for b,x in zip(limits,bounds)):
            continue
        scores=[sum(word.count(key)>0 for word in group)*(denominator//len(group)) for group in paths]
        reward=min(scores)
        if reward<=0:continue
        charge=max([0]+[(bounds[j]-forecasts[0][j])*(cost_den//scales[j]) for j in range(len(scales))])
        rows['A'+key]=(reward,bounds,charge)
    for a,(ga,ua,ca) in rows.items():
        wins=True
        for b,(gb,ub,cb) in rows.items():
            if a==b:continue
            # With exactly two alternatives the complete pairwise comparison
            # can first rank benefit, then dominance, then normalized cost.
            if gb!=ga:
                wins=ga>gb
            elif ua!=ub and all(x<=y for x,y in zip(ua,ub)):
                wins=True
            elif ua!=ub and all(y<=x for x,y in zip(ua,ub)):
                wins=False
            else:
                wins=(ca,a)<(cb,b)
        if wins:return a
    return 'A0'

def run():
    proto=FILES/'protocol.json'
    cfg=json.loads(proto.read_bytes())
    counts=Counter()
    reasons=defaultdict(Counter)
    by_profile=defaultdict(Counter)
    by_paths=defaultdict(Counter)
    flags=('method','ablation')
    with (FILES/'decisions.csv').open('w',encoding='utf-8',newline='') as f:
        writer=csv.writer(f)
        writer.writerow(['path_family','profile','availability','limit_errors','limit_ms','limit_cpu_pct','limit_recovery_sec','method','ablation','oracle'])
        for h,paths in cfg['dependent_paths'].items():
            for profile,forecasts in cfg['forecasts_in_A0_AE_AS_order'].items():
                for flag in cfg['availability']:
                    for limits in itertools.product(*cfg['limits_axes']):
                        counts['cases']+=1
                        a=select(paths,forecasts,flag,limits,cfg['scales'])
                        b=select(paths,forecasts,flag,limits,cfg['scales'],False)
                        ref=oracle(paths,forecasts,flag,limits,cfg['scales'])
                        counts['reference_mismatch']+=a[0]!=ref
                        counts['no_eligible_numeric_mutation']+=not any(available(action,flag) and all(x<=y for x,y in zip(u,limits)) for action,u in zip(ACTIONS,forecasts[1:]))
                        counts['no_mutation_in_limits_given_complete_forecasts']+=flag=='ok' and all(any(x>y for x,y in zip(u,limits)) for u in forecasts[1:])
                        for label,(action,reason) in zip(flags,(a,b)):
                            reasons[label][reason]+=1
                            upper=forecasts[('A0',*ACTIONS).index(action)]
                            values={'cases':1,'mutations':int(action!='A0'),'A0':int(action=='A0'),
                                    'violating_mutations':int(action!='A0' and any(x>y for x,y in zip(upper,limits))),
                                    'violating_A0':int(action=='A0' and flag!='missing_A0_forecast' and any(x>y for x,y in zip(upper,limits))),
                                    'A0_unknown':int(action=='A0' and flag=='missing_A0_forecast')}
                            for metric,v in values.items():
                                k=label+'_'+metric
                                counts[k]+=v
                                by_profile[profile][k]+=v
                                by_paths[h][k]+=v
                        writer.writerow([h,profile,flag,*limits,a[0],b[0],ref])
    assert counts['cases']==cfg['expected_cases']
    if counts['reference_mismatch']:raise AssertionError(counts)
    digest=lambda file:hashlib.sha256(file.read_bytes()).hexdigest()
    result={'protocol_sha256':digest(proto),'script_sha256':digest(Path(__file__)),
            'rows_sha256':digest(FILES/'decisions.csv'),'python':sys.version,'counts':counts,
            'reasons':reasons,'by_paths':by_paths,'by_forecast_profile':by_profile}
    (FILES/'results.json').write_text(json.dumps(result,indent=2),encoding='utf-8')
    print(json.dumps({'counts':counts,'reasons':reasons},indent=2))

if __name__=='__main__':run()
