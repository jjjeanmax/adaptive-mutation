"""Passive matched audit of an unchanged review161 run, only at the holder.

Usage: python -B -E matched163.py PLAN PLAN_SHA256 JOB JOB_SHA256 INPUT COMPLETION MASKS RECEIPTS REGISTRY INTERVALS APPLICATIONS
The plan digest is held independently BEFORE prediction or unblinding.
No claim of provenance, completeness of selection or independence.
"""
from collections import Counter, defaultdict
from io import BytesIO
import json
import sys

import review161 as base
from review161 import applied, original, require
from observe149 import opaque, strict, ns
from assure151 import clock

PAIR = frozenset(('regular','incident','case','method','service','resource'))
FIELDS = frozenset(('request','session','task','version','at'))
SIDES = ('regular','incident')
REASONS = ('scope','operation','unresolved','unverified','excluded','ambiguous',
           'replay','late','timing_unknown','timely')


def validate(plan):
    strict(plan, {'profile','uncertainty_ns','clock','pairs'})
    require(plan['profile']==base.PIN and plan['clock'] in ('original','replay'))
    ns(plan['uncertainty_ns'])
    require(type(plan['pairs']) is list and plan['pairs'])
    seen = set()
    roles = {}
    for pair in plan['pairs']:
        strict(pair,PAIR)
        opaque(pair['case'])
        require(pair['method'] in ('GET','POST'))
        ns(pair['service'])
        ns(pair['resource'])
        for side in SIDES:
            r = pair[side]
            strict(r,FIELDS)
            rid = opaque(r['request'])
            ns(r['at'])
            require(ns(r['version'])>0 and rid not in seen)
            seen.add(rid)
            task = (opaque(r['session']),opaque(r['task']),r['version'])
            role = (side, pair['case'] if side=='incident' else None)
            require(roles.setdefault(task,role)==role)


def assess(pair, records, index, inputs, answers, apps, u, original_clock):
    refs, predictions, timing = [],[],[]
    verified = True
    signature = tuple(pair[k] for k in ('method','service','resource'))
    for side in SIDES:
        key = pair[side]['request']
        row = records.get(key)
        if row is None or any(pair[side][k]!=row[k] for k in FIELDS):
            return None,'scope'
        seen = inputs.get(key)
        if seen is not None and seen[0]!=signature:
            return None,'operation'
        interval = clock._resolve(index,row,row['at'],2*u)
        if interval is None:
            return None,'unresolved'
        q,end = interval
        refs.append(q)
        pred = answers.get(key)
        ok = seen is not None and pred is not None and pred['bound'] and all(
            pred[k]==row[k] for k in FIELDS)
        if not ok:
            verified = False
            continue
        predictions.append(pred['mask'])
        attr = apps.get(key,{})
        proof, = seen[1]
        state,_ = applied.timing(row['at'],pred['arrival'],attr.get('applied'),
                                 attr.get('use_low'),attr.get('use_high'),
                                 (row['finish'],end,proof,row['valid_until']),2*u)
        timing.append(state)
    if refs[0]!=0 or refs[1]==0:
        return None,'unresolved'
    q = refs[1]
    if not verified:
        return q,'unverified'
    if any(not m & (1<<v) for m,v in zip(predictions,refs,strict=True)):
        return q,'excluded'
    if any(m.bit_count()!=1 for m in predictions):
        return q,'ambiguous'
    if not original_clock:
        return q,'replay'
    if 'late' in timing:
        return q,'late'
    return q,('timely' if timing==['before','before'] else 'timing_unknown')


def audit(plan, data):
    validate(plan)
    u = plan['uncertainty_ns']
    # Includes exact replay of all masks, including records outside the pairs.
    main = base.audit(data,u)
    original_clock = plan['clock']=='original'
    masks,receipts,roster,spans = (original._rows(data[k]) for k in original.FILES)
    answers = {x['request']:x for x in original._join(masks,receipts)}
    records = {x['request']:x for x in roster}
    apps = applied._applications(original._rows(data['applications']), answers, records)
    index = clock._index(spans)
    stream = BytesIO(data['stream'])
    inputs = {}
    for line,_ in zip(stream,stream,strict=True):
        entry = original._parse(line)
        limits = defaultdict(list)
        for proof in entry['assignments']:
            limits[proof['request']].append(proof['expires'])
        for c in entry['calls']:
            inputs[c['request']] = (tuple(c[k] for k in ('method','service','resource')),
                                    limits[c['request']])
    def blank():
        return dict(n=0,both_right=0,**dict.fromkeys(REASONS,0))
    totals = {k:blank() for k in ('all','unresolved',*(f'q{i}' for i in range(1,6)))}
    incidents = defaultdict(Counter)
    for pair in plan['pairs']:
        q,reason = assess(pair,records,index,inputs,answers,apps,u,original_clock)
        right = int(reason in ('timely','late','timing_unknown','replay'))
        for label in ('all','unresolved' if q is None else f'q{q}'):
            g = totals[label]
            g['n']+=1
            g['both_right']+=right
            g[reason]+=1
        counts = incidents[pair['case']]
        counts.update(n=1,both_right=right,timely=int(reason=='timely'),
                      excluded=int(reason=='excluded'))
    for group in totals.values():
        require(sum(group[k] for k in REASONS)==group['n'])
        if not original_clock:
            group['timely']=None
    return dict(profile=base.PIN, clock=plan['clock'], registry=main['total'],
                provenance_verified=False, corporate_validation=None,
                full_numeric_thresholds=main['numeric_thresholds_met'] if original_clock else None,
                pairs=totals, cases=len(incidents),
                cases_with_exclusions=sum(c['excluded']>0 for c in incidents.values()),
                cases_all_right=sum(c['n']==c['both_right'] for c in incidents.values()),
                cases_all_timely=(sum(c['n']==c['timely'] for c in incidents.values())
                                  if original_clock else None))


def review(plan_path,pin,job_path,job_pin,*paths):
    plan = original._parse(original._pinned(plan_path,pin))
    validate(plan)
    job = original._parse(original._pinned(job_path,job_pin))
    strict(job, set(base.FILES)|{'uncertainty_ns','profile'})
    require(job['profile']==plan['profile'] and ns(job['uncertainty_ns'])==plan['uncertainty_ns'])
    data = {k:original._pinned(p,job[k]) for k,p in zip(base.FILES,paths,strict=True)}
    return audit(plan,data)


def main(argv):
    if len(argv)!=len(base.FILES)+4:
        print(__doc__,file=sys.stderr)
        return 2
    try:
        print(json.dumps(review(*argv),sort_keys=True,allow_nan=False))
        return 0
    except (ValueError,TypeError,KeyError,StopIteration,OSError,RecursionError,
            OverflowError,AttributeError,IndexError):
        print('Invalid or incomplete observation.',file=sys.stderr)
        return 2


if __name__=='__main__':
    sys.exit(main(sys.argv[1:]))
