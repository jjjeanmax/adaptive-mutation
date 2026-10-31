"""Diagnostic breakdowns; labels are used only AFTER inference."""
from __future__ import annotations
import math
import numpy as np
from method import metrics


def stages(y, output):
    """Compare observation, fused argmax and emitted decisions on identical windows."""
    if not len(output) or len(y)!=len(output):
        raise ValueError('Nonempty aligned sequences are required.')
    fields = {'observation':'observation_prediction','fusion':'fusion_prediction',
              'confirmed':'prediction'}
    report={}
    for name,field in fields.items():
        arr=[{**o,'prediction':o[field],
              'b':o['p_obs'] if name=='observation' else o['b']} for o in output]
        report[name]=metrics(y,arr)
    yy=np.asarray(y)
    ob=np.asarray([o['observation_prediction'] for o in output])
    fu=np.asarray([o['fusion_prediction'] for o in output])
    pr=np.asarray([o['prediction'] for o in output])
    report['error_changes']={
        'fusion_corrected':int(((ob!=yy)&(fu==yy)).sum()),
        'fusion_introduced':int(((ob==yy)&(fu!=yy)).sum()),
        'confirmation_corrected':int(((fu!=yy)&(pr==yy)).sum()),
        'confirmation_introduced':int(((fu==yy)&(pr!=yy)).sum())}
    report['errors']=[{'window':o['window'],'truth':int(q),
                      'observation':o['observation_prediction'],
                      'fusion':o['fusion_prediction'],'confirmed':o['prediction']}
                     for q,o in zip(y,output)
                     if any(o[f]!=q for f in fields.values())]
    return report


def transitions(run, output, horizon, timing='replay'):
    """Exact directed-pair, one-to-one matching, with explicit boundary censoring.

    A change before its reference event is never credited retrospectively.
    Right-censored references stay in the primary missed count and are shown
    separately. Only reference events inside the declared observation interval
    are part of that interval. No timing from replay is relabeled as online.
    """
    if timing not in ('replay','online') or not math.isfinite(horizon) or horizon<=0:
        raise ValueError('Invalid timing mode/horizon.')
    key='decision_'+timing+'_s'
    cutoff=run.get('observation_end_s',run['end_s'])
    truth=sorted((r for r in run['truth'] if 0<=r['time_s']<cutoff),key=lambda r:r['time_s'])
    changes=[];previous=None
    for o in output:
        if key not in o: raise ValueError('Missing measured timing field: '+key)
        p=o['prediction']
        if p<0: continue
        if previous is not None and p!=previous:
            changes.append({'from':previous,'to':p,'time_s':o[key]})
        previous=p
    matched=set();rows=[]
    for i in range(1,len(truth)):
        prev,cur=truth[i-1],truth[i]
        if prev['state']==cur['state']: continue
        t=cur['time_s']
        next_t=truth[i+1]['time_s'] if i+1<len(truth) else math.inf
        end=min(t+horizon,next_t,cutoff)
        hit=next(((j,c) for j,c in enumerate(changes) if j not in matched
                  and c['from']==prev['state'] and c['to']==cur['state']
                  and t<=c['time_s']<end),None)
        if hit: matched.add(hit[0])
        opportunities=sum(t<=o['end_s']<end for o in output)
        rows.append({'from':prev['state'],'to':cur['state'],'truth_s':t,
                     'deadline_s':end,'right_censored':cutoff<min(t+horizon,next_t),
                     'window_end_opportunities':opportunities,
                     'delay_s':hit[1]['time_s']-t if hit else None})
    delays=[x['delay_s'] for x in rows if x['delay_s'] is not None]
    return {'timing':timing,'truth_transitions':len(rows),'detected':len(delays),
            'missed':len(rows)-len(delays),'false_transitions':len(changes)-len(matched),
            'right_censored':sum(r['right_censored'] for r in rows),
            'no_window_opportunity':sum(r['window_end_opportunities']==0 for r in rows),
            'median_delay_s':float(np.median(delays)) if delays else None,
            'p95_delay_s':float(np.quantile(delays,.95)) if delays else None,
            'matched':rows,'changes':changes}


def coverage(runs, step, make_windows, make_labels, settings):
    counts=np.zeros(6,dtype=int);by_run=[]
    for run in runs:
        rows=make_windows(run,step,settings.horizon);y=make_labels(run,rows)
        c=np.bincount(y,minlength=6);counts+=c
        by_run.append({'run_id':run['run_id'],'class_windows':c.tolist(),
                       'windows':len(rows),'mode':run['mode'],'scenario':run['scenario']})
    return {'class_windows':counts.tolist(),'per_run':by_run,
            'warning':'Window counts are not independent experimental repetitions.'}


def mutation_coverage(runs, step, settings):
    """Post-acquisition reference audit; NEVER a control signal or a resampling rule."""
    from method import windows, labels
    at_change=np.zeros(6,dtype=int);pairs=np.zeros((6,6),dtype=int)
    context_windows=np.zeros(6,dtype=int);families=[set() for _ in range(6)];events=[]
    for r in runs:
        w=windows(r,step,settings.horizon);y=labels(r,w)
        truth=sorted(r['truth'],key=lambda x:x['time_s'])
        for m in r['mutations']:
            t=m['completed_s']
            before=[x for x in truth if x['time_s']<t]
            q=before[-1]['state'] if before else None
            if q is not None:at_change[q]+=1
            events.append({'run_id':r['run_id'],'completed_s':t,'reference_before_change':q})
        for i,row in enumerate(w):
            if row['context']:
                context_windows[y[i]]+=1
                if i:
                    pairs[y[i-1],y[i]]+=1;families[y[i-1]].add(r['family'])
    return {'horizon_s':settings.horizon,'reference_before_change':at_change.tolist(),
            'context_class_windows':context_windows.tolist(),'transition_counts':pairs.tolist(),
            'row_pair_counts':pairs.sum(axis=1).tolist(),
            'row_unique_families':[len(x) for x in families],
            'fallback_rows':[j for j,n in enumerate(pairs.sum(axis=1)) if n<settings.min_context_pairs],
            'mutation_events':events,
            'interpretation':'Coverage audit only; do not rerun or discard test runs according to labels.'}
