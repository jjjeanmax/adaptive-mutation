"""Primary held-out estimates for the model that issued the archived live messages."""
from collections import Counter, defaultdict
import gzip
import json
import math
import statistics
import sys

from .fit import CODES, HERE, PERIOD, TICKS, bce, examples, sha
from .model import logit, sigmoid


def fail_if(test,message):
    if test:
        raise ValueError(message)


def phase(t):
    return 'ordinary' if t<=1_530_000_000 else 'restored' if t>1_755_000_000 else 'silence'


def score(root=HERE):
    model_path=root/'frozen.json'
    model=json.loads(model_path.read_bytes())
    reg_sha=sha(root/'registration.json')
    roster=set()
    hashes={}
    cells=defaultdict(Counter)
    paired=defaultdict(Counter)
    timings=defaultdict(list)
    sessions=defaultdict(Counter)
    errors=defaultdict(list)
    for i in range(12):
        path=root/'measured'/'TEST'/f'g{i:02d}.json.gz'
        hashes[path.name]=sha(path)
        with gzip.open(path,'rb') as f:
            data=json.load(f)
        fail_if(data['frozen_sha256']!=sha(model_path) or data['registration_sha256']!=reg_sha,
                'different model or protocol at physical delivery')
        fail_if(data['split']!='TEST' or data['group']!=i or roster.intersection(data['sid']) or len(set(data['sid']))!=2,
                'incorrect test session group')
        roster.update(data['sid'])
        alarm=Counter()
        positives=set()
        received={}
        for arr,actor,mode,t,emit,a,b,why,*p in data['events']:
            key=actor,t,mode
            fail_if(key in received or actor not in (0,1) or t not in TICKS or not t<=emit<=arr or
                    mode not in ('fit','q4') or any(type(v) is not int or v not in (0,1) for v in (a,b)),
                    'invalid measured receiver record')
            received[key]=((a,b),why,p)
            timings[mode].append(arr-t)
        fail_if(len(received)!=600,'missing scheduled response')
        for actor,t,c,x,y,negative in examples(data):
            if not negative:
                positives.add((actor,c))
            u=CODES.index(c)
            h=model['heads'][c]
            calibrated=logit(h,x)/h['temperature']
            prob=sigmoid(calibrated)
            sets=('all',phase(t)) if phase(t)=='silence' else ('all',phase(t),'available')
            predictions={}
            for mode in ('fit','q4'):
                decisions,basis,extra=received[actor,t,mode]
                z=decisions[u]
                if mode=='fit':
                    fail_if(abs(extra[0][c]-prob)>2e-15 or z!=int(prob>=h['threshold']) or
                            basis[c]!=('observed_census' if x[0] else 'no_fresh_census'),'fitted response mismatch')
                predictions[mode]=z
                if z:
                    alarm[mode,actor,c]+=1
                m='unknown' if y is None else {(1,1):'TP',(0,1):'FP',(1,0):'FN',(0,0):'TN'}[y,z]
                for s in sets:
                    cells[mode,c,s][m]+=1
            if y is not None:
                corr=predictions['fit']==y
                old=predictions['q4']==y
                for s in sets:
                    paired[c,s]['both_correct' if corr and old else 'fit_only_correct' if corr else
                                'rule_only_correct' if old else 'both_wrong']+=1
                    errors[c,s].append((bce(calibrated,y),(prob-y)**2))
        for actor in (0,1):
            for c in CODES:
                for mode in ('fit','q4'):
                    if (actor,c) in positives:
                        sessions[mode,c]['positive']+=1
                    else:
                        sessions[mode,c]['negative']+=1
                        sessions[mode,c]['negative_ever_positive']+=int(alarm[mode,actor,c]>0)
    criteria={}
    for c in CODES:
        n=sessions['fit',c]
        cm=cells['fit',c,'available']
        criteria[c]={'scheduled_coverage':len(timings['fit'])==3600,
                     'whole_negative_budget':n['positive']>0 and n['negative']>0 and n['negative_ever_positive']*20<=n['negative'],
                     'available_recall':cm['TP']+cm['FN']>0 and cm['TP']*10>=(cm['TP']+cm['FN'])*9}
    keyed=lambda table:{'/'.join(k):dict(v) for k,v in sorted(table.items())}
    return {'registration_sha256':reg_sha,'frozen_sha256':sha(model_path),'test_input_sha256':hashes,
            'groups':12,'sessions':len(roster),'paired_scheduled_ticks':3600,'known_truth_confusion':{
                '/'.join(k):{m:v[m] for m in ('TP','FN','FP','TN','unknown')} for k,v in sorted(cells.items())},
            'whole_session_alarms':keyed(sessions),'paired_correctness':keyed(paired),'operational_criteria':criteria,
            'all_operational_criteria_met':all(all(v.values()) for v in criteria.values()),
            'score_quality_fit':{'/'.join(k):{'known':len(v),'log_loss':statistics.fmean(a for a,b in v),
                                                     'Brier':statistics.fmean(b for a,b in v)} for k,v in sorted(errors.items())},
            'delivery_ns':{m:{'n':len(x),'median':statistics.median(x),'p95':sorted(x)[math.ceil(.95*len(x))-1],
                              'max':max(x),'over_15ms':sum(v>PERIOD for v in x)} for m,x in timings.items()}}


if __name__=='__main__':
    result=score()
    dest=HERE/'measured'/'result.json'
    if sys.argv[1:]==['--save']:
        with dest.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(result,f,indent=2,sort_keys=True,allow_nan=False)
            f.write('\n')
    elif json.loads(dest.read_bytes())!=result:
        raise ValueError('primary outcome differs')
    print(json.dumps({k:result[k] for k in ('sessions','paired_scheduled_ticks','all_operational_criteria_met','delivery_ns')}))
