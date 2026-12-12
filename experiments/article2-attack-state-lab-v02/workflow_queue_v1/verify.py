"""Verify sealed W-Q1 predictions, live issue times and completed ordinary requests."""
import argparse
from bisect import bisect_left
from collections import Counter
import json
import math
from pathlib import Path

from workflow_continuous_scoring import binary, matrix, probability, summarize
from .dataset import digest, partition, read, registration
from .runtime import CODES, MAX_AGE_NS, PROFILE, SCHEDULE, require


DEADLINE_NS = 15_000_000
TOLERANCE = 1e-12


def snapshot(seq, times, tick):
    idx = bisect_left(times, tick) - 1
    if idx < 0:
        return 'no_received_sample', None
    latest = seq[idx]
    age = tick - latest['received_ns']
    if not latest['ok']:
        return 'queue_sample_failed', age
    return ('stale_sample' if age > MAX_AGE_NS else None), age


def quantiles(times):
    """Nearest-rank quantiles of physical issue latency in milliseconds."""
    data = sorted(times)
    return {f'p{p}_ms':data[math.ceil(p*len(data)/100)-1]/1e6 for p in (50,95,99,100)}


def check_issue(frozen, live, tick_id, tick, limit, cause, age, model, policy):
    start, end = live['called_ns'], live['issued_ns']
    require(type(start) is int and type(end) is int and tick <= start <= end <= limit,
            'invalid actual issue clock')
    require(live['tick_ns']==tick and live['tick_id']==tick_id and
            live['on_time'] is (end <= tick + DEADLINE_NS), 'incorrect tick or deadline claim')
    basis = 'train_prevalence' if cause else 'fresh_queue'
    for rec in (frozen, live):
        require(rec['reason']==cause and rec['decision_basis']==basis and rec['age_ns']==age,
                'source prefix, basis or evidence age differs from the original tick')
        require(set(rec['point'])==set(CODES) and set(rec['measured_probability'])==set(CODES),
                'incomplete or unexpected code set')
        require(rec['assumed_prevalence']==(model['train_prevalence'] if cause else None),
                'unexpected TRAIN prior')
        for c in CODES:
            p=rec['measured_probability'][c]
            require(p is None if cause else probability(p), 'invalid record of measured probability')
            value=model['train_prevalence'][c] if cause else p
            require(binary(rec['point'][c]) and rec['point'][c]==int(value >= policy['thresholds'][c]),
                    'invalid point or threshold')
    require(live['point']==frozen['point'], 'live/replay binary decisions differ')
    difference = max((abs(live['measured_probability'][c] - frozen['measured_probability'][c])
                      for c in CODES if cause is None),default=0.)
    require(difference <= TOLERANCE, 'live/replay probabilities differ')
    return end-tick, end-start, difference


def audit_requests(folder, manifest, sid, ground, plan, lo, hi):
    path = folder / (sid+'.calls.jsonl')
    require(manifest[path.name]==digest(path), 'caller receipts changed')
    calls = [json.loads(line) for line in path.read_bytes().splitlines()]
    require(calls==ground['requests'] and len(calls)==len({r['id'] for r in calls}),
            'missing, repeated, or inconsistent caller receipts')
    positive = {}
    strata = {}
    for c in CODES:
        records = [r for r in calls if r['code']==c]
        for r in records:
            a,b,e,f=r['bounds']
            require(r['sid'] in (sid,plan['foreign_sid']) and type(a) is int and type(b) is int and lo<=a<=b<=hi and
                    ((e is None and f is None) or (type(e) is int and type(f) is int and b<=e<=f<=hi)),
                    'invalid request identity or bracket')
            require(type(r['requested_pages']) is int and r['requested_pages'] in (1,2,3) and
                    r['pages_completed']==r['requested_pages'], 'incomplete or unrecognized ordinary work')
        # A three-page request on the same SID is positive regardless of who submitted it.
        actual = [r for r in records if r['sid']==sid and r['pages_completed']==3]
        require(Counter(tuple(r['bounds']) for r in actual)==Counter(tuple(t) for t in ground['truth'][c]),
                'independent request lifetimes differ from ground-truth intervals')
        spec = plan[c]
        require(len(actual)==int(spec['present'])+int(spec['second_batch']) and
                ground['background_controls'][c]==spec['control'], 'registered repeated/absent requests differ')
        require(sum(r['sid']==plan['foreign_sid'] and r['pages_completed']==3 for r in records)==1,
                'missing competing work at foreign SID')
        same = [r for r in records if r['sid']==sid]
        require(sum(r['source']=='extra_singleton' and r['pages_completed']==1 for r in same)==len(spec['extra_ms']),
                'background intensity differs from assignment')
        if spec['present']:
            require(any(r['source']==spec['control'] for r in actual) and
                    sum(r['source']=='second_ordinary_batch' for r in actual)==int(spec['second_batch']),
                    'incidental or overlapping positive request lost')
        elif spec['control']=='two_then_one':
            require(sorted(r['pages_completed'] for r in same if r['source']=='two_then_one')==[1,2],
                    'same-scope two-page hard negative missing')
        else:
            require(sum(r['source']=='matched_singleton' and r['pages_completed']==1 for r in same)==3,
                    'three matched independent requests missing')
        positive[c]=bool(actual)
        strata[c]=spec['control']
    return positive,strata


def add_tick(counts, label, decision):
    counts[2 if label is None else label][decision]+=1


def score(root, prediction_path, pred_pin, registration_pin, model_pin, policy_pin):
    root=Path(root)
    pred=read(prediction_path,pred_pin)
    require(pred['profile']==PROFILE and pred['mode']=='causal_as_of_replay' and
            (pred['registration_sha256'],pred['model_sha256'],pred['policy_sha256'])
            ==(registration_pin,model_pin,policy_pin), 'sealed decision inputs differ')
    require(digest(root/'registration.json')==registration_pin,'registration integrity')
    reg,groups=registration(root)
    require(pred['run_id']==reg['run_id'],'wrong prediction run')
    model=read(root/'wq1-model.json',model_pin)
    policy=read(root/'wq1-policy.json',policy_pin)
    public,_,data_pin,span=partition(root,'TEST',False)
    prediction=pred['predictions']
    require(data_pin==pred['source_dataset_sha256'] and policy['policy_end_ns']<span[0] and
            len(public)==len(prediction) and set(prediction)=={r['tick_id'] for r in public},
            'source-only prediction inventory differs')
    indices=sorted(k for k in groups if groups[k]['split']=='TEST')
    require(pred['source_sha256_by_group']=={f'g{i:03d}':digest(root/f'g{i:03d}/source.json') for i in indices},
            'source digest inventory differs')
    # Read private schedules and lifecycle only after every prediction and source pin has passed.
    roster=read(root/'roster.json',reg['roster_sha256'])
    read(root/'seed.json',reg['seed_sha256'])
    labeled,_,truth_pin,_=partition(root,'TEST',True)
    by_tick={r['tick_id']:r['Y'] for r in labeled}
    primary={c:matrix() for c in CODES}
    source={c:{} for c in CODES}
    timely={c:{'timely':matrix(),'late':matrix()} for c in CODES}
    controls={method:{c:{'ticks':matrix(),'sessions':matrix()} for c in CODES}
              for method in ('any_outstanding','max_depth_at_least_two','always_absent')}
    by_stratum={c:{key:{} for key in ('registered_control','nominal_duration','concurrent_codes',
                                      'same_code_active_intervals','source_age')} for c in CODES}
    session_matrix={c:matrix() for c in CODES}
    session_detail={c:Counter() for c in CODES}
    control_matrix={c:{} for c in CODES}
    issued_ids=set()
    latency,compute=[],[]
    late=0
    max_difference=0.
    for i in indices:
        group=f'g{i:03d}'
        folder=root/group
        files=read(folder/'manifest.json')['files']
        src=read(folder/'source.json',files['source.json'])
        issued=read(folder/'live.json',files['live.json'])
        gt=read(folder/'truth.json',files['truth.json'])
        keys=('run_id','boot','clock','split','group','started_ns','finished_ns')
        require(all(issued[k]==gt[k]==src[k] for k in keys),'issue receipt belongs to a different capture')
        streams, lives, truths=({v['sid']:v for v in x['sessions']} for x in (src,issued,gt))
        require(len(issued['sessions'])==8 and streams.keys()==lives.keys()==truths.keys(),'issue session census')
        for sid,s in streams.items():
            spec,subclasses=audit_requests(folder,files,sid,truths[sid],roster[sid],src['started_ns'],src['finished_ns'])
            arr=lives[sid]['issued']
            require(len(arr)==len(SCHEDULE) and len({d['tick_id'] for d in arr})==len(arr),'duplicate/missing issue')
            times=[obs['received_ns'] for obs in s['samples']]
            last_end=0
            cms={c:matrix() for c in CODES}
            control_positive={k:dict.fromkeys(CODES,False) for k in controls}
            timely_hit={c:False for c in CODES}
            for tick,d in zip(s['ticks'],arr,strict=True):
                tid=f'{group}/{sid}/{tick}'
                cause,age=snapshot(s['samples'],times,tick)
                delay,duration,diff=check_issue(prediction[tid],d,tid,tick,src['finished_ns'],cause,age,model,policy)
                require(d['called_ns']>=last_end and tid not in issued_ids,'duplicate or reordered physical issue')
                issued_ids.add(tid)
                last_end=d['issued_ns']
                latency.append(delay)
                compute.append(duration)
                max_difference=max(diff,max_difference)
                late+=int(not d['on_time'])
                for c in CODES:
                    y=by_tick[tid][c]
                    point=d['point'][c]
                    measurement=None if cause else s['samples'][bisect_left(times,tick)-1]
                    options={'any_outstanding':int(measurement is not None and measurement[c.lower()]>0),
                             'max_depth_at_least_two':int(measurement is not None and measurement[c.lower()+'_depth']>=2),
                             'always_absent':0}
                    for method,response in options.items():
                        add_tick(controls[method][c]['ticks'],y,response)
                        control_positive[method][c]|=bool(response)
                    other=by_tick[tid]['B' if c=='A' else 'A']
                    n_active=sum(e is not None and b<=tick<e for _,b,e,_ in truths[sid]['truth'][c])
                    bins={'registered_control':subclasses[c], 'nominal_duration':str(roster[sid][c]['duration_ms'])+'ms',
                          'concurrent_codes':'unknown' if None in (y,other) else str(y+other)+'_active',
                          'same_code_active_intervals':'unknown' if y is None else str(n_active),
                          'source_age':cause or ('0_to_4ms' if age<=4_000_000 else
                                                 '4_to_8ms' if age<=8_000_000 else '8_to_18ms')}
                    for key,label in bins.items():
                        add_tick(by_stratum[c][key].setdefault(label,matrix()),y,point)
                    for m in (primary[c],cms[c],source[c].setdefault(cause or 'fresh',matrix()),
                              timely[c]['timely' if d['on_time'] else 'late']):
                        add_tick(m,y,point)
                    if d['on_time'] and y==1 and point:
                        timely_hit[c]=True
            for c,cm in cms.items():
                confirmed=spec[c]
                for method,positive in control_positive.items():
                    add_tick(controls[method][c]['sessions'],int(confirmed),int(positive[c]))
                count_positive=sum(r[1] for r in cm)
                require(confirmed or sum(cm[1])+sum(cm[2])==0,'negative control contains active/unknown ticks')
                for m in (session_matrix[c],control_matrix[c].setdefault(subclasses[c],matrix())):
                    add_tick(m,int(confirmed),int(count_positive>0))
                if confirmed:
                    details=session_detail[c]
                    details['confirmed_active_sessions']+=1
                    if sum(cm[1]):
                        details['sessions_with_known_active_tick']+=1
                        details['detected_on_known_active_tick']+=int(cm[1][1]>0)
                        details['missed_all_known_active_ticks']+=int(cm[1][1]==0)
                        details['timely_detected_on_known_active_tick']+=int(timely_hit[c])
                    else:
                        details['no_known_active_tick']+=1
    require(issued_ids==set(prediction),'issue inventory differs from blinded forecast')
    metrics={c:{
        'ticks':summarize(primary[c]),
        'ticks_by_source_status':{k:summarize(v) for k,v in sorted(source[c].items())},
        'ticks_by_deadline':{k:summarize(v) for k,v in timely[c].items()},
        'ticks_by_stratum':{k:{s:summarize(m) for s,m in sorted(groups.items())}
                            for k,groups in by_stratum[c].items()},
        'sessions_ever_present_vs_any_positive':summarize(session_matrix[c]),
        'sessions_by_registered_control':{k:summarize(v) for k,v in sorted(control_matrix[c].items())},
        'active_session_timing':{key:session_detail[c][key] for key in ('confirmed_active_sessions',
            'sessions_with_known_active_tick','detected_on_known_active_tick','missed_all_known_active_ticks',
            'timely_detected_on_known_active_tick','no_known_active_tick')},
    } for c in CODES}
    passed=all(primary[c][1][1]*10>=9*sum(primary[c][1]) and sum(primary[c][1])>0
               and session_matrix[c][0][1]*20<=sum(session_matrix[c][0]) and sum(session_matrix[c][0])>0 for c in CODES)
    return {'profile':PROFILE,'run_id':reg['run_id'],'groups':len(indices),'sessions':len(labeled)//len(SCHEDULE),
            'registered_ticks':len(issued_ids),'issued_binary_answers':len(issued_ids)*len(CODES),
            'empirical_recall_and_session_fp_and_point_issuance_pass':passed,
            'baseline_controls':{method:{c:{k:summarize(v) for k,v in ms.items()} for c,ms in by_code.items()}
                                 for method,by_code in controls.items()},
            'per_code':metrics,'source_dataset_sha256':data_pin,'labeled_dataset_sha256':truth_pin,
            'predictions_sha256':pred_pin,'registration_sha256':registration_pin,
            'model_sha256':model_pin,'policy_sha256':policy_pin,'verifier_sha256':digest(Path(__file__)),
            'live_issue':{'kind':'decision returned inside consumer on shared Linux guest CLOCK_MONOTONIC',
                'deadline_from_original_tick_ns':DEADLINE_NS,'timely_ticks':len(latency)-late,'late_ticks':late,
                'issue_delay_nearest_rank':quantiles(latency),'compute_time_nearest_rank':quantiles(compute),
                'binary_mismatches':0,'probability_abs_tolerance':TOLERANCE,
                'max_abs_probability_difference':max_difference}}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('root',type=Path)
    p.add_argument('predictions',type=Path)
    for name in ('prediction','registration','model','policy'):
        p.add_argument('--'+name+'-sha',required=True)
    p.add_argument('--output',type=Path,required=True)
    a=p.parse_args()
    r=score(a.root,a.predictions,a.prediction_sha,a.registration_sha,a.model_sha,a.policy_sha)
    with a.output.open('x',encoding='utf-8',newline='\n') as f:
        json.dump(r,f,sort_keys=True,indent=2,allow_nan=False)
        f.write('\n')
    print(json.dumps({k:r[k] for k in ('registered_ticks','sessions','issued_binary_answers','live_issue')}))
