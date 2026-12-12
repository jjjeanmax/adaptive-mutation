"""Verify physical W-Q2 TEST issues and paired frozen W-Q1 forecasts on the same ticks."""
import argparse
from collections import Counter
from pathlib import Path
import json
import math

from workflow_continuous_scoring import binary, matrix, summarize
from workflow_queue_v1.dataset import digest, partition, read, registration
from workflow_queue_v1.verify import DEADLINE_NS, add_tick, audit_requests, check_issue, quantiles, snapshot
from workflow_queue_v1.runtime import CODES, MAX_AGE_NS, SCHEDULE, require
from .study import versioned_partition


def memory_at_ticks(session):
    """Reconstruct peaks from observed receipts only; maintain no state across session boundaries."""
    cursor=0
    seq=session['samples']
    peaks=dict.fromkeys(CODES,0)
    last=None
    for tick in session['ticks']:
        while cursor<len(seq) and seq[cursor]['received_ns']<tick:
            s=seq[cursor]
            cursor+=1
            if (last is None or s['slot']!=last['slot']+1 or
                s['received_ns']-last['received_ns']>MAX_AGE_NS or not s['ok']):
                peaks=dict.fromkeys(CODES,0)
            for c in CODES:
                f=c.lower()
                peaks[c]=max(peaks[c],s[f+'_depth']) if s['ok'] and s[f] else 0
            last=s
        if last is None or not last['ok'] or tick-last['received_ns']>MAX_AGE_NS:
            peaks=dict.fromkeys(CODES,0)
            yield None
        else:
            yield peaks.copy()


def score(root,primary_path,primary_pin,paired_path,paired_pin,registration_pin,model_pin,policy_pin):
    root=Path(root)
    forecast=read(primary_path,primary_pin)
    paired=read(paired_path,paired_pin)
    reg_sha=digest(root/'registration.json')
    reg,groups=registration(root)
    require(reg_sha==registration_pin and reg_sha==forecast['registration_sha256']==paired['registration_sha256'],
            'prediction registration differs')
    spec=reg['replication']['paired_reference']
    require((forecast['run_id'],forecast['model_sha256'],forecast['policy_sha256'],forecast['profile'])
            ==(reg['run_id'],model_pin,policy_pin,'W-Q2'),'primary run, profile or pins differ')
    require((paired['run_id'],paired['profile'],paired['parent_model_sha256'],paired['parent_policy_sha256'])
            ==(reg['run_id'],'W-Q1-control-on-W-Q2',spec['model_sha256'],spec['policy_sha256']),
            'paired run, profile or frozen parent pins differ')
    m=read(root/'wq2-model.json',model_pin)
    pol=read(root/'wq2-policy.json',policy_pin)
    public,_,pure_pin,span=partition(root,'TEST',False)
    _,_,q2_pin,_=versioned_partition(root,'TEST',False)
    tids={r['tick_id'] for r in public}
    require(forecast['source_dataset_sha256']==q2_pin and paired['source_dataset_sha256']==pure_pin and
            set(forecast['predictions'])==tids==set(paired['predictions']) and len(tids)==len(public),
            'source-only prediction inventory differs')
    require(span[0]>pol['policy_end_ns'], 'TEST before POLICY')
    indices=sorted(i for i,v in groups.items() if v['split']=='TEST')
    source_files={f'g{i:03d}':digest(root/f'g{i:03d}/source.json') for i in indices}
    require(source_files==forecast['source_sha256_by_group'],'source files changed')

    # All prediction and public-source pins must pass before any independent reference is read.
    roster=read(root/'roster.json',reg['roster_sha256'])
    read(root/'seed.json',reg['seed_sha256'])
    labeled,_,truth_pin,_=partition(root,'TEST',True)
    truth={r['tick_id']:r['Y'] for r in labeled}
    methods=('W-Q2','paired_W-Q1','peak_at_least_two','any_outstanding','max_depth_at_least_two','always_absent')
    methods_cm={method:{c:{'ticks':matrix(),'sessions':matrix()} for c in CODES} for method in methods}
    paired_cells={c:Counter() for c in CODES}
    pair_session={c:Counter() for c in CODES}
    per_code={c:{k:{} for k in ('registered_control','nominal_duration','concurrent_codes',
                                  'same_code_active_intervals','source_age','source','deadline','session_control')}
              for c in CODES}
    timing={c:Counter() for c in CODES}
    issued=set()
    latency,compute=[],[]
    late=0
    maximum=0.
    for i in indices:
        group=f'g{i:03d}'
        path=root/group
        man=read(path/'manifest.json')['files']
        src,ref,live=(read(path/(n+'.json'),man[n+'.json']) for n in ('source','truth','live'))
        keys=('run_id','boot','clock','split','group','started_ns','finished_ns')
        require(all(src[k]==ref[k]==live[k] for k in keys),'capture/issue identities differ')
        streams,refs,live_sessions=({s['sid']:s for s in obj['sessions']} for obj in (src,ref,live))
        require(len(live['sessions'])==8 and streams.keys()==refs.keys()==live_sessions.keys(),'missing live session')
        for sid,s in streams.items():
            positive,strata=audit_requests(path,man,sid,refs[sid],roster[sid],src['started_ns'],src['finished_ns'])
            rows=live_sessions[sid]['issued']
            require(len(rows)==len(SCHEDULE),'decision count')
            times=[r['received_ns'] for r in s['samples']]
            each={method:{c:matrix() for c in CODES} for method in methods}
            timely_hit=dict.fromkeys(CODES,False)
            last_end=0
            cursor=0
            for tick,d,peak in zip(s['ticks'],rows,memory_at_ticks(s),strict=True):
                tid=f'{group}/{sid}/{tick}'
                saved=forecast['predictions'][tid]
                older=paired['predictions'][tid]
                cause,age=snapshot(s['samples'],times,tick)
                delay,duration,diff=check_issue(saved,d,tid,tick,src['finished_ns'],cause,age,m,pol)
                require(d['called_ns']>=last_end and tid not in issued,'reused or reordered live issue')
                require(saved['history_peak']==d['history_peak']==peak,'history cannot be reconstructed')
                require(set(older['measured_probability'])==set(CODES) and
                        all((v is None if cause else type(v) in (float,int) and math.isfinite(v) and 0<=v<=1)
                            for v in older['measured_probability'].values()),'paired source health differs')
                last_end=d['issued_ns']
                issued.add(tid)
                latency.append(delay)
                compute.append(duration)
                maximum=max(maximum,diff)
                late+=int(not d['on_time'])
                while cursor<len(times) and times[cursor]<tick:
                    cursor+=1
                raw=None if cause else s['samples'][cursor-1]
                for c in CODES:
                    y=truth[tid][c]
                    point=d['point'][c]
                    previous=older['point'][c]
                    require(binary(previous),'invalid paired point')
                    answers=(point,previous,int(peak is not None and peak[c]>=2),
                             int(raw is not None and raw[c.lower()]>0),
                             int(raw is not None and raw[c.lower()+'_depth']>=2),0)
                    for method,a in zip(methods,answers):
                        add_tick(methods_cm[method][c]['ticks'],y,a)
                        add_tick(each[method][c],y,a)
                    if y is not None:
                        paired_cells[c][(y,previous,point)]+=1
                    if y==1 and point and d['on_time']:
                        timely_hit[c]=True
                    other=truth[tid]['B' if c=='A' else 'A']
                    n=sum(e is not None and b<=tick<e for _,b,e,_ in refs[sid]['truth'][c])
                    bins={'registered_control':strata[c],'nominal_duration':str(roster[sid][c]['duration_ms'])+'ms',
                          'concurrent_codes':'unknown' if None in (y,other) else str(y+other)+'_active',
                          'same_code_active_intervals':'unknown' if y is None else str(n),
                          'source_age':cause or ('0_to_4ms' if age<=4_000_000 else
                                                 '4_to_8ms' if age<=8_000_000 else '8_to_18ms'),
                          'source':cause or 'fresh','deadline':'timely' if d['on_time'] else 'late'}
                    for key,label in bins.items():
                        add_tick(per_code[c][key].setdefault(label,matrix()),y,point)
            for c in CODES:
                ever={method:int(any(row[1] for row in each[method][c])) for method in methods}
                present=int(positive[c])
                for method,value in ever.items():
                    add_tick(methods_cm[method][c]['sessions'],present,value)
                pair_session[c][(present,ever['paired_W-Q1'],ever['W-Q2'])]+=1
                add_tick(per_code[c]['session_control'].setdefault(strata[c],matrix()),present,ever['W-Q2'])
                cm=each['W-Q2'][c]
                require(present or sum(cm[1])+sum(cm[2])==0,'negative session contains an active/unknown tick')
                if present:
                    ct=timing[c]
                    ct['confirmed_active_sessions']+=1
                    if sum(cm[1]):
                        ct['sessions_with_known_active_tick']+=1
                        ct['detected_on_known_active_tick']+=int(cm[1][1]>0)
                        ct['missed_all_known_active_ticks']+=int(cm[1][1]==0)
                        ct['timely_detected_on_known_active_tick']+=int(timely_hit[c])
                    else:
                        ct['no_known_active_tick']+=1
    require(issued==tids,'physical answer inventory differs')
    aggregate={method:{c:{k:summarize(mat) for k,mat in groups.items()} for c,groups in bycode.items()}
               for method,bycode in methods_cm.items()}
    pass_gate=all(aggregate['W-Q2'][c]['ticks']['recall_on_known_active']>=.90 and
                  aggregate['W-Q2'][c]['sessions']['false_positive_rate_on_known_absent']<=.05 for c in CODES)
    def pairs(tallies):
        return {c:{f'truth{y}_Q1{v}_Q2{w}':tallies[c][y,v,w] for y in (0,1) for v in (0,1)
                   for w in (0,1)} for c in CODES}
    return {'profile':'W-Q2','run_id':reg['run_id'],'groups':len(indices),'sessions':len(tids)//len(SCHEDULE),
            'registered_ticks':len(tids),'issued_binary_answers':len(tids)*len(CODES),
            'empirical_recall_and_session_fp_and_point_issuance_pass':pass_gate,
            'methods':aggregate,'paired_known_ticks':pairs(paired_cells),'paired_sessions':pairs(pair_session),
            'per_code':{c:{k:{s:summarize(mat) for s,mat in bystratum.items()} for k,bystratum in by.items()}
                        for c,by in per_code.items()},
            'active_session_timing':{c:{k:timing[c][k] for k in ('confirmed_active_sessions','sessions_with_known_active_tick',
                        'detected_on_known_active_tick','missed_all_known_active_ticks','timely_detected_on_known_active_tick',
                        'no_known_active_tick')} for c in CODES},
            'source_dataset_sha256':q2_pin,'paired_source_dataset_sha256':pure_pin,'labeled_dataset_sha256':truth_pin,
            'model_sha256':model_pin,'policy_sha256':policy_pin,'registration_sha256':registration_pin,
            'predictions_sha256':primary_pin,'paired_predictions_sha256':paired_pin,'verifier_sha256':digest(Path(__file__)),
            'live_issue':{'kind':'decision returned inside consumer on shared Linux guest CLOCK_MONOTONIC',
                'deadline_from_original_tick_ns':DEADLINE_NS,'timely_ticks':len(latency)-late,'late_ticks':late,
                'issue_delay_nearest_rank':quantiles(latency),'compute_time_nearest_rank':quantiles(compute),
                'binary_mismatches':0,'probability_abs_tolerance':1e-12,'max_abs_probability_difference':maximum}}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('root',type=Path)
    p.add_argument('primary',type=Path)
    p.add_argument('paired',type=Path)
    for field in ('prediction','paired','registration','model','policy'):
        p.add_argument('--'+field+'-sha',required=True)
    p.add_argument('--output',type=Path,required=True)
    a=p.parse_args()
    r=score(a.root,a.primary,a.prediction_sha,a.paired,a.paired_sha,a.registration_sha,a.model_sha,a.policy_sha)
    with a.output.open('x',encoding='utf-8',newline='\n') as f:
        json.dump(r,f,sort_keys=True,indent=2,allow_nan=False)
        f.write('\n')
    print(json.dumps({k:r[k] for k in ('registered_ticks','sessions','issued_binary_answers','live_issue')}))
