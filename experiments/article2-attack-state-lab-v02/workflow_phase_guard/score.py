"""Reproduce the two-candidate study against caller readback and physical receiver times."""
from argparse import ArgumentParser
from collections import Counter
import gzip
from hashlib import sha256
import json
from statistics import median

from workflow_phase_controlled.design import canonical, reference
from workflow_phase_controlled.score import endpoint, must
from .study import ARMS, HERE, LAB, MS, PERIOD, PLAN, TICKS, apply, build


def verify(g):
    meta=g['metadata']
    grid={meta['origin']+i*PERIOD for i in range(1,TICKS+1)}
    receipts={}
    for arrival,arm,mode,issued,row in g['deliveries']:
        tick=row['tick_ns']
        must(arm in ARMS and mode in ('full','context') and tick in grid and row['binding']==meta['binding'] and tick<=issued<=arrival,
             'foreign or noncausal receipt')
        must((arm,mode,tick) not in receipts,'duplicate receipt')
        receipts[arm,mode,tick]=(arrival,row)
    for arm,mode in ((a,m) for a in ARMS for m in ('full','context')):
        guard=build(meta)
        i=0
        prior=0
        for tick in sorted(grid):
            while i<len(g['events']) and g['events'][i][0]<tick:
                arrival,event=g['events'][i]
                must(prior<=arrival,'event order')
                apply(guard,arm,event,arrival,meta,mode)
                prior=arrival
                i+=1
            row=guard.decide(tick)
            if (arm,mode,tick) in receipts:
                must(canonical(row)==canonical(receipts[arm,mode,tick][1]),'passive replay differs')
    return receipts


def paired_endpoint(rows):
    out={}
    timely={}
    for mode in ('context','full'):
        selected=[{**r,'received':r[mode+'_arrival'], 'context':r[mode], 'full':r[mode]} for r in rows]
        out[mode]=endpoint(selected)[mode]
        timely[mode]=[None if r['received'] is None else r[mode]==[r['phase']] and
                      r['received']<=r['tick']+PERIOD and r['received']<r['end'] for r in selected]
    paired=Counter()
    for a,b in zip(timely['context'],timely['full'],strict=True):
        key='unresolved' if a is None or b is None else (
            {(True,True):'both',(False,True):'only_full',(True,False):'only_context',(False,False):'neither'}[a,b])
        paired[key]+=1
    out['paired']={k:paired[k] for k in ('neither','only_full','only_context','both','unresolved')}
    return out


def withdrawal(actual,arm,mode,begin,end):
    receipts=sorted((tick,arrival,row) for (a,m,tick),(arrival,row) in actual.items() if a==arm and m==mode)
    at_risk=any(begin<=tick and arrival<end and len(row['phases'])==1 for tick,arrival,row in receipts)
    post=[(arrival,row) for tick,arrival,row in receipts if tick>=end]
    release=min((arrival-end for arrival,row in post if len(row['phases'])!=1),default=None)
    horizon=max((arrival-end for arrival,_ in post),default=0)
    return {'at_risk':at_risk,'withdrawal_delay_ns':release if at_risk else None,
            'right_censor_followup_ns':horizon if at_risk and release is None else None}


def score():
    measured=HERE/'measured'
    reg=(HERE/'registration.json').read_bytes()
    for path,pin in json.loads(reg)['sha256'].items():
        must(sha256((LAB/path).read_bytes()).hexdigest()==pin,'registered bytes differ: '+path)
    hashes={}
    rows={arm:[] for arm in ARMS}
    post={arm:Counter() for arm in ARMS}
    tagged={arm:Counter() for arm in ARMS}
    delivery={arm:{m:Counter() for m in ('full','context')} for arm in ARMS}
    releases={arm:{m:[] for m in ('full','context')} for arm in ARMS}
    physical=Counter()
    sessions=Counter()
    sids=set()
    previous=0
    missing=[]
    commits=set()
    for idx in range(PLAN['n']):
        paths={name:measured/f'{name}-{idx:02}.{ext}' for name,ext in [('pred','json.gz'),('ref','json'),('start','json')]}
        for p in paths.values():
            if p.exists():
                hashes[p.name]=sha256(p.read_bytes()).hexdigest()
        if not all(p.is_file() for p in paths.values()):
            missing.append(idx)
            continue
        original=gzip.decompress(paths['pred'].read_bytes())
        r=json.loads(paths['ref'].read_bytes())
        g=json.loads(original)
        meta=g['metadata']
        must(g['registration_sha256']==sha256(reg).hexdigest() and r['pred_sha256']==sha256(original).hexdigest()
             and g['index']==idx,'bad hash or enrollment')
        start=json.loads(paths['start'].read_bytes())
        must(previous<start['utc_ns']<r['fixed_utc_ns']<=r['opened_utc_ns'],'truth opening grid')
        previous=r['opened_utc_ns']
        clocks=g['clocks']
        domains={(c['implementation'],c['nominal_resolution_s'],c['boot_domain_sha256']) for c in clocks}
        must({x['role'] for x in clocks}=={'observer','service','receiver','caller'} and len(domains)==1 and
             clocks[0]['nominal_resolution_s']<=.000001 and 'QueryPerformanceCounter' in clocks[0]['implementation']
             and meta['binding'][4]=='QPC/'+clocks[0]['boot_domain_sha256'],'clock mismatch')
        caller=r['caller']
        target=meta['token']
        other=meta['other']
        must(target!=other and set(r['service'])=={target,other} and caller['task']==target and
             meta['binding'][1] not in sids,'unlinked parallel jobs')
        sids.add(meta['binding'][1])
        commits.add(g['commit'])
        target_ref=r['service'][target]
        neighbor_ref=r['service'][other]
        must(caller['enter']<=target_ref['begin']<target_ref['end']<=caller['returned'] and
             caller['enter']<=caller['after_send']<caller['returned'],'unconfirmed target interval')
        must(neighbor_ref['begin']<neighbor_ref['end'] and
             neighbor_ref['parts']==target_ref['parts']==caller['parts'],'different resource or incomplete readback')
        phase=reference({'ticket':'exercise','contents':caller['parts']})
        if phase not in ('q3','q5'):
            phase=None
        sessions[phase or 'unknown']+=1
        seen_both=False
        for _,(kind,event) in g['events']:
            if kind=='snapshot':
                items=event[2]
                tokens={x[1] for x in items}
                if target in tokens and other in tokens:
                    same=len({x[0] for x in items if x[1] in (target,other)})==1
                    must(same,'foreign-link stress used a different resource code')
                    physical['snapshots_with_both_same_code']+=1
                    seen_both=True
        physical['sessions_with_both_same_code']+=seen_both
        finish=[t for t,(kind,val) in g['events'] if kind=='finish' and val==[target,target_ref['end']]]
        must(len(finish)<=1,'duplicate completion')
        actual=verify(g)
        if phase:
            for arm in ARMS:
                for mode in ('full','context'):
                    releases[arm][mode].append(withdrawal(actual,arm,mode,caller['after_send'],caller['returned']))
        for i in range(1,TICKS+1):
            tick=meta['origin']+i*PERIOD
            active=caller['after_send']<=tick<caller['returned']
            neighbor=neighbor_ref['begin']<=tick<neighbor_ref['end']
            physically_active=target_ref['begin']<=tick<target_ref['end']
            gap=92*MS<=tick-meta['origin']<170*MS
            physical['active_caller_ticks']+=active
            physical['active_primary_service_ticks']+=physically_active
            physical['known_caller_and_neighbor_service_ticks']+=active and neighbor
            physical['both_physical_jobs_ticks']+=physically_active and neighbor
            physical['entry_or_return_grid_disagreement']+=active!=physically_active
            physical['post_return_neighbor_service_ticks']+=tick>=caller['returned'] and neighbor
            for arm in ARMS:
                arrival,decision=actual.get((arm,'full',tick),(None,None))
                c_arrival,plain=actual.get((arm,'context',tick),(None,None))
                for mode,t in [('full',arrival),('context',c_arrival)]:
                    timing='missing' if t is None else 'within_period' if t<=tick+PERIOD else 'after_period'
                    delivery[arm][mode][timing]+=1
                if decision is not None and plain is not None:
                    must(plain['phases']==decision['context_only_phases'],'standalone control has different information')
                size=len(decision['phases']) if decision else None
                if tick>=caller['returned']:
                    complete=bool(finish and finish[0]<tick and arm!='no_finish')
                    post[arm]['ticks']+=1
                    post[arm]['received']+=arrival is not None
                    post[arm]['singleton']+=size==1
                    post[arm]['completion_available_ticks']+=complete
                    post[arm]['completed_outputs']+=bool(decision and decision['reason']=='task_completed')
                    post[arm]['singleton_after_completion_available']+=complete and size==1
                    post[arm]['singleton_with_live_neighbor']+=neighbor and size==1
                if not active or not phase:
                    continue
                tagged[arm]['active_session_gap_ticks']+=gap
                tagged[arm]['active_session_gap_singletons']+=gap and size==1
                tagged[arm]['active_caller_with_live_neighbor']+=neighbor
                tagged[arm]['full_singleton_with_live_neighbor']+=neighbor and size==1
                if decision:
                    tagged[arm]['active_reason/'+decision['reason']]+=1
                rows[arm].append({'session':idx,'tick':tick,'start':caller['after_send'],'end':caller['returned'],
                    'phase':phase,'full_arrival':arrival,'context_arrival':c_arrival,'context':plain['phases'] if plain else None,
                    'full':decision['phases'] if decision else None})
    must(len(commits)<=1,'mixed registrations')
    results={a:{'all':paired_endpoint(v),'phase':{q:paired_endpoint([r for r in v if r['phase']==q]) for q in ('q3','q5')}}
             for a,v in rows.items()}
    censor={}
    for a,sides in releases.items():
        censor[a]={}
        for m,v in sides.items():
            resolved=[x['withdrawal_delay_ns'] for x in v if x['withdrawal_delay_ns'] is not None]
            remaining=[x['right_censor_followup_ns'] for x in v if x['right_censor_followup_ns'] is not None]
            censor[a][m]={'known_sessions':len(v),'scheduled_sessions':PLAN['n'],'at_risk':sum(x['at_risk'] for x in v),
                'released':len(resolved),'not_at_risk':sum(not x['at_risk'] for x in v),
                'withdrawal_delay_median_ns':median(resolved) if resolved else None,
                'withdrawal_delay_max_ns':max(resolved,default=None),'censored':len(remaining),
                'censor_followup_ns':remaining}
    eligibility={}
    for arm,entries in results.items():
        eligibility[arm]={}
        for mode in ('full','context'):
            known=entries['all'][mode]
            unresolved=PLAN['n']-known['known_sessions']
            lower=known['first_timely_before_return_sessions']
            eligibility[arm][mode]={'all_scheduled_sessions':PLAN['n'],'known_sessions':known['known_sessions'],
                'unknown_or_unobserved_sessions':unresolved,'timely_correct_session_count_bounds':[lower,lower+unresolved],
                'any_exclusion_count_bounds':[known['sessions_any_exclusion_bounds'][0],
                                              known['sessions_any_exclusion_bounds'][1]+unresolved]}
    return {'version':PLAN['version'],'publication_commit':next(iter(commits),None),'sha256':hashes,
            'sessions_scheduled':PLAN['n'],'sessions_with_reference':len(sids),'phases_by_session':sessions,
            'missing_complete_sessions':missing,'failed_files':sorted(p.name for p in measured.glob('failed-*')),
            'physical':physical,'active_by_arm':tagged,'post_return':post,'delivery':delivery,
            'withdrawal':censor,'results':results,'all_enrolments':eligibility,
            'incident_sessions':0,'expert_incident_phase_labels':0}


if __name__=='__main__':
    parser=ArgumentParser(description=__doc__)
    parser.add_argument('--save',action='store_true')
    opts=parser.parse_args()
    result=score()
    dest=HERE/'result.json'
    if opts.save:
        with dest.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(result,f,indent=2,sort_keys=True,allow_nan=False)
            f.write('\n')
    else:
        must(json.loads(dest.read_bytes())==json.loads(canonical(result)),'different saved result')
    print(json.dumps({arm:row['all']['paired'] for arm,row in result['results'].items()}))
