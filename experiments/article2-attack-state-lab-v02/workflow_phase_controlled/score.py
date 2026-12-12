"""Replay each published envelope and score it against the separately fixed response."""
import argparse
from collections import Counter
import gzip
from hashlib import sha256
import json
import math
from statistics import median

from .collect import feed, make_stream, PERIOD_NS
from .design import ARMS, HERE, LAB, PROTOCOL, TICKS, canonical, reference, schedule
from workflow_phase_review.relation import PHASES


def must(test, why):
    if not test:
        raise ValueError(why)


def upper95(k,n):
    """One-sided Clopper-Pearson upper bound; only the 72-session diagnostic is interpreted."""
    if n==0:
        return None
    if k==n:
        return 1.0
    lo,hi = 0.0,1.0
    for _ in range(64):
        middle = (lo+hi)/2
        cumulative = sum(math.comb(n,i)*middle**i*(1-middle)**(n-i) for i in range(k+1))
        if cumulative>.05:
            lo=middle
        else:
            hi=middle
    return hi


def replay(g):
    meta = g['metadata']
    actual = {}
    for arrival,arm,issued,row in g['deliveries']:
        key = (arm,row['tick_ns'])
        must(key not in actual and row['tick_ns']<=issued<=arrival,'noncausal or duplicate receipt')
        actual[key] = (arrival,row)
    expected_keys = set()
    for arm in ARMS:
        expected = []
        stream = make_stream(meta,expected.append)
        previous = -1
        for i,item in g['events']:
            must(previous<=i,'arrival order')
            feed(stream,arm,item,i,meta)
            previous=i
        stream.advance(meta['origin']+TICKS*PERIOD_NS)
        must(len(expected)==TICKS,'incomplete decision grid')
        for row in expected:
            key = (arm,row['tick_ns'])
            expected_keys.add(key)
            if key not in actual:
                continue
            _, saved = actual[key]
            for name in set(row)|set(saved):
                if name=='work_probability':
                    must(set(row[name])==set(saved[name]) and all(abs(v-saved[name][c])<1e-12
                        for c,v in row[name].items()),'unaligned model output')
                else:
                    must(canonical(saved[name])==canonical(row[name]),'unaligned frozen output '+name)
    must(set(actual)<=expected_keys,'extra unscheduled delivery')
    return actual


def endpoint(rows):
    total=len(rows)
    output = {}
    paired=Counter()
    for mode in ('context','full'):
        only=[]
        count=Counter()
        sizes=Counter()
        for r in rows:
            if r['received'] is None:
                count['missing']+=1
                continue
            phases = r[mode]
            true = r['phase']
            timely = r['received']<=r['tick']+PERIOD_NS and r['received']<r['end']
            right = phases==[true]
            sizes[len(phases)]+=1
            count['included']+=true in phases
            count['excluded']+=true not in phases
            count['ambiguous']+=len(phases)>1
            count['wrong_singleton']+=len(phases)==1 and not right
            count['correct_singleton']+=right
            count['timely_correct_singleton']+=right and timely
            count['late_or_after_call']+=not timely
            if right and timely:
                only.append(r)
        by_session={}
        for row in only:
            delay=row['received']-row['start']
            by_session[row['session']]=min(delay,by_session.get(row['session'],delay))
        known_sessions = {r['session'] for r in rows}
        excluded = {r['session'] for r in rows if r['received'] is not None and r['phase'] not in r[mode]}
        missing = {r['session'] for r in rows if r['received'] is None}
        n=len(known_sessions)
        k=len(excluded)
        worst=len(excluded|missing)
        upper = upper95(worst,n)
        correct=count['timely_correct_singleton']
        output[mode]={'known_ticks':total,'known_sessions':n,
            **{name:count[name] for name in ('included','excluded','ambiguous','wrong_singleton',
                'correct_singleton','timely_correct_singleton','late_or_after_call','missing')},
            'set_size':dict(sorted(sizes.items())),'timely_fraction_bounds':[correct/total,(correct+count['missing'])/total]
                if total else None,
            'sessions_any_exclusion_bounds':[k,worst],'exclusion_fraction_bounds':[k/n,worst/n] if n else None,
            'at_most_5_percent_observed_worst':worst/n<=.05 if n else None,
            'one_sided_95_upper_worst':upper,'upper_at_most_5_percent':upper<=.05 if n else None,
            'first_timely_before_return_sessions':len(by_session),
            'first_delay_from_caller_after_send_median_ns':median(by_session.values()) if by_session else None}
    for r in rows:
        if r['received'] is None:
            paired['unresolved']+=1
            continue
        timely=r['received']<=r['tick']+PERIOD_NS and r['received']<r['end']
        a = timely and r['context']==[r['phase']]
        b = timely and r['full']==[r['phase']]
        pair = {(False,False):'neither',(True,False):'only_context',(False,True):'only_full',(True,True):'both'}[a,b]
        paired[pair]+=1
    output['paired']={k:paired[k] for k in ('neither','only_full','only_context','both','unresolved')}
    return output


def score():
    measured = HERE/'measured-v2'
    reg = (HERE/'registration.json').read_bytes()
    registry=json.loads(reg)
    for f,h in registry['sha256'].items():
        must(sha256((LAB/f).read_bytes()).hexdigest()==h,'registered digest mismatch '+f)
    marks, sids, commits, hashes, phases = {},set(),set(),{},Counter()
    rows={arm:[] for arm in ARMS}
    unknown={arm:Counter() for arm in ARMS}
    all_times={arm:Counter() for arm in ARMS}
    overlaps=Counter()
    input_slots=[]
    last_start=-1
    failures=sorted(p.name for p in measured.glob('failed-*.json'))
    for index,_ in enumerate(schedule()):
        paths = {base:measured/f'{base}-{index:02}.{suffix}' for base,suffix in (
            ('start','json'),('pred','json.gz'),('ref','json'))}
        for p in paths.values():
            if p.exists():
                hashes[p.name]=sha256(p.read_bytes()).hexdigest()
        if not paths['pred'].exists() or not paths['ref'].exists():
            input_slots.append(index)
            continue
        start_utc=json.loads(paths['start'].read_bytes())['start_utc_ns']
        must(start_utc>last_start,'overlapping sessions')
        pred=gzip.decompress(paths['pred'].read_bytes())
        g=json.loads(pred)
        r=json.loads(paths['ref'].read_bytes())
        last_start=r['reference_opened_utc_ns']
        meta=g['metadata']
        must(g['index']==index and r['prediction_sha256']==sha256(pred).hexdigest() and
             start_utc<r['prediction_fixed_utc_ns']<=last_start and
             g['registration_sha256']==sha256(reg).hexdigest(),'invalid source commitment')
        roles=g['clocks']
        must({x['role'] for x in roles}=={'caller','service','observer','receiver'} and
             len({(x['boot_domain_sha256'],x['implementation'],x['nominal_resolution_s']) for x in roles})==1 and
             'QueryPerformanceCounter' in roles[0]['implementation'] and
             meta['boot']=='QPC/'+roles[0]['boot_domain_sha256'],'different clock domains')
        must(meta['sid'] not in sids and meta['task']!=meta['other'],'duplicate SID or token')
        sids.add(meta['sid'])
        commits.add(g['publication_commit'])
        client, service = r['caller'], r['execution']
        must(client['task']==service['task']==meta['task'] and
             client['before']<=service['start']<service['end']<=client['returned'] and
             client['before']<=client['after_send']<client['returned'],'unbound reference')
        actual = replay(g)
        phase = reference(client)
        phases[phase or 'unknown']+=1
        cards=[v for _,(kind,v) in g['events'] if kind=='card']
        must(len(cards)==1 and cards[0]['start']==service['start'] and cards[0]['slots']==1,'invalid dispatcher')
        for n in range(1,TICKS+1):
            tick=meta['origin']+n*PERIOD_NS
            active=client['after_send']<=tick<client['returned']
            service_active=service['start']<=tick<service['end']
            overlaps['known_client_active']+=active
            overlaps['server_active']+=service_active
            overlaps['different']+=active!=service_active
            for arm in ARMS:
                delivered=actual.get((arm,tick))
                arrival, decision=delivered if delivered else (None,None)
                key='missing' if arrival is None else 'within_period' if arrival<=tick+PERIOD_NS else 'after_period'
                all_times[arm][key]+=1
                if not active or phase is None:
                    region = 'before' if tick<client['after_send'] else 'after' if tick>=client['returned'] else 'unknown'
                    size = len(decision['phases']) if decision else 'missing'
                    unknown[arm][f'{region}/full_set_size_{size}']+=1
                    continue
                row={'session':index,'tick':tick,'start':client['after_send'],'end':client['returned'],
                     'received':arrival,'phase':phase,'context':None,'full':None}
                if decision is not None:
                    row.update(context=decision['context_only_phases'],full=decision['phases'])
                rows[arm].append(row)
    must(len(commits)<=1,'mixed registrations')
    for arm in ARMS:
        marks[arm]={'all':endpoint(rows[arm]),
                    'phase':{q:endpoint([r for r in rows[arm] if r['phase']==q]) for q in PHASES}}
    return {'version':PROTOCOL['profile'],'registered_commit':next(iter(commits),None),'files_sha256':hashes,
            'sessions_scheduled':len(schedule()),'sessions_with_reference':len(sids),'phases_by_session':dict(phases),
            'sessions_without_complete_source_pair':input_slots,'failed_files':failures,'scope':'controlled analogues only',
            'confirmed_security_incidents':0,'expert_incident_phase_labels':0,'clock_and_grid':dict(overlaps),
            'delivery':all_times,'outside_primary_denominator':unknown,'primary_arm':'registered','results':marks}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--save',action='store_true')
    opts=parser.parse_args()
    result=score()
    file=HERE/'result.json'
    if opts.save:
        with file.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(result,f,indent=2,sort_keys=True,allow_nan=False)
            f.write('\n')
    else:
        must(json.loads(file.read_bytes())==json.loads(canonical(result)),'summary disagrees')
    print(json.dumps({arm:out['all']['paired'] for arm,out in result['results'].items()}))
