"""Verify the independently logged call, receipt, frozen work stream and temporal controls."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import gzip
import json

from workflow_phase_review.relation import PHASES
from workflow_phase_review.stream import PhaseStream
from workflow_queue_transfer_review.score import stats, must
from .collect import ARMS, HERE, LAB, TICKS, PERIOD_NS, canonical


def score():
    measured = HERE/'measured'
    registration = (HERE/'registration.json').read_bytes()
    for name,pin in json.loads(registration)['files'].items():
        must(sha256((LAB/name).read_bytes()).hexdigest()==pin,'registered software or design changed')
    counts = defaultdict(Counter)
    delays = defaultdict(list)
    roster, hashes, commits = set(),{},set()
    for i in range(12):
        p=measured/f'g{i:02}.json.gz'
        raw=p.read_bytes()
        hashes[p.name]=sha256(raw).hexdigest()
        g=json.loads(gzip.decompress(raw))
        sid,epoch=g['sid'],g['epoch']
        must(g['component']==i and (sid,epoch) not in roster and
             g['registration_sha256']==sha256(registration).hexdigest(),'duplicate or unregistered component')
        roster.add((sid,epoch));commits.add(g['publication_commit'])
        clocks=g['clock_attestations']
        must({a['role'] for a in clocks}=={'caller','receiver','service'} and
             len({(a['boot_domain_sha256'],a['implementation'],a['nominal_resolution_s']) for a in clocks})==1
             and 'QueryPerformanceCounter' in clocks[0]['implementation'] and clocks[0]['nominal_resolution_s']<=1e-6,
             'clock domains differ')
        permit,call,origin=g['permit'],g['client'],g['origin']
        code = ('A','B')[i%2]
        resource = 'catalog' if code=='A' else 'pages.bin'
        token = call['task']['request_token']
        scope=f'local-files/{resource}/{token}'
        boot='QPC/'+clocks[0]['boot_domain_sha256']
        expected_key=['enrolled-local-client',sid,epoch,scope,'CLOCK_MONOTONIC/'+boot]
        must(permit['key']==expected_key and call['task']==permit['task']==dict(request_token=token,code=code,resource=resource)
             and g['permit_id']=='permit/'+sha256(canonical(permit)).hexdigest(),'wrong task/scope')
        must(call['checks']==([['one','three','two']]*3 if code=='A' else [n.hex() for n in (b'0000',b'1111',b'2222')]),
             'file service did not return all page checks')
        admitted=g['admission_ns']; start,end=g['service_interval']
        must(permit['created_ns']<origin==permit['start_ns']<permit['end_ns'] and admitted is not None
             and call['lo']<=start<end<=call['end'] and
             call['lo']<=call['inner']<call['end'] and g['admission_status']==
             {'registered':'queued','wrong_scope':'foreign_binding'},'invalid time or witness binding')
        received={(arm,row['tick_ns']):(arrival,issue,row) for arrival,arm,issue,row in g['external']}
        must(len(received)==len(g['external'])==len(ARMS)*TICKS,'receiver grid incomplete')
        actual={}
        for arm in ARMS:
            rows=[]
            stream=PhaseStream(expected_key[0],sid,epoch,scope,boot,origin,rows.append)
            events=[(ing,'snapshot',{'type':'snapshot','binding':stream.binding,'revision':rev,
                    'source_ns':source,'items':items,'complete':True}) for rev,source,ing,items in g['reads']]
            if arm!='unavailable':
                key=expected_key if arm=='registered' else [*expected_key[:3],scope+'/other',expected_key[4]]
                events.append((admitted,'witness',{'type':'witness','binding':stream.binding,'task_binding':key,
                    'kind':'benign_exclusive_task','start_ns':permit['start_ns'],'end_ns':permit['end_ns'],
                    'evidence_id':g['permit_id']}))
            for ing,kind,event in sorted(events,key=lambda e:(e[0],e[1]=='snapshot')):
                expected='foreign_binding' if kind=='witness' and arm=='wrong_scope' else 'queued'
                must(stream.ingest(event,ing)==expected,'replay ingest mismatch')
            stream.advance(origin+PERIOD_NS*TICKS)
            first=None
            for row in rows:
                tick=row['tick_ns'];arrival,issue,saved=received[arm,tick]
                must(canonical(saved)==canonical(row) or same_row(saved,row),'archived output differs')
                must(tick<=issue<=arrival,'noncausal receipt')
                active = call['inner']<=tick<call['end']
                enabled = admitted<tick<permit['end_ns']
                stratum='effective' if enabled else 'before' if tick<=admitted else 'expired'
                out=counts[f'{arm}/{stratum}']
                out['ticks']+=1
                is_q0=row['phases']==['q0']
                all_six=row['phases']==list(PHASES)
                out['singleton_q0']+=is_q0
                out['all_six']+=all_six
                out['other_phase_set']+=not (is_q0 or all_six)
                out['during_known_call']+=active
                out['during_call_singleton_q0']+=active and is_q0
                out['during_call_all_six']+=active and all_six
                out['positive_work_during_call']+=active and row['point'][code]==1
                out['historical_issue_over_one_period']+=issue-tick>PERIOD_NS
                out['receiver_over_one_period']+=arrival-tick>PERIOD_NS
                if enabled and active and is_q0 and arrival < call['end']:
                    first=arrival if first is None else min(first,arrival)
                actual[arm,tick] = (row['point'],row['work_probability'])
            if first is not None:
                delays[arm].append(first-admitted)
            counts[f'{arm}/session']['first_active_q0_received_before_return']+=first is not None
        for n in range(1,TICKS+1):
            tick=origin+n*PERIOD_NS
            must(all(actual[arm,tick]==actual[ARMS[0],tick] for arm in ARMS),'paired W differs')
    must(len(commits)==1,'mixed preregistration')
    return {'version':'lab02.local-authorized-task-control/1','sessions':len(roster),'calls':len(roster),
            'publication_commit':commits.pop(),'registered_sha256':sha256(registration).hexdigest(),
            'input_sha256':hashes,'ticks_per_arm':len(roster)*TICKS,'counts':counts,
            'first_active_q0_received_delay_from_witness_ingress_ns':{arm:stats(delays[arm]) for arm in ARMS},
            'incident_sessions':0,'independent_expert_phase_labels':0,'defender_actions_executed':0}


def same_row(saved,replayed):
    # libm implementations may differ in the final bit of a logistic probability.
    skip='work_probability'
    return (canonical({k:v for k,v in saved.items() if k!=skip}) ==
            canonical({k:v for k,v in replayed.items() if k!=skip}) and
            set(saved[skip])==set(replayed[skip])=={'A','B'} and
            all(abs(saved[skip][k]-replayed[skip][k])<1e-12 for k in ('A','B')))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--save',action='store_true')
    opts=parser.parse_args()
    result=score()
    path=HERE/'measured'/'result.json'
    if opts.save:
        with path.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(result,f,indent=2,sort_keys=True,allow_nan=False)
            f.write('\n')
    else:
        must(result==json.loads(path.read_bytes()),'stored summary differs')
    print(json.dumps({k:v for k,v in result.items() if k!='input_sha256'}))
