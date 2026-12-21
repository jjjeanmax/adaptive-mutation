"""Compare live results with the two independent peer journals, following the original clock."""
from collections import defaultdict, Counter
import json
from pathlib import Path
import sys

from . import eve_probe as p, eve_revocation_score as audit, probe_journal, run
from ..evaluate import natural, require
from ..relation import PHASES

ROOT = Path(__file__).with_name('eve_probe_measured')
HASHES = {
    'calls': '872e72a1104869efb6651db6c9d49a00b19167a243e681d34ab2540ae729f395',
    'journal': '8b619de7c4547089f9e66a65f46b5e7b28a72b8432b4bf79c8cf7b9010351434',
    'grants': 'fb1c9777ccd08392e7d5935704b9687f43518b6789079d2885eee8a30297f9cf',
    'mandates': '5ca79032a68ffac763bea72ea90e1f8e08c050a198b1bc19107bae51d983bc7a',
    'ticks': '38116a7fccb079949b98568655991ecd6669ce1f616b6f440af0ce591af00dc1',
    'use': 'c27bff9b8f2c35b072aa97abe7e302b638a0d8e91e261c0405b60982362e8bc4',
}


def load():
    return audit.load(ROOT,HASHES)


def exact(left,right):
    return run.encode(left) == run.encode(right)


def classify(end, at, denied):
    if denied:
        return 'revoked'
    require(at < end['sent_ns'] or end['arrived_ns'] < at, 'indeterminate final read at boundary')
    return 'ended' if end['arrived_ns'] < at else 'active'


def aggregate(counts, group, phases, elapsed):
    require(phases in (['q0'],list(PHASES)),'unexpected phase')
    counts['count'] += 1
    counts['late'] += int(elapsed > p.s.BUDGET)
    counts[group] += 1
    counts[group+'_q0'] += int(phases == ['q0'])
    counts[group+'_on_time'] += int(phases == ['q0'] and elapsed <= p.s.BUDGET)


def score(calls,journal,grants,mandates,ticks,uses,*,retry=None):
    profile = retry if retry else p
    schedule = list(profile.schedule())
    stages = [(s,j) for s,m,k in schedule for j in (k,1-k)]
    if retry:
        from . import recheck_journal
    verifier = recheck_journal if retry else probe_journal
    totals = verifier.verify(calls,journal,grants,mandates,stages=stages)
    n = totals['operations']
    require(len(ticks) == 2*n and len(uses) == n,'incomplete decisions')
    domain = ticks[0]['decisions']['review']['binding'][4]
    require(domain.startswith(('QPC/','CLOCK_MONOTONIC/')),'missing local clock')
    ended = {r['reply']['operation']:r for r in calls if r['reply']['op'] == 'read' and r['reply']['parts']==3}
    require(len(ended)==n,'missing original completion')
    groups = defaultdict(Counter)
    intervals = defaultdict(list)
    for i,(stage,mode,_) in enumerate(schedule):
        keys = [('fixture',row['session'],'one','pages',domain,row['task']) for row in journal[30*i:30*i+2]]
        pairs = [p.observers(key) for key in keys]
        for j in (0,1):
            stride = 8 if retry else 6
            base,issue,t = 30*i+14*j,stride*(2*i+j),8*i+4*j
            probe = base+(8 if stage=='before' else 6)
            inspect = base+(8 if stage=='running' else 10)
            clients = [p.readback(k,calls[base+lane]) for lane,k in enumerate(keys)]
            previous = grants[issue+3]['arrived_ns']
            for lane,key in enumerate(keys):
                stamp = ticks[t+lane]['installed_ns']
                require(natural(stamp) and previous <= stamp,'invalid installation time')
                p.v.install(pairs[lane],key,grants[issue+lane],calls[base+lane],calls[base+2+lane],
                            grants[issue+2+lane],lambda:stamp)
                previous = stamp
            for step in (0,1):
                if step:
                    previous = grants[issue+5]['arrived_ns']
                for lane,key in enumerate(keys):
                    entry = ticks[t+2*step+lane]
                    fields = ('plan','index','version','lane','step','installed_ns')
                    require(entry.keys() == {*fields,'probe_status','available_ns','tick_ns','issued_ns',
                                             'received_ns','decisions'}
                            and exact([entry[k] for k in fields],[profile.PLAN,i,j+1,lane,step,ticks[t+lane]['installed_ns']]),
                            'wrong tick identity')
                    tick,issued,at,arrival = (entry[k+'_ns'] for k in ('tick','issued','received','available'))
                    next_call = probe+2 if step else base+4
                    require(all(map(natural,(tick,issued,at))) and previous <= tick <= issued <= at
                            < calls[next_call]['sent_ns'],'out of order response')
                    previous = at
                    status = None
                    if step:
                        require(natural(arrival) and grants[issue+5]['arrived_ns'] <= arrival < tick
                                and (not lane or ticks[t+2]['received_ns'] <= arrival),'wrong review time')
                        status = p.update(pairs[lane]['probe'],clients[lane],calls[probe:probe+2],lane,
                                          'missing' if retry else mode,arrival)
                        event = p.v.review_event(key,grants[issue+4+lane])
                        for obs in pairs[lane].values():
                            p.s.feed(obs,event,arrival)
                    else:
                        require(arrival is None,'unexpected review')
                    expected = {name:obs.decide(tick) for name,obs in pairs[lane].items()}
                    require(status == entry['probe_status'] and exact(expected,entry['decisions']),'decision mismatch')
                    elapsed = at - calls[base+lane]['sent_ns']
                    intervals['estimate' if step else 'initial'].append(elapsed)
                    for arm,answer in expected.items():
                        if answer['phases'] == ['q0']:
                            require(at < answer['valid_until_ns'],'expired q0 receipt')
                        if not step:
                            aggregate(groups['initial/'+arm],'active',answer['phases'],elapsed)
                            continue
                        review = mandates[issue+4+lane]
                        token = clients[lane].token
                        truth = classify(ended[token],at,review['revoked'])
                        record = groups[mode+'/estimate/'+arm]
                        aggregate(record,truth,answer['phases'],elapsed)
                        notice = answer.get('withdrawal_notice')
                        record['notified'] += int(notice is not None)
                        record['false_notices'] += int(notice is not None and not review['revoked'])
                        if notice:
                            require(notice['operation_id']==token and notice['available_ns']==arrival
                                    and notice['operation_version']==j+1
                                    and notice['evidence_ids']==sorted(mandates[issue+k+lane]['nonce']
                                                                          for k in (0,2,4)), 'wrong notice')
            previous = calls[inspect+1]['arrived_ns']
            if retry:
                previous = grants[issue+7]['arrived_ns']
            for lane,client in enumerate(clients):
                result = uses[4*i+2*j+lane]
                entry = ticks[t+2+lane]
                use_fields = {'index','version','lane','late_ns','checked_ns','received_ns','result'}
                if retry:
                    use_fields.add('renewal')
                require(result.keys()==use_fields
                        and exact([result[k] for k in ('index','version','lane')],[i,j+1,lane]),'wrong use identity')
                check,at,late = (result[k+'_ns'] for k in ('checked','received','late'))
                require(natural(check) and natural(at) and previous < check <= at < calls[inspect+2]['sent_ns'],
                        'invalid use-time chronology')
                if mode == 'late':
                    require(natural(late) and previous <= late <= check and late > entry['received_ns'],
                            'backdated late answer')
                else:
                    require(late is None,'unexpected late delivery')
                previous = at
                elapsed = at - calls[base+lane]['sent_ns']
                intervals['use'].append(elapsed)
                intervals['after_estimate'].append(at-entry['received_ns'])
                inspect_record = calls[inspect+lane]
                expected = client.at_use(entry['decisions']['probe'],entry['received_ns'],
                                         inspect_record['request']['nonce'],
                                         None if retry and mode=='no_work' else inspect_record,now_ns=check,
                                         deadline_ns=calls[base+lane]['sent_ns']+p.s.BUDGET)
                require(exact(expected,result['result']),'use-time decision mismatch')
                truth = classify(ended[client.token],at,mandates[issue+4+lane]['revoked'])
                for arm,record in {**entry['decisions'],'inspect':expected}.items():
                    aggregate(groups[mode+'/use/'+arm],truth,record['phases'],elapsed)
                if retry:
                    previous = replay_renewal(retry,result,pairs[lane],client,mode,lane,calls[inspect:inspect+2],
                                              grants[issue+6:issue+8],grants[issue+4+lane],entry,
                                              calls[inspect+2]['sent_ns'],calls[base+lane]['sent_ns'],
                                              ended[client.token],groups,intervals)
    if retry:
        return dict(totals=dict(totals,ticks=len(ticks)+n,decisions=3*len(ticks)+2*n,use_checks=n),
                    budget_ns=p.s.BUDGET,delay={k:audit.summary(v) for k,v in intervals.items()},live=dict(groups),
                    independently_labelled_attack_phases=0,corporate_phase_accuracy=None)
    return dict(plan=p.PLAN,observer_commit='3532c33b6a5bd2a453cfea0d8e217a544754e1c3',pins=HASHES,
                totals=dict(totals,ticks=len(ticks),decisions=3*len(ticks),use_checks=len(uses)),
                budget_ns=p.s.BUDGET,delay={k:audit.summary(v) for k,v in intervals.items()},live=dict(groups),
                independently_labelled_attack_phases=0,corporate_phase_accuracy=None)


def replay_renewal(retry,result,pair,client,mode,lane,checks,grants,review,entry,end_ns,start_ns,
                   ended,groups,intervals):
    row = result['renewal']
    require(row.keys()=={'sources','available_ns','tick_ns','issued_ns','received_ns','decisions'},
            'unexpected renewal columns')
    arrival,tick,issued,at = (row[k+'_ns'] for k in ('available','tick','issued','received'))
    require(all(map(natural,(arrival,tick,issued,at))) and result['received_ns'] <= arrival < tick
            <= issued <= at < end_ns,'invalid retry order')
    sources = retry.update(pair,client,mode,lane,checks,grants,review,entry,arrival)
    answers = retry.decide(pair,tick)
    require(exact(sources,row['sources']) and exact(answers,row['decisions']),'renewal replay mismatch')
    intervals['renewal'].append(at-start_ns)
    intervals['retry_after_estimate'].append(at-entry['received_ns'])
    truth = classify(ended,at,review['reply']['revoked'])
    for arm,answer in answers.items():
        counts = groups[mode+'/renewal/'+arm]
        aggregate(counts,truth,answer['phases'],at-start_ns)
        if answer['phases']==['q0']:
            require(at < answer['valid_until_ns'] and answer['work_evidence_ids']==[checks[lane]['request']['nonce']]
                    and grants[lane]['request']['nonce'] in answer['mandate_evidence_ids'],
                    'expired or ungrounded renewal')
        counts['new_q0'] += int(answer['phases']==['q0'] and entry['decisions'][arm]['phases']!=['q0'])
        counts['notified'] += int('withdrawal_notice' in answer)
        counts['false_notices'] += int('withdrawal_notice' in answer and truth!='revoked')
    return at


if __name__ == '__main__':
    report = score(*load())
    if sys.argv[1:] == ['--verify']:
        require(report == run.parse((ROOT/'summary.json').read_bytes()),'probe results changed')
        print('service probe trial reproduced')
    else:
        print(json.dumps(report,sort_keys=True,indent=2))
