"""Audit this synthetic series offline. Verify every decision, receipt and stored byte."""
from collections import Counter, defaultdict
from contextlib import closing
import json
import sqlite3
import sys

import verify as v
from reservation import run as c, monitor as m
from reservation.layout import ARMS, CASES, N, schedule
from reservation.sink import fragment, encode, check

OBS = c.BASE/'observed'
PIN = '0eb58c4cbfe51137e1f9940495c678a40d793435df12159e74b72e696fa816c5'
INDEX = '3a3f08be88f71bb37a471c526898a0409a0359b14f2ab79dc15457d0f909d861'


def load():
    raw = (OBS/'index.json').read_bytes()
    check(c.digest(raw)==INDEX)
    index = json.loads(raw)
    data = {}
    counts = dict(calls=14*N, source=N+1, service=7*N, recorder=6*N, issued=2*N, truth=N+1)
    check(set(index)=={k+'.jsonl' for k in counts}|{'recipient.sqlite','frozen.json','public.json'})
    for name,file_sha in index.items():
        raw = (OBS/name).read_bytes()
        check(c.digest(raw)==file_sha)
        if name.endswith('.jsonl'):
            data[name[:-6]]=list(map(json.loads,raw.splitlines()))
            check(len(data[name[:-6]])==counts[name[:-6]])
        elif name.endswith('.json'):
            data[name[:-5]]=json.loads(raw)
    check(data['public']['pin']==index['truth.jsonl']==PIN)
    check(data['source'][0]=={'plan':PIN})
    check(data['public']['code']==v.collected_digests(c.pins()) and data['public']['plan']==c.PLAN)
    check(data['frozen']['pins']=={k:index[k] for k in ('calls.jsonl','issued.jsonl')})
    check(data['truth'][1:]==list(schedule(data['truth'][0]['seed'])))
    return data


def stored(db,who,box,entries):
    key = who['session'],who['task'],who['operation'],box
    check(db.execute('SELECT session,task,operation,box FROM reservations WHERE box=?',
                     (box,)).fetchall()==[key])
    check(db.execute('SELECT slot,payload,fragment FROM receipts WHERE box=? ORDER BY slot',
                     (box,)).fetchall()==entries)


def reconcile(data,db):
    check(db.execute('PRAGMA integrity_check').fetchall()==[('ok',)])
    check(not db.execute('PRAGMA foreign_key_check').fetchall())
    check(db.execute('SELECT COUNT(*) FROM reservations').fetchone()==(N,))
    check(db.execute('SELECT COUNT(*) FROM receipts').fetchone()==(4*N,))
    calls = iter(data['calls'])
    streams = {peer:iter(data[peer][int(peer=='source'):]) for peer in c.PEERS}
    clocks = Counter()
    seen = set()
    prev = 0

    def take(peer,kind,**args):
        nonlocal prev
        row = next(calls)
        r = row['reply']
        check(row['peer']==peer and r==next(streams[peer]) and r['kind']==kind)
        check(row['inputs']==args and r['identity']==scope and row['ticket']==r['ticket']
              and r['ticket'] not in seen and prev<=row['sent']<=row['arrived'])
        check(clocks[peer]<r['stamp'])
        seen.add(r['ticket'])
        prev = row['arrived']
        clocks[peer] = r['stamp']
        return row

    issues = iter(data['issued'])
    for ref,forecast,decision in zip(data['truth'][1:],issues,issues,strict=True):
        scope = ref['identity']
        job = ref['job']
        box = job['target']
        check(not seen.intersection([*scope.values(),box]))
        seen.update([*scope.values(),box])
        check(forecast['identity']==decision['identity']==scope)
        order = take('source','next')
        start = order['sent']
        check(order['reply']['answer']=={k:ref[k] for k in ('grant','seed','job','policy','distorted')})
        first = take('service','prepare',job=job)
        info = first['reply']['answer']
        check(info['target']==box and info['history']==[['use',job['history'][0],200],
                                                      ['advertise',job['history'][1],200]])
        update = 's' if job['keep']=='e' else 'e'
        check(info['refresh']==([] if job['gap'] else [[update,200]]))
        receipt = take('recorder','reserve',box=box)
        check(receipt['reply']['answer']==dict(box=box,count=0))
        tick = forecast['tick']
        check(prev<tick<=forecast['issued'])
        prev = forecast['issued']
        window = m.view(order,first,receipt)
        answer = m.estimate(scope,window,tick)
        check(answer==forecast['answer'])
        frame = dict(identity=scope,tick=tick,answer=answer)
        ack = take('recorder','accept',frame=frame)
        check(ack['reply']['answer']==dict(sha=c.digest(encode(frame))))
        arm = ref['policy']
        candidate = m.action(arm,scope,window,tick,answer,ref['seed'])
        fresh = take('service','check')
        check(fresh['reply']['answer']==dict(version=1,active=True,latency=info['latency']))
        at = decision['at']
        check(at>=prev)
        prev = at
        entry = c.authorize(candidate,first,fresh,forecast['issued'],at,
                            answer['valid'] and at-start<250*m.MS)
        check(decision==dict(identity=scope,at=at,entry=entry,candidate=candidate))
        commit = take('service','apply',action=entry['action'],version=1)
        final = commit['reply']['answer']
        applied = final['applied']
        check(final['version']==1 and final['age']>0)
        check(applied==('a0' if final['age']>=250*m.MS else entry['action']))
        check(final['checks']==[410 if applied!='a0' else 200,200]
              and final['port_changed']==(applied=='aE') and final['route_changed']==(applied=='aS'))
        pairs = []
        entries = []
        count = reloads = 0
        previous = None
        for i in range(1,5):
            step = take('service','step',slot=i)
            s = step['reply']['answer']
            r = s['row']
            rec = take('recorder','receipt',observed=r,box=box)
            conf = rec['reply']['answer']
            check(conf['box']==box)
            payload = fragment(r,scope['operation'],i,count,previous)
            entries.append((i,encode(r),payload))
            before = count
            count += int(payload is not None)
            check(conf['count']==count and conf['complete']==(count==3))
            look = (['e','s'] if previous==410 else [] if before==3 else
                    {'same':[update], 'flip':[job['keep']], 'both':['e','s']}[job['after']])
            check(s['lookups']==look)
            if i==1:
                actual = {('e',):'s',('s',):'e',('e','s'):None}[tuple(s['lookups'])]
                check(s['work_refresh']==(job['proactive'] and applied!='a0'))
            else:
                check(s['work_refresh']==failed)
            failed = r['work']['status']!=200
            reloads += int(s['work_refresh'])
            previous = r['task']['status']
            # Normalize only after checking the extended binding and the actual DB row.
            plain = {k:v for k,v in conf.items() if k!='box'}
            pairs.append((dict(step,reply=dict(step['reply'],answer=r)),
                          dict(rec,inputs=dict(observed=r),reply=dict(rec['reply'],answer=plain))))
        stored(db,scope,box,entries)
        result = v.outcome(pairs,scope['operation'],start)
        check((result['y'] is None) or result['y']==int(count==3))
        yield dict(block=ref['block'],case=ref['case'],arm=arm,extra=ref['extra'],
                   truth=ref['reference'],phases=answer['phases'],why=answer['reason'],
                   mechanism=answer['mechanism'],facts=answer['facts'],predicted=answer['dependency'],
                   actual=actual,box_expected=box==ref['expected'],reloads=reloads,
                   selected=candidate,applied=applied,issued=forecast['issued']-start,
                   ack=ack['arrived']-start,commit=commit['arrived']-start,
                   upper=info['latency']+10*m.MS,**result)
    check(prev<=data['frozen']['stamp'] and next(calls,None) is None)
    check(all(next(it,None) is None for it in streams.values()))


def frontier(groups):
    """Best correct singletons subject to per-phase exclusion budgets in this archive.

    Every other set can be replaced by the full set without reducing correct
    singleton counts or increasing exclusions. A singleton outside a group's
    support is dominated by that same full set.
    """
    sizes = Counter()
    for distribution in groups.values():
        sizes.update(distribution)
    caps = tuple(sizes[q]//20 for q in m.PHASES)
    states = {(0,)*6:0}
    for dist in groups.values():
        nxt = dict(states)
        for used,score_so_far in states.items():
            for label,n in dist.items():
                cost = tuple(e+(0 if q==label else dist[q]) for e,q in zip(used,m.PHASES))
                if all(e<=b for e,b in zip(cost,caps)):
                    nxt[cost]=max(nxt.get(cost,0),score_so_far+n)
        states=nxt
    return dict(max_exclusions=list(caps),max_correct_under_budget=max(states.values()),
                required=sum((4*sizes[q]+4)//5 for q in m.PHASES))


def score(rows):
    phases = defaultdict(Counter)
    statuses = defaultdict(Counter)
    policies = defaultdict(Counter)
    outcomes = defaultdict(dict)
    observations = defaultdict(Counter)
    joint = defaultdict(Counter)
    forecasts = defaultdict(Counter)
    actions = defaultdict(dict)
    for r in rows:
        arm,extra,i,cse = r['arm'],r['extra'],r['block'],r['case']
        y = r['y']
        goal = y if extra or y is None else 1-y
        strict = v.joint(goal,int(not r['late'] and not r['errors']))
        standard = v.joint(goal,r['s'])
        check((i,cse) not in outcomes[arm,extra])
        outcomes[arm,extra][i,cse] = strict
        actions[arm][i,cse,extra] = r['applied']
        policies[arm].update(n=1,errors=r['errors'],refresh=r['reloads'],late=r['late'],
                            forecast_exceeded=int(r['peak']>r['upper']),
                            changed=int(r['applied']!='a0'),unresolved=int(y is None))
        side = 'extra' if extra else 'routine'
        for group in (policies[arm],joint[arm+'/'+cse]):
            group[side+'_strict'] += int(strict==1)
            group[side+'_standard'] += int(standard==1)
            group[side+'_complete'] += int(y==1)
            group[side+'_changed'] += int(r['applied']!='a0')
        if arm!='linked':
            continue
        truth,ps = r['truth'],r['phases']
        good = ps==[truth] and r['ack']<250*m.MS
        for g in (phases[truth],statuses[cse]):
            g.update(n=1,correct=int(good),excluded=int(truth not in ps),
                     ambiguous=int(len(ps)>1),late=int(r['ack']>=250*m.MS),
                     false_routine=int(extra and ps==['q0']),
                     false_incident=int(not extra and 'q0' not in ps))
        key = (r['mechanism'],r['facts'],r['why'],r['predicted'])
        observations[key][truth]+=1
        forecasts[cse].update(n=1,unknown=int(r['predicted'] is None),
                              right=int(r['predicted'] is not None and r['predicted']==r['actual']),
                              released_both=int(r['actual'] is None))
    check(len(rows)==N and set(policies)==set(ARMS) and all(len(x)==80 for x in outcomes.values()))
    for arm in ARMS:
        policies[arm]['same_action_as_linked']=sum(actions['linked'][k]==a for k,a in actions[arm].items())
        policies[arm]['both_strict']=sum(outcomes[arm,True][p]==outcomes[arm,False][p]==1
                                    for p in outcomes[arm,False])
    for g in phases.values():
        g['passes']=5*g['correct']>=4*g['n'] and 20*g['excluded']<=g['n']
    # Best exclusive label for each equivalence class even if one sees all the references.
    caps = dict(**frontier(observations),groups=len(observations),
                deterministic_ceiling=sum(max(x.values()) for x in observations.values()),
                rows=[dict(mechanism=k[0],history=k[1],state=k[2],dependency=k[3],labels=x)
                      for k,x in sorted(observations.items(),key=lambda z:str(z[0]))])
    return dict(by_phase=phases,by_case=statuses,forecast=forecasts,conditions=joint,
                policies=policies,upper=caps,
                paired={a:{s:v.paired(outcomes['linked',e],outcomes[a,e])
                           for s,e in [('extra',True),('routine',False)]} for a in ARMS},
                maximum_ns={k:max(r[k] for r in rows) for k in ('issued','ack','commit','elapsed','peak')})


def report():
    data=load()
    with closing(sqlite3.connect((OBS/'recipient.sqlite').as_uri()+'?mode=ro',uri=True)) as db:
        return score(list(reconcile(data, db)))


if __name__=='__main__':
    result = report()
    path = c.BASE/'result.json'
    if sys.argv[1:]==['--write']:
        with path.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(result,f,indent=2,sort_keys=True)
            f.write('\n')
    else:
        check(json.loads(path.read_bytes())==result)
    print('Verified 800 reservations, 11200 exchanges and 3200 stored fragment or status records.')
