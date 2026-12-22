"""Audit only. No actuation, VM, external network, or archive extraction."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

import collect as c
from sender.source_history import collected_digests
from design import ARMS, BLOCKS, schedule
from estimate import estimate, select, authorize, MS

sys.path.insert(0,str(c.HERE.parent))
from paired_outcomes import paired, joint
sys.path.pop(0)
INDEX = 'bbb8e04627d98c83af28cdf3d76f098451003e5d10f80face63db06ac6978a62'
COMMITMENT = 'ca73dd285c9e0661b70e2251db08d5daba1582142970069099c2507c9af1a6f1'


def check(ok):
    if not ok:
        raise ValueError('inconsistent endpoint, schedule, decision or result')


def read(folder=c.HERE/'measured', index_sha=INDEX, pin=COMMITMENT,
         plan=c.PLAN, code=c.pins, allocation=schedule):
    raw=(folder/'index.json').read_bytes()
    check(c.digest(raw)==index_sha)
    index=json.loads(raw)
    data={}
    for name,file_sha in index.items():
        raw=(folder/name).read_bytes()
        check(c.digest(raw)==file_sha)
        data[name.split('.')[0]]=json.loads(raw) if name.endswith('.json') else list(map(json.loads,raw.splitlines()))
    check(data['public']['pin']==index['truth.jsonl']==pin)
    check(data['public']['plan']==plan and data['public']['code']==collected_digests(code()))
    check(data['frozen']['pins']=={k:index[k+'.jsonl'] for k in ('calls','forecasts','decisions')})
    check(data['source'][0]=={'plan':pin})
    check(list(allocation(data['truth'][0]['seed']))==data['truth'][1:])
    for name,n in dict(truth=161,forecasts=160,decisions=160,calls=1940,
                       service=1120,recorder=640,source=181).items():
        check(len(data[name])==n)
    return data


def part(op,who,k):
    return c.digest(f'{op}/{who}/{k}'.encode())


def outcome(rows,op,start):
    """Y refers to the client's task. For ordinary work its completion is desirable."""
    check(len(rows)==4)
    seen=late=failures=peak=0
    complete_at=None
    for i,(work_log,terminal) in enumerate(rows,1):
        row=work_log['reply']['answer']
        receipt=terminal['reply']['answer']
        check(row['slot']==i and terminal['inputs']=={'observed':row})
        work,row_task=row['work'],row['task']
        check(work['status'] in (200,410) and 0<work['elapsed']<=work['total'])
        ok=work['status']==200
        check(work['value']==(part(op,'work',i) if ok else None))
        if ok:
            peak=max(peak,work['total'])
            late+=work['total']>100*MS
        else:
            failures+=1
        status=row_task['status']
        if seen==3:
            check(status=='done')
        elif status==200:
            seen+=1
            check(row_task['part']==seen and row_task['value']==part(op,'task',seen))
            if seen==3:
                complete_at=terminal['arrived']-start
        else:
            check(status=='renewed' or (status==410 and row_task['value'] is None
                                        and row_task['part']==seen+1))
        check(receipt==dict(slot=i,work_ok=ok,complete=seen==3,count=seen,
                            payload_sha=c.digest(c.encode(row))))
    end=rows[-1][1]['arrived']-start
    y=1 if complete_at is not None and complete_at<=3000*MS else (0 if end<=3000*MS else None)
    return dict(y=y,s=int(failures<=1 and not late),errors=failures,peak=peak,late=late,
                elapsed=end,goal_ns=complete_at)


def reconcile(data, select_rule=select):
    calls=iter(data['calls'])
    streams={k:iter(data[k][int(k=='source'):]) for k in c.PEERS}
    clocks=Counter()
    previous=0
    seen=set()

    def take(peer,kind,**inputs):
        nonlocal previous
        line=next(calls)
        r=line['reply']
        check(line['peer']==peer and r==next(streams[peer]) and r['kind']==kind)
        check(line['inputs']==inputs and r['identity']==scope and line['ticket']==r['ticket']
              and r['ticket'] not in seen and previous<=line['sent']<=line['arrived'])
        check(clocks[peer]<r['stamp'])
        seen.add(r['ticket'])
        previous=line['arrived']
        clocks[peer]=r['stamp']
        return line

    for ref,forecast,decision in zip(data['truth'][1:],data['forecasts'],data['decisions'],strict=True):
        scope=ref['identity']
        check(forecast['identity']==decision['identity']==scope)
        check(len(set(scope.values()))==3 and not seen.intersection(scope.values()))
        seen.update(scope.values())
        order=take('source','next')
        check(order['reply']['answer']=={k:ref[k] for k in ('identity','job','seed','policy','mandate')})
        initial=take('service','prepare',job=ref['job'])
        start=initial['sent']
        info=initial['reply']['answer']
        check(info['proposal']==ref['job']['destination'] and info['version']==1)
        check(info['history']==[[k,d,200] for k,d in zip(('use','advertise'),ref['job']['history'])
                                if d!='-'])
        tick=forecast['tick']
        check(previous<tick<=forecast['issued']<=forecast['received'])
        prev_answer=estimate(scope,c.public(order),{k:v for k,v in initial.items() if k!='inputs'},tick)
        check(prev_answer==forecast['answer'])
        previous=forecast['received']
        arm=ref['policy']
        oracle=None
        if arm=='oracle':
            oracle=take('source','oracle')['reply']['answer']['q']
            check(oracle==ref['reference'])
        action=select_rule(arm,prev_answer,ref['seed'],oracle)
        fresh=take('service','check')
        check(fresh['reply']['answer']==dict(version=1,active=True,latency=info['latency']))
        check(previous<=decision['at'])
        previous=decision['at']
        approval=authorize(action,initial,fresh,forecast['issued'],decision['at'],prev_answer['valid'])
        check(decision==dict(identity=scope,arm=arm,action=action,entry=approval,at=previous))
        commit=take('service','apply',action=approval['action'],version=1)
        final=commit['reply']['answer']
        applied=final['applied']
        revoked=ref['job']['change']
        check(final['version']==1+revoked and final['age']>0)
        check(applied==('a0' if revoked or final['age']>=250*MS else approval['action']))
        check(final['checks']==[410 if applied!='a0' else 200,200]
              and final['port_changed']==(applied=='aE') and final['route_changed']==(applied=='aS'))
        pairs=[]
        for i in range(1,5):
            step=take('service','step',slot=i)
            receipt=take('recorder','receipt',observed=step['reply']['answer'])
            pairs.append((step,receipt))
        result=outcome(pairs,scope['operation'],start)
        yield dict(block=ref['block'],extra=ref['extra'],policy=arm,truth=ref['reference'],
                   phases=prev_answer['phases'],mechanism=prev_answer['mechanism'],
                   candidate=action,admitted=approval['action'],applied=applied,
                   issue=forecast['issued']-start,received=forecast['received']-start,
                   committed=commit['arrived']-start,checked_age=final['age'],
                   latency_forecast=info['latency']+10*MS,**result)
    check(previous<=data['frozen']['stamp'] and next(calls,None) is None)
    check(all(next(it,None) is None for it in streams.values()))


def summary(rows,policies=ARMS):
    groups=defaultdict(Counter)
    forecast=defaultdict(Counter)
    arms=defaultdict(dict)
    primary=defaultdict(Counter)
    for r in rows:
        arm=r['policy']
        y,s=r['y'],r['s']
        target=r['extra']
        change=r['applied']!='a0'
        hit=joint(y if target or y is None else 1-y,s)
        side='extra' if target else 'ordinary'
        check(r['block'] not in arms[arm,side])
        arms[arm,side][r['block']]=hit
        groups[arm,side].update(n=1,completed=int(y==1),unknown=int(y is None),
          service=s,joint=int(hit==1),errors=r['errors'],late=r['late'],changes=int(change),
          interlock=int(r['admitted']!='a0' and not change),attempt=int(r['candidate']!='a0'))
        g=forecast[arm]
        g.update(n=1,late_peak=int(r['peak']>r['latency_forecast']),
                 above_errors=int(r['errors']>int(change)),changes=int(change),
                 late_peak_when_changed=int(change and r['peak']>r['latency_forecast']))
        if arm=='PI_phase':
            truth=r['truth']
            primary[truth].update(n=1,correct=int(r['phases']==[truth] and r['received']<250*MS),
                  excluded=int(truth not in r['phases']),ambiguous=int(len(r['phases'])>1),
                  late=int(r['received']>=250*MS))
    check(len(rows)==160 and len(arms)==16 and all(set(x)==set(range(10)) for x in arms.values()))
    side_report={}
    for side in ('extra','ordinary'):
        side_report[side]={a:dict(stats=groups[a,side],
                                 vs_no_phase=paired(arms[a,side],arms['PI_obs',side]))
                           for a in policies}
    both={arm:{i:joint(1-arms[arm,'ordinary'][i] if arms[arm,'ordinary'][i] is not None else None,
                            arms[arm,'extra'][i]) for i in range(10)} for arm in policies}
    return dict(phases=primary,by_side=side_report,forecast=forecast,
                both_tasks_vs_no_phase={a:paired(both[a],both['PI_obs']) for a in policies},
                maximum_ns={k:max(r[k] for r in rows) for k in
                            ('issue','received','committed','elapsed','checked_age','peak')},
                tasks=[r for r in rows if r['policy']=='PI_phase'])


if __name__=='__main__':
    report=summary(list(reconcile(read())))
    path=c.HERE/'result.json'
    if sys.argv[1:]==['--write']:
        with path.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(report,f,indent=2,sort_keys=True)
            f.write('\n')
    else:
        check(json.loads(path.read_bytes())==report)
    print('Verified 160 task episodes, 1940 exchanges and 640 recorder rows.')
