"""What the exact same observer inputs can and cannot tell us about delegation.

Counterfactual SQL changes only, never modify the measured archives.
"""
from collections import Counter
import gzip
import json
from pathlib import Path
import sqlite3
import sys
from contextlib import closing

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE/'mandate60'))
import audit60 as study
from guest60 import owner
from run60 import ARMS, check, digest, wire, envelope_for


def entries(name):
    with gzip.open(HERE/'mandate60'/'full'/(name+'.jsonl.gz')) as stream:
        return list(map(json.loads,stream))


def minimum_extra_evidence(sizes):
    """Best possible over a paired population, granting perfect new observations.

    Every still identical pair can give one correct singleton only by
    excluding the other class. A non-singleton cannot give singleton credit.
    """
    total=sum(sizes)
    need=lambda n: (4*n+4)//5
    # State: q0 false exclusions spent and maximum q0 successes achievable
    # for the processed mechanisms at a fixed cost in splits.
    frontier={(0,0):0}
    for n in sizes:
        following={}
        for (split,spent),hits in frontier.items():
            for d in range(n+1):
                take=max(need(n)-d,0)
                if spent+take>total//20:
                    continue
                normal=d+min(n//20,n-d-take)
                k=(split+d,spent+take)
                following[k]=max(following.get(k,-1),hits+normal)
        frontier=following
    return min(d for (d,e),hits in frontier.items() if hits>=need(total))


def analyse():
    rows,verified=study.replay('full')
    cases=Counter()
    common=Counter()
    scored={k:Counter() for k in ARMS}
    by_method={k:Counter() for k in ARMS}
    with gzip.open(HERE/'mandate60'/'full'/'plan.json.gz') as stream:
        sequences=json.load(stream)['sequence']
    issued=entries('observed')
    assignments=entries('owner')
    used=entries('receiver')
    table=[]
    sizes=Counter()
    # Alternative pair has the very same visible observer bytes. Each task
    # retains its own original owner, work, start, debit and task identifiers.
    # Only the private, unannounced handover before opening is toggled.
    with closing(sqlite3.connect(':memory:')) as db:
        db.execute('CREATE TABLE orders(tx PRIMARY KEY,original,target)')
        for i,(r,a,u) in enumerate(zip(rows,assignments,used,strict=True)):
            if not r['truth']:
                continue
            right=r['truth']!='q0'
            accepted=[]
            for arm in ARMS:
                exact=r['checks'].get(arm,{}).get('exact',False)
                m=r['methods'][arm]
                if exact and study.in_time(m) and not study.correct(m,arm):
                    by_method[arm]['false_routine' if right else 'false_mismatch']+=1
                    accepted.append(arm)
            if len(accepted)==len(ARMS):
                common['false_routine' if right else 'false_mismatch']+=1
                common[r['fault']]+=1
            if r['fault'] not in ('clean','reassigned'):
                continue
            key=a['scope']['key'][3]
            original=a['original']
            with db:
                db.execute('INSERT INTO orders VALUES (?,?,?)',(key,original,original))
            # Reuse the pinned private owner's update and readout, not the
            # published order. No receipt or observer input is created here.
            counterfactual=[] if r['fault']=='reassigned' else [key]
            check(owner(db,'change',counterfactual,[])==len(counterfactual))
            other,=owner(db,'audit',[],[dict(scope=a['scope'])])
            check(other['final']==1-a['final'])
            target,=[z for z in range(2) if u['after'][z]-u['before'][z]==1]
            truth=['q0' if target==p else r['mechanism'] for p in (a['final'],other['final'])]
            check(truth[0]==r['truth'] and len(set(truth))==2)
            pair,lane=divmod(i,2)
            x=issued[pair]['input'][lane]
            check(x['proposal']['scope']==a['scope']==u['scope'])
            # There is no channel from the change count or owner readout to
            # guest60.reader. Replay the entire paired line including order.
            msg=wire([issued[pair]['input'],sequences[pair]])
            cases[r['fault']]+=1
            table.append([digest(msg),lane,truth])
            sizes[r['mechanism']]+=1
            for method in ARMS:
                answer=envelope_for(json.loads(msg)[0][lane],method)
                check(wire(answer)==wire(issued[pair]['outputs'][method]['answers'][lane]))
                for tag,expected in zip(('measured','paired'),truth):
                    scored[method][tag]+=int(answer['lab']['phases']==[expected])
    check(cases=={'clean':60,'reassigned':60})
    check(all(sum(v.values())==len(table) for v in scored.values()))
    check(len(sizes)==5 and set(sizes.values())=={24})
    minimum=minimum_extra_evidence(list(sizes.values()))
    check(minimum==94)
    return dict(observed_only=dict(wrong_after_exact=by_method, shared_wrong_after_exact=common),
                paired_only=dict(kind='retrospective_private_order_toggle',measured_inputs=cases,
                                 per_mechanism=sizes,minimum_perfectly_separated=minimum,
                                 max_correct_if_unsplit_and_within_exclusion_limits=
                                    len(table)//20+sum(n//20 for n in sizes.values()),
                                 pairs=len(table),predictions_per_method=2*len(table),
                                 correct_by_method=scored,max_correct_singletons=len(table),
                                 digest=digest(wire(table))),pinned_observations=verified['observed.jsonl'])


if __name__=='__main__':
    report=analyse()
    path=HERE/'twins60.json'
    if sys.argv[1:]==['--record']:
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(report,f,indent=2,sort_keys=True)
            f.write('\n')
    check(wire(json.loads(path.read_bytes()))==wire(report))
    print(report)
