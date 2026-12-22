"""What can be preserved by a phase-blind fallback when a mandate can be wrong?

Require actual paired outcomes from every combination of features, arm and
matched task. These are post-hoc bounds on this sample, not deployment forecasts.
"""
from collections import Counter, defaultdict
from contextlib import closing
import json
import sqlite3
import sys

import audit_reservation as a
from reservation.sink import check
from reservation.monitor import PHASES

ALTERNATIVES=('static','phase','direct','linked')


def guard(answer):
    """No trusted order witness in this data. Do not assign intent from one source."""
    if not isinstance(answer,dict):
        answer={}
    mech=answer.get('mechanism')
    phases=['q0',mech] if answer.get('valid') is True and mech in PHASES[1:] else list(PHASES)
    return dict(phases=phases,action='a0',reason='uncorroborated_order',
                observed_mechanism=mech if len(phases)==2 else None)


def observed_key(row):
    # No condition, label, workload or future outcome in the grouping rule.
    return (row['mechanism'],row['why'],row['facts'],row['predicted'])


def frontier(rows):
    # One action per equivalent prefix. All candidate actions must have
    # actually been executed on each member of this group.
    groups=defaultdict(lambda:defaultdict(dict))
    for r in rows:
        if r['arm'] not in ALTERNATIVES:
            continue
        key=observed_key(r)
        k=(r['case'],r['block'],r['extra'])
        cell=groups[key][k]
        check(r['arm'] not in cell and r['y'] in (0,1))
        cell[r['arm']] = r
    points={0:0}
    details=[]
    unique=set()
    for key,group in sorted(groups.items(),key=lambda z:str(z[0])):
        check(not unique.intersection(group))
        unique.update(group)
        options={}
        for arm in ALTERNATIVES:
            hits=lost=0
            actions=set()
            for (_,_,extra),cell in group.items():
                check(set(cell)==set(ALTERNATIVES))
                r=cell[arm]
                check(r['selected']==r['applied'] and not r['errors'] and not r['late'])
                actions.add(r['applied'])
                hits+=int(extra and not r['y'])
                lost+=int(not extra and not r['y'])
            check(len(actions)==1)
            token,=actions
            check(options.setdefault(token,[hits,lost])==[hits,lost])
        check(options['a0']==[0,0])
        details.append(dict(inputs=list(key),n=len(group),benefit_and_loss=options))
        updated=Counter()
        for cost,gain in points.items():
            for new_gain,new_cost in options.values():
                updated[cost+new_cost]=max(updated[cost+new_cost],gain+new_gain)
        points=updated
    check(len(unique)==160)
    return dict(cells=details,maximum_extra_at_exact_routine_losses=sorted(map(list,points.items())))


def report():
    data=a.load()
    with closing(sqlite3.connect((a.OBS/'recipient.sqlite').as_uri()+'?mode=ro',uri=True)) as db:
        rows=list(a.reconcile(data,db))
    guarded=Counter()
    for f,r in zip(data['issued'][::2],rows,strict=True):
        if r['arm']!='linked':
            continue
        safe=guard(f['answer'])
        guarded.update(n=1,excluded=int(r['truth'] not in safe['phases']),
                       singleton=int(len(safe['phases'])==1),changed=int(safe['action']!='a0'))
    return dict(frontier(rows),unconfirmed=guarded)


if __name__=='__main__':
    result=report()
    path=a.c.BASE/'safeguard.json'
    if sys.argv[1:]==['--write']:
        with path.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(result,f,indent=2,sort_keys=True)
            f.write('\n')
    else:
        check(result==json.loads(path.read_bytes()))
    print(result['maximum_extra_at_exact_routine_losses'],result['unconfirmed'])
