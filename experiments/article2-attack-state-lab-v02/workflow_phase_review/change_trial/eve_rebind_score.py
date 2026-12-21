"""Count binding integrity against service observations at the second point of use."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
from . import eve_ownership_score as audit, eve_rebind as retry, run
from .eve_serial import BUDGET
from ..evaluate import require, pinned

ROOT = Path(__file__).with_name('eve_rebind_measured')
HASHES = {
    "calls.jsonl": "6aa6d918c3bfe8de5a14fdaf838012398892ef275ea060150f9463920b2b3669",
    "clock.json": "672ba375ea2d8d5be77838d1b40d65b6db47f71784706ee39c7fdd79541485af",
    "journal.jsonl": "552df00c45cf6bb1ccfa74c45af578557c487255a2e9098d679440fe0d1458c8",
    "repeat.jsonl": "50c529631c22ac2b3688719c502535e5697ff7ce0a48b8adbc74270146865573",
    "ticks.jsonl": "82f154df243ed31b724999ae87bd22803aef7b9a0cefd69d034c89f2df8b4b76"
}


def load(root=ROOT):
    data = {n:pinned(root/n,pin) for n,pin in HASHES.items()}
    return [run.parse(data[n]) if n.endswith('.json') else [run.parse(x) for x in data[n].splitlines()]
            for n in HASHES]


def score(calls,clock,journal,repeats,ticks):
    totals = audit.serial_journal.verify(calls,journal,with_recheck=True)
    plan = list(retry.schedule())
    require(totals['sessions']==len(plan) and len(ticks)==len(plan)*4==len(repeats),'incomplete retry series')
    audit.reproduce(calls,clock,ticks,plan,recovery=retry,repeats=repeats)
    tasks = defaultdict(list)
    for record,req in zip(journal,calls,strict=True):
        if record['op']!='close':
            tasks[record['session'],record['task'],record['version']].append((record,req))
    counts = defaultdict(Counter)
    statuses = defaultdict(Counter)
    delay,second = [],[]
    for old,new in zip(ticks,repeats,strict=True):
        mode = plan[old['index']][0]
        events = tasks.pop((old['row']['binding'][1],old['row']['task_id'],old['version']))
        start,begin = events[0]
        (first,receive),(last,check) = [pair for pair in events if pair[0]['op']=='inspect']
        require(first['parts']==0 and last['parts'] in (0,3) and
                receive['arrived_ns']<=old['returned_ns']<=check['sent_ns']<=check['arrived_ns']<=
                new['started_ns']<=new['result']['checked_ns']<=new['issued_ns']<=new['returned_ns'],
                'service and receiver order')
        correct = old['token']==start['operation']
        kind = 'foreign' if not correct else ('ended' if last['parts']==3 else 'running')
        for action,q in events:
            if action['op']=='read':
                require(q['arrived_ns']<=check['sent_ns'] if last['parts']==3 else
                        q['sent_ns']>=new['returned_ns'],'operation changed before return')
        first_result,latest = old['results']['direct'],new['result']
        require(first_result['decision_sha256']==latest['decision_sha256'] and
                not latest['automatic_defender_action_authorized'],'wrong result scope')
        elapsed = new['returned_ns']-begin['sent_ns']
        delay.append(elapsed)
        second.append(new['returned_ns']-old['returned_ns'])
        for group in ('all',mode):
            counts[group][kind] += 1
            counts[group]['late'] += int(elapsed>BUDGET)
            for name,output in (('carry',first_result),('repeat',latest)):
                accepted = output['owner_phase'] is not None
                require(accepted==(output['status']=='current'),'mismatched availability')
                counts[group][name+'_'+kind] += int(accepted)
                statuses[group][name+'_'+output['status']] += 1
    require(not tasks,'unscored operation')
    return dict(plan=retry.PLAN,collector='a2926b98e30f37bd669f7000371bf1c5c94b514c',pins=HASHES,
                workload=totals,delivery_ns=audit.summary(delay),additional_ns=audit.summary(second),
                counts=counts,statuses=statuses,budget_ns=BUDGET,
                scope='task ownership and liveness at repeat check, no independent phase labels')


if __name__=='__main__':
    report = score(*load())
    if sys.argv[1:]==['--verify']:
        require(audit.equal(report,run.parse((ROOT/'summary.json').read_bytes())),'binding comparison changed')
        print('task operation readback reproduced')
    else:
        print(json.dumps(report,indent=2,sort_keys=True))
