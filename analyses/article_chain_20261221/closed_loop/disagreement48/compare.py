"""Paired evidence audit. Post-hoc partition, no imputed outcomes or retiming."""
from collections import Counter, defaultdict
from contextlib import ExitStack
import json

from disagreement48 import run
from ledger48 import audit, observer, score
from reservation.sink import check
from reservation import monitor

FIRST = '9dfeb3f'
OBS = run.BASE/'observed'


def partition(rows, data, second):
    matched = defaultdict(dict)
    counts = defaultdict(Counter)
    for i,r in enumerate(rows):
        ref = data['truth'][i+1]
        k = ref['block'], ref['case'], ref['extra']
        frame = data['issued'][2*i]
        a,b,c = data['calls'][14*i:14*i+3]
        policy,seed,recs,ledger = observer.view(a,b,c)
        who = a['reply']['identity']
        tick = frame['tick']
        state, _, _, _ = monitor.check_inputs(who,recs,tick)
        actual = recs[1]['reply']['answer']['target']
        target = observer.shortage(ledger, actual) if ledger is not None else None
        if state=='conflict':
            category='reserve_conflict'
        elif target is None:
            category='missing_statement'
        elif state=='absent':
            category='missing_order'
        elif (state=='match') == (target==actual):
            category='agree'
        else:
            category='disagree'
        check(policy==r['arm'] and policy not in matched[k])
        if second and policy in ('ledger_phase','ledger_direct'):
            check((frame['answer'].get('evidence')=='disagreement')==(category=='disagree'))
        # The issued estimator sees no reference or allocation. Match only
        # after receipt of all forecasts and all stored outcomes.
        matched[k][policy]=(r,category,seed)
        if policy in ('phase','ledger_phase'):
            for suffix in ('', '/'+r['link']):
                cell = counts[policy+'/'+category+suffix]
                cell.update(n=1, correct=int(r['phases']==[r['truth']] and r['ack']<250_000_000),
                            excluded=int(r['truth'] not in r['phases']),
                            ambiguous=int(len(r['phases'])>1), changed=int(r['applied']!='a0'),
                            unknown=int(r['y'] is None),
                            stopped=int(r['extra'] and r['y']==0),
                            lost=int(not r['extra'] and r['y']==0))
    changes = defaultdict(Counter)
    for tasks in matched.values():
        check(set(tasks)==set(score.ARMS))
        check(len({(v[1],v[2]) for v in tasks.values()})==1)
        for a,b in (('ledger_phase','phase'),('ledger_direct','observable')):
            new,category,_=tasks[a]
            old=tasks[b][0]
            key = a+'/'+b
            if new['applied']!=old['applied']:
                c=changes[key]
                c['n']+=1
                c[category]+=1
                side = 'extra' if old['extra'] else 'routine'
                c[side]+=1
                if None in (new['y'],old['y']):
                    c[side+'_unknown']+=1
                else:
                    c[side+'_newly_completed']+=int((old['y'],new['y'])==(0,1))
                    c[side+'_newly_incomplete']+=int((old['y'],new['y'])==(1,0))
    return dict(subgroups=dict(counts),changed_tasks=dict(changes))


def inspect(folder, engine, result):
    data = engine.load(folder,result['pin'],result['index'])
    with ExitStack() as stack:
        before = stack.enter_context(audit.open_db(folder/'initial.sqlite'))
        after = stack.enter_context(audit.open_db(folder/'recipient.sqlite'))
        rows = engine.reconcile(data,before,after)
    check(result==dict(score.score(rows), pin=result['pin'], index=result['index'],
                       calls=len(data['calls']),sqlite_rows=4*len(rows)))
    return partition(rows,data,engine is run), {r['identity']['operation'] for r in data['truth'][1:]}


def compare():
    old=json.loads((audit.run.BASE/'result.json').read_bytes())
    new=json.loads((run.BASE/'result.json').read_bytes())
    prior,first_ids=inspect(audit.OBS,audit,old)
    after,second_ids=inspect(OBS,run,new)
    check(len(first_ids)==len(second_ids)==1600 and first_ids.isdisjoint(second_ids))
    return {FIRST:prior, 'repeat':after}


if __name__=='__main__':
    measured = compare()
    check(measured==json.loads((run.BASE/'comparison.json').read_bytes()))
    print('Both series reconciled independently, 3200 distinct operation identifiers')
    for key,value in measured.items():
        print(key, value['changed_tasks']['ledger_phase/phase'])
