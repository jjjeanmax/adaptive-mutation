"""Reconcile synthetic order, child, SQLite and recipient records without reading predictions.

Run without arguments for JSON. --verify also compares the saved aggregate.
The Brier target is a destination change, observed once per operation on read-back.
"""
import argparse
from collections import Counter
from fractions import Fraction
from itertools import product
import json
from pathlib import Path

if __package__:
    from . import verify_store_observations as store
else:
    import verify_store_observations as store


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1] / 'experiments/article2-attack-state-lab-v02/workflow_phase_review/change_trial/eve_origin_measured'
INDEX = '18f370fe38af35f8310042b2a8af0fecd2605eccdd2736f26bb8fe6086938763'
ROUTES = ('local', 'review')
USES = ('lookup', 'storage')
PEERS = ('ledger', 'worker', 'reader', 'consumer', 'audit', 'sink')
require = store.require


def exact(x):
    return [x.numerator, x.denominator]


def plan(rows, field, choices, copies):
    result = []
    for i, row in enumerate(rows):
        require(row.keys() == {'index',field} and type(row['index']) is int and row['index']==i
                and type(row[field]) is list and len(row[field])==4
                and all(type(v) is type(choices[0]) and v in choices for v in row[field]),
                'bad assignment in '+field)
        result.append(tuple(row[field]))
    require(Counter(result) == Counter(list(product(choices,repeat=4))*copies), 'unbalanced '+field)
    return result


def risk(records):
    """Records are in session/slot order. Only assigned route and measured use enter the fit."""
    groups = list(product(ROUTES,USES))
    require(len(records)==1024, 'incomplete outcome population')
    train, test = records[:512], records[512:]
    def counts(sample, group):
        selected = [changed for expected,use,changed in sample if (expected,use)==group]
        return dict(n=len(selected),changed=sum(selected))
    fit = {g:counts(train,g) for g in groups}
    fixed = Fraction(1,4)
    estimates = {g:Fraction(c['changed'],c['n']) if c['n'] else fixed for g,c in fit.items()}
    losses = Counter()
    for expected,use,y in test:
        for rule,p in [('no_change',Fraction(0)), ('plan',fixed), ('empirical',estimates[expected,use])]:
            losses[rule] += (p-y)**2
    return dict(train_sessions=[0,127],test_sessions=[128,255],
                train=dict(n=len(train),changed=sum(y for _,_,y in train)),
                test=dict(n=len(test),changed=sum(y for _,_,y in test)),
                cells=[dict(expected=g[0],use=g[1],train=fit[g],p=exact(estimates[g]),test=counts(test,g))
                       for g in groups],
                brier_test={rule:exact(total/len(test)) for rule,total in losses.items()})


def reconcile(jobs, logs, calls, outcomes, pages, observed, routes, draws, fresh, frozen):
    """Verify each exchange against its own source. Compare clocks only within a journal."""
    cursor = iter(calls)
    positions = Counter()
    local = dict.fromkeys(PEERS,-1)
    previous = -1

    def ask(peer, request, extra=None):
        nonlocal previous
        call = next(cursor,None)
        n = positions[peer]
        require(call is not None and call.keys()=={'peer','request','reply','sent_ns','arrived_ns'}
                and call['peer']==peer and n<len(logs[peer]), 'missing or misplaced '+peer+' call')
        sent, arrived = call['sent_ns'],call['arrived_ns']
        require(type(sent) is type(arrived) is int and previous<=sent<=arrived, 'invalid coordinator clock')
        previous = arrived
        row = logs[peer][n]
        positions[peer] += 1
        if peer in ('worker','ledger','sink'):
            local[peer] = store.check_clock(row,n+1,local[peer],fresh)
        # Compare serialized scalar types as well as values (1 and True differ).
        def same(a,b):
            return json.dumps(a,sort_keys=True,allow_nan=False)==json.dumps(b,sort_keys=True,allow_nan=False)
        request = dict(request,nonce=row['nonce'])
        require(same(request,call['request']) and same(row,call['reply']), 'changed '+peer+' exchange')
        if extra is not None:
            echoed = {k:v for k,v in request.items() if k not in ('data','expected','payload')}
            require(row.keys()==echoed.keys()|{'seq','local_ns'}|extra
                    and same(echoed,{k:row[k] for k in echoed}), 'bad '+peer+' receipt')
        return row

    require(len(outcomes)==1024, 'missing recipient read-back')
    records, pairs, matrices, uses = [], Counter(), Counter(), Counter()
    for index, job in enumerate(jobs):
        session = job['session']
        tasks = [dict(session=session,task=t) for t in job['tasks']]
        for version in (1,2):
            launches, identities = [], []
            for step,task in enumerate(tasks):
                slot = 2*(version-1)+step
                key = dict(task,version=version)
                coords = dict(key,index=index,slot=slot)
                issued = ask('ledger',dict(coords,op='issue'),{'root','job','ticket'})
                root, work = issued['root'],issued['job']
                fresh(root)
                fresh(work)
                child = ask('worker',dict(key,op='launch',root=root,job=work),{'process'})
                fresh(child['process'])
                identity = dict(root=root,job=work,process=child['process'])
                confirmed = ask('ledger',dict(coords,op='confirm',**identity),{'case_ref'})
                ticket, case = issued['ticket'],confirmed['case_ref']
                require((ticket is None) != (case is None)
                        and (ticket is not None)==(routes[index][slot]=='local'), 'contradictory order')
                fresh(ticket if ticket is not None else case)
                launches.append(identity)
                identities.append(dict(coords,root=root))
            for step,task in enumerate(tasks):
                start = ask('reader',dict(task,op='begin',resource='file'))
                require(start['version']==version and start['parts']==0, 'wrong reader start')
                identities[step]['operation'] = start['operation']
            for part in (1,2,3):
                for step,task in enumerate(tasks):
                    token = identities[step]['operation']
                    data = pages[session,task['task'],version,token,part]
                    key = dict(task,version=version,operation=token,part=part)
                    read = ask('reader',dict(task,op='deliver'))
                    require(read['operation']==token and read['parts']==part and read['data']==data.hex(),
                            'reader and operation differ')
                    proof = ask('worker',dict(key,op='page',data=data.hex()),{'process','root','job','sha256'})
                    require(all(proof[k]==v for k,v in launches[step].items())
                            and proof['sha256']==store.digest(data), 'page handled by another child')
                    ask('consumer',dict(key,data=data.hex()))
                    ask('audit',key)
                    if part<3:
                        current = ask('reader',dict(task,op='current'))
                        require(current['operation']==token and current['parts']==part, 'wrong current operation')
            pair = []
            for identity in identities:
                slot = identity['slot']
                history = observed[session,identity['task'],version]
                require(len(history)==3 and len({sig[1] for sig,_ in history})==1
                        and not any(any(errors) for _,errors in history), 'inconsistent SQLite use')
                use = history[0][0][1]
                pair.append(use)
                payload = ''.join(sig[2] for sig,_ in history)
                expected = routes[index][slot]
                receipt = ask('sink',dict(identity,expected=expected,payload=payload),{'sha256'})
                require(len(payload)==24 and receipt['sha256']==store.digest(bytes.fromhex(payload)),
                        'receipt does not cover the computed payload')
                # The destination comes only from the read-back, never the precommitted draw.
                final = outcomes[4*index+slot]
                actual = final['actual']
                require(actual in ROUTES and all(type(final[k]) is int for k in ('index','slot','version'))
                        and final==dict(identity,payload=payload,actual=actual), 'wrong disk record')
                changed = int(actual!=expected)
                require(changed==int(draws[index][slot]==0), 'routing rule and recipient differ')
                records.append((expected,use,changed))
                uses[use,expected] += 1
                matrices[expected,actual] += 1
            pairs[tuple(pair)] += 1
        for task in tasks:
            ask('reader',dict(task,op='close'))
    require(next(cursor,None) is None and all(positions[k]==len(v) for k,v in logs.items()),
            'extra coordinator calls or peer replies')
    require(type(frozen) is int and previous<=frozen, 'coordinator exchanges after seal')
    require(Counter(tuple(r[1] for r in records[i:i+4]) for i in range(0,len(records),4))
            ==Counter(list(product(USES,repeat=4))*16), 'unbalanced use combinations')
    return dict(peer_replies=dict(positions),paired_launches=sum(pairs.values()),
                same_use_pairs=sum(n for (a,b),n in pairs.items() if a==b),
                use_by_order={u:{r:uses[u,r] for r in ROUTES} for u in USES},
                same_use_distinct_order_pairs={u:min(uses[u,r] for r in ROUTES) for u in USES},
                operations=len(records),disk_payloads=len(outcomes),disk_bytes=12*len(outcomes),
                changed=sum(y for _,_,y in records),
                destinations={a:{b:matrices[a,b] for b in ROUTES} for a in ROUTES},
                risk=risk(records))


def report(root=ROOT,pin=INDEX):
    public, rows = store.load(root,pin)
    raw = (root/'index.json').read_bytes()
    require(store.digest(raw)==pin,'changed trial index')
    index = json.loads(raw,object_pairs_hook=store.unique)
    seal = (root/'frozen.json').read_bytes()
    require(store.digest(seal)==index['frozen.json'],'changed frozen call index')
    frozen = json.loads(seal,object_pairs_hook=store.unique)
    require(frozen['pins']['calls']==index['calls.jsonl'],'changed coordinator exchanges')
    for name in ('orders','switches'):
        require(public[name+'_sha256']==index[name+'.jsonl'],'changed '+name+' commitment')
    routes = plan(rows('orders'),'route',ROUTES,16)
    draws = plan(rows('switches'),'draw',range(4),1)
    seen, enrolled = set(),set()
    def fresh(value):
        require(type(value) is str and store.UUID.fullmatch(value) and value not in seen,
                'invalid or repeated identifier')
        seen.add(value)
    for job in public['jobs']:
        require(job.keys()=={'session','tasks','resource'} and job['resource']=='file'
                and type(job['tasks']) is list and len(job['tasks'])==2, 'invalid job')
        fresh(job['session'])
        for task in job['tasks']:
            fresh(task)
            enrolled.add((job['session'],task))
    logs = {peer:rows(peer) for peer in PEERS}
    pages,_ = store.read_pages(logs['reader'],enrolled,fresh)
    logs['consumer_final'] = rows('consumer_final')
    observed = store.inspect(pages,logs.__getitem__,fresh)
    del logs['consumer_final']
    return dict(index_sha256=pin,sessions=len(public['jobs']),pages=len(pages),
                scope='Synthetic recipient read-back. Joint child activity is inferred from interleaved '
                      'launch and page records. Only local clocks within each source are compared.',
                target='Y=1 if the disk route differs from the issued order. Brier fractions are '
                       '[numerator, denominator]. Empirical frequencies use the first 128 sessions '
                       'only, falling back to 1/4 for an empty cell.',
                **reconcile(public['jobs'],logs,rows('calls'),rows('outcomes'),pages,observed,routes,draws,
                            fresh,frozen['frozen_ns']))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify',action='store_true')
    args = parser.parse_args()
    result = report()
    if args.verify:
        require(json.loads((HERE/'origin_outcomes.json').read_bytes(),object_pairs_hook=store.unique)==result,
                'saved route audit differs')
        print('OK',result['operations'],'operations,',result['pages'],'pages,',result['changed'],'changes')
    else:
        print(json.dumps(result,indent=2,sort_keys=True))
