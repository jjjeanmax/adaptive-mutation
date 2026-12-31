"""Local SQLite trial with an independent destination ledger. No live accounts, network, files or defense actions."""
from collections import Counter, defaultdict
from copy import deepcopy
from itertools import product
import json
from pathlib import Path
from random import Random
import statistics
import subprocess
import sys
import time
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parents[1] / 'experiments/article2-attack-state-lab-v02')]
from capture397 import workspace, receiver, TABLES, digest, require
from phase_accepted_use import (Claim, Key, Scope, INSIDE, OUTSIDE)

from capture398 import setup, schedule, outcome, on_time, counts
from phase_intake_index import Intake, Manifest, Receipt

from phase_intake_return import Snapshot, Context, project

ARMS = ('audit', 'indexed', 'inline')
CASES = ('same', 'other_account', 'replacement', 'return')


def execute(db,sinks,data,serial,run_id,arm):
    snapshots, selected, root_order = data
    rec, owners, ledger = snapshots[-1]
    sizes = db.execute("""
        select (select count(*) from terms where gen=(select max(gen) from reserved)),
               (select count(*) from choices)
    """).fetchone()
    manifest = Manifest(run_id,Claim(rec.scope,rec.slot),*sizes,len(root_order))
    # Two local copies, not two independent authorities. The experiment
    # measures time from availability, not ingestion or source authentication.
    primary = Snapshot(rec,owners,ledger)
    other = deepcopy(primary)
    context = Context(run_id,primary)
    origin = now()
    lookup = Intake(manifest, *other) if arm=='indexed' else None
    start = now()
    cursor = db.execute("""insert into committed
        select ?,?,gen,r.slot,dst,acct,reference,op,root
        from reserved r join choices c using(slot)
        where gen=(select max(gen) from reserved) and root=?
        returning run_id,7,1,gen,1,reference,op,dst,acct,slot,root""",
        (serial,run_id,selected))
    # Exhaust the cursor and check transaction end before inspecting the receipt.
    row, = cursor.fetchall()
    if db.in_transaction:
        raise ValueError('uncommitted')
    accepted = now()
    identity,worker,task,g,attempt,ref,op,d,a,slot,charged = row
    if arm=='indexed':
        receipt = Receipt(identity,Claim(Scope(Key(worker,task,g,attempt),ref,op,d,a),slot),charged)
        answer = lookup.take(receipt)
    elif arm=='inline':
        answer = project(context,other,row)
    else:
        answer = None
    delivered = now()
    target, = db.execute('select object from aliases where token=?',(ref,)).fetchone()
    before = now()
    # Same resource, same statement and same value for both recipients and all channels.
    payload, = db.execute('select payload from resources where k=?', (target,)).fetchone()
    db.execute('insert into reads values(?,?,?)', (serial, target, payload))
    if op == 1:  # index a public description by object number
        result = target
    elif op == 2:  # evaluate an eligibility request on synthetic numbers only
        result, = db.execute('select ?>=minimum from available where k=?',
                             (payload, target)).fetchone()
    elif op == 3:  # record an edge between source and referenced object
        result = target*1000 + payload
    elif op == 4:  # transfer a row to the receiving area
        db.execute('insert into areas values(?,?)', (serial,payload))
        result, = db.execute('select payload from areas where k=?', (serial,)).fetchone()
    else:
        result = payload
    db.execute('insert into actual select ticket,gen,slot,dst,acct,root from committed '
               'where ticket=?',(serial,))
    root, = db.execute('select root from actual where ticket=?',(serial,)).fetchone()
    sinks[root_order.index(root)].execute(
        f'insert into {TABLES[op-1]} values(?,?)', (serial,result))
    end = now()
    window = (start,accepted,accepted,before,end,0)
    return (origin,window,delivered,row,answer)


def collect(n):
    db, sinks = workspace(), (receiver(),receiver())
    setup(db)
    db.execute('create table committed(ticket primary key, run_id unique, gen, slot, '
               'dst, acct, reference, op, root)')
    jobs = list(product(range(100,100+n),range(1,6),CASES,(0,1)))
    rng = Random(399)
    rng.shuffle(jobs)
    ids = iter(rng.sample(range(1000,10**9),len(jobs)*len(ARMS)))
    rows = []
    serial = 0
    try:
        for seed, op, case, side in jobs:
            data = schedule(db,seed,op,case,True,side)
            parts, effects = {}, []
            for arm in rng.sample(ARMS,len(ARMS)):
                serial += 1
                parts[arm] = execute(db,sinks,data,serial,next(ids),arm)
                effects.append(outcome(db,sinks,serial))
            rows.append((case,Snapshot(*data[0][-1]),parts,effects))
    finally:
        for conn in (db,*sinks):
            conn.close()
    return rows


def faults(s,row):
    rec, owner, roles = s
    inverted = s._replace(roots=tuple((k,not r) for k,r in roles))
    other = rec.scope._replace(account=10**9)
    altered = s._replace(allowed=tuple(other if k==rec.scope else k for k in owner))
    # Introduce one change even when originally outside.
    if rec.scope not in owner:
        altered = s._replace(allowed=(rec.scope,)+owner[1:])
    lost = s._replace(reservation=rec._replace(roots=tuple(k for k in rec.roots if k!=row[-1])))
    original = Context(row[0],s)
    yield 'missing_root',project(original,lost,row)
    yield 'single_change',project(original,inverted,row)
    yield 'shared_change',project(Context(row[0],inverted),inverted,row)
    yield 'single_scope',project(original,altered,row)
    yield 'shared_scope',project(Context(row[0],altered),altered,row)
    yield 'no_roles',project(original,s._replace(roots=None),row)
    yield 'other_job',project(original,s,(10**9,)+row[1:])


def score(rows,n):
    require(len(rows)==n*5*4*2, 'count')
    by, delay = defaultdict(Counter),defaultdict(list)
    identities=set()
    for case, snapshot, parts, effects in rows:
        rec, owners, ledger = snapshot
        require(len(set(effects))==1, 'outcomes')
        g, slot, dst, acct, root, ok, side, op, value = effects[0]
        require(op==rec.scope.operation and (g,slot,dst,acct)==(
            rec.scope.key.generation,rec.slot,rec.scope.destination,rec.scope.account),
            'wrong scope')
        phase = op if side else 0
        truth = 1 << phase
        audit = parts['audit']
        paired = {}
        for arm in ARMS:
            origin,window,delivered,row,answer = parts[arm]
            start,accepted,emitted,before,end,_ = window
            require(origin<=start<=accepted<=delivered<=before<=end,'time')
            require(row[-1]==root and row[1:]==audit[3][1:] and row[0] not in identities,'key')
            identities.add(row[0])
            for key, ticks in [('prepare',start-origin),('lookup',delivered-accepted),
                               ('start_to_read',before-start),('accept_to_read',before-accepted),
                               ('total',before-origin)]:
                delay[arm+'/'+key].append(ticks)
            if arm=='audit':
                continue
            eligible = on_time(accepted,window,audit[1]) and accepted-origin<audit[1][3]-audit[0]
            hot = on_time(delivered,window,audit[1])
            full = hot and delivered-origin < audit[1][3]-audit[0]
            group = counts(answer,ok,truth,full)
            group.update(eligible=int(eligible),own=int(delivered<before),hot=int(hot),
                         full=int(full), correct_scope=int(full and
                         answer.scope==(INSIDE if ok else OUTSIDE)))
            for key in ('all',case,'q'+str(phase)):
                by[arm+'/'+key].update(group)
            paired[arm]=int(group['exclusive_timely'])
        by['changes'].update(n=1,gained=int(paired['inline']>paired['indexed']),
                             lost=int(paired['inline']<paired['indexed']))
        for key, ans in faults(snapshot,parts['inline'][3]):
            by['check/'+key].update(counts(ans,ok,truth))
    stats={k:dict(n=len(v),median=statistics.median(v),
                  p95=sorted(v)[(95*len(v)+99)//100-1]) for k,v in delay.items()}
    return dict(groups=dict(by),timing_ns=stats,identities=len(identities))


def main():
    if sys.argv[1:] == ['--smoke']:
        rows = collect(1)
        require(score(rows,1)['identities']==120, 'smoke')
        return
    require(not sys.argv[1:] and sys.version_info[:2]==(3,12), 'command')
    seal_file = HERE/'seal399.json'
    target = HERE/'results399.json'
    require(not seal_file.exists() and not target.exists(), 'existing results')
    code = subprocess.check_output(['git','rev-parse','HEAD'],cwd=HERE,text=True).strip()
    rows = collect(36)
    seal = dict(program=code, triples=len(rows), observations=digest(rows),
                forecasts=digest([row[2] for row in rows]),
                effects=digest([row[3] for row in rows]), inputs=digest([row[:2] for row in rows]))
    print(json.dumps(seal),flush=True)
    for _ in range(1800):
        if seal_file.exists():
            prior=subprocess.run(['git','show','HEAD:./seal399.json'],cwd=HERE,capture_output=True)
            if prior.returncode==0 and json.loads(prior.stdout)==seal:
                break
        time.sleep(1)
    else:
        raise TimeoutError('no matching seal')
    require(digest(rows)==seal['observations'], 'changed')
    result=score(rows,36)
    require(digest(rows)==seal['observations'], 'mutated')
    with target.open('x',encoding='utf8',newline='\n') as f:
        json.dump(dict(seal=seal,**result),f,sort_keys=True,indent=1)
        f.write('\n')
    print('scored', len(rows),flush=True)


if __name__ == '__main__':
    main()
