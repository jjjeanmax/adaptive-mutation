"""Paired SQLite trial with an independent destination ledger. No live accounts, network, files or defense actions."""
from collections import Counter, defaultdict
from hashlib import sha256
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
from phase_accepted_use import (Claim, Key, Scope, prepare,
                                INSIDE, OUTSIDE, UNKNOWN, ALL)

from capture398 import setup, schedule, outcome, on_time, counts
from phase_intake_index import Intake, Manifest, Receipt

ARMS = ('control', 'local')
CASES = ('same', 'other_account', 'replacement', 'return')
DEPTHS = (0, 1, 8)



def execute(db, sinks, data, serial, run_id, local):
    snapshots, selected, root_order = data
    rec, owners, ledger = snapshots[-1]
    # The number of rows is attested separately from snapshot delivery.
    sizes = db.execute("""
        select (select count(*) from terms where gen=(select max(gen) from reserved)),
               (select count(*) from choices)
    """).fetchone()
    manifest = Manifest(run_id,Claim(rec.scope,rec.slot),*sizes,len(root_order))
    origin = now()
    lookup = Intake(manifest, rec, owners, ledger) if local else None
    start = now()
    # Reserve the actual billable order at admission, even in the control arm.
    db.execute("""insert into committed
                  select ?,?,gen,r.slot,dst,acct,reference,op,root
                  from reserved r join choices c using(slot)
                  where gen=(select max(gen) from reserved) and root=?""",
               (serial,run_id,selected))
    accepted = now()
    identity,g,slot,d,a,ref,op,charged = db.execute(
        'select * from committed where ticket=?',(serial,)).fetchone()[1:]
    receipt = Receipt(identity,Claim(Scope(Key(7,1,g,1),ref,op,d,a),slot),charged)
    emitted = now()
    answer = lookup.take(receipt) if local else None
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
    window = (start,accepted,emitted,before,end,0)
    return (manifest, receipt, origin, window, delivered, answer)


def collect(n):
    db, sinks = workspace(), (receiver(),receiver())
    setup(db)
    db.execute('create table committed(ticket primary key, run_id unique, gen, slot, '
               'dst, acct, reference, op, root)')
    jobs = list(product(range(n),range(1,6),CASES,(0,1)))
    rng = Random(39802)
    rng.shuffle(jobs)
    ids = iter(rng.sample(range(1000,10**9),len(jobs)*2))
    serial = 0
    rows = []
    try:
        for seed, op, case, side in jobs:
            # Always two possible roots before acceptance.
            data = schedule(db,seed,op,case,True,side)
            parts, effects = {}, []
            for arm in rng.sample(ARMS,2):
                serial += 1
                parts[arm] = execute(db,sinks,data,serial,next(ids),arm=='local')
                effects.append(outcome(db,sinks,serial))
            rows.append((case,data[0][-1],parts,effects))
    finally:
        for conn in (db,*sinks):
            conn.close()
    return rows


def replay(manifest, receipt, rec, owners, ledger):
    # Drop one *alternative* and leave the other. Compare with the old observer
    # without access to the manifest. No delivery credit for these replays.
    remaining = tuple(k for k in rec.roots if k != receipt.charged)
    partial = rec._replace(roots=remaining)
    flags = tuple((k,not role) for k,role in ledger)
    shortened = tuple(s for s in owners if s != rec.scope)
    for name,r,a,l in [('complete',rec,owners,ledger),('lost_alternative',partial,owners,ledger),
                       ('lost_account',rec,shortened,ledger),('no_ledger',rec,owners,None),
                       ('false_ledger',rec,owners,flags)]:
        yield 'old_'+name, prepare(r,a,l)[1]
        yield name, Intake(manifest,r,a,l).take(receipt)
    yield 'missing_charge',Intake(manifest,rec,owners,ledger).take(receipt._replace(charged=None))
    yield 'other_job',Intake(manifest,rec,owners,ledger).take(
        receipt._replace(execution=receipt.execution+10**9))


def score(rows, n):
    require(len(rows)==n*5*4*2, 'count')
    by, delay = defaultdict(Counter),defaultdict(list)
    identities = set()
    for case, snapshot, parts, effects in rows:
        rec, owners, ledger = snapshot
        require(effects[0]==effects[1], 'mismatched outcomes')
        g, slot, dst, acct, root, ok, side, op, value = effects[0]
        require(op==rec.scope.operation and (g,slot,dst,acct)==(
            rec.scope.key.generation,rec.slot,rec.scope.destination,rec.scope.account),
            'wrong scope')
        phase = op if side else 0
        truth = 1 << phase
        for arm in ARMS:
            m, receipt, origin, window, delivered, answer = parts[arm]
            start, accepted, emitted, before, end, _ = window
            require(origin<=start<=accepted<=emitted<=delivered<=before<=end,'time')
            require(root==receipt.charged and m.claim==receipt.claim and m.execution==receipt.execution
                    and receipt.execution not in identities,'wrong job')
            identities.add(receipt.execution)
            for key, ticks in [('prepare',start-origin),('lookup',delivered-emitted),
                               ('verdict',delivered-accepted),('start_to_read',before-start),
                               ('accept_to_read',before-accepted),('total',before-origin)]:
                delay[arm+'/'+key].append(ticks)
        # Last arm is local. One comparator without and one with index preparation.
        control = parts['control']
        audit = control[3]
        timely = on_time(delivered,window,audit)
        full = timely and delivered-origin < audit[3]-control[2]
        group = counts(answer,ok,truth,timely)
        group.update(eligible=int(on_time(emitted,window,audit)), own=int(delivered<before),
                     timely=int(timely),full=int(full),
                     correct_full=int(full and answer.by_reservation==truth))
        for key in ('all',case,'q'+str(phase)):
            by[key].update(group)
        for key, ans in replay(m,receipt,*snapshot):
            by['check/'+key].update(counts(ans,ok,truth))
        # Verify the column-wise comparator from 398, independently of constants.
        flat = dst in {a.destination for a in owners} and acct in {a.account for a in owners}
        by['flat'].update(n=1, accepts=int(flat), mistakes=int(flat!=bool(ok)))
    stats = {k:dict(n=len(v),median=statistics.median(v),
                    p95=sorted(v)[(95*len(v)+99)//100-1]) for k,v in delay.items()}
    return dict(groups=dict(by), timing_ns=stats, identities=len(identities))


def main():
    if sys.argv[1:] == ['--smoke']:
        rows = collect(1)
        require(score(rows,1)['identities']==80, 'smoke')
        return
    require(not sys.argv[1:] and sys.version_info[:2]==(3,12), 'command')
    seal_file = HERE/'seal398b.json'
    target = HERE/'results398b.json'
    require(not seal_file.exists() and not target.exists(), 'existing results')
    code = subprocess.check_output(['git','rev-parse','HEAD'],cwd=HERE,text=True).strip()
    rows = collect(36)
    seal = dict(program=code, pairs=len(rows), observations=digest(rows),
                forecasts=digest([row[2] for row in rows]),
                effects=digest([row[3] for row in rows]), inputs=digest([row[:2] for row in rows]))
    print(json.dumps(seal),flush=True)
    for _ in range(1800):
        if seal_file.exists():
            prior=subprocess.run(['git','show','HEAD:./seal398b.json'],cwd=HERE,capture_output=True)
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
