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
from phase_accepted_use import (INSIDE, OUTSIDE)

from capture398 import setup, schedule, outcome, on_time, counts
from phase_intake_return import Snapshot, Context, project
from phase_intake_pinned import Pinned
from capture399 import CASES, faults
ARMS = ('audit', 'inline', 'reuse')
LENGTHS = (1, 4, 16, 64)


def execute(db,sinks,data,serial,run_id,arm,primary,other,cache):
    snapshots, selected, root_order = data
    context = Context(run_id,primary)
    origin = now()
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
    if arm=='reuse':
        answer = cache.consume(run_id,primary,other,row)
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
    blocks = list(product(range(n),range(1,6),CASES,(0,1),LENGTHS))
    rng = Random(39902)
    rng.shuffle(blocks)
    ids = iter(rng.sample(range(1000,10**9),sum(x[-1] for x in blocks)*len(ARMS)))
    rows = []
    serial = 0
    cache = Pinned()
    try:
        for i,(seed,op,case,first,length) in enumerate(blocks):
            data = schedule(db,2000+i,op,case,True,first)
            primary = Snapshot(*data[0][-1])
            other = deepcopy(primary)
            for position in range(length):
                side = first if position==0 else rng.randrange(2)
                use = (data[0],data[2][side],data[2])
                parts, effects = {}, []
                for arm in rng.sample(ARMS,len(ARMS)):
                    serial += 1
                    parts[arm] = execute(db,sinks,use,serial,next(ids),arm,primary,other,cache)
                    effects.append(outcome(db,sinks,serial))
                rows.append(((case,length,position),primary,parts,effects))
    finally:
        for conn in (db,*sinks):
            conn.close()
    return rows


def score(rows,n):
    require(len(rows)==n*5*4*2*sum(LENGTHS), 'count')
    by, delay = defaultdict(Counter),defaultdict(list)
    identities=set()
    for (case,length,position),snapshot,parts,effects in rows:
        require(parts['inline'][4]==parts['reuse'][4], 'semantics')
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
            for key in ('all',case,'q'+str(phase),str(length),
                        'later' if position else 'first',str(length)+'/q'+str(phase),
                        'after' if position and root!=last_root else 'repeat' if position else 'new'):
                by[arm+'/'+key].update(group)
            paired[arm]=int(group['exclusive_timely'])
        last_root=root
        by['changes'].update(n=1,gained=int(paired['reuse']>paired['inline']),
                             lost=int(paired['reuse']<paired['inline']))
        if position==0:
            clock = parts['reuse'][3]
            for key, ans in faults(snapshot,clock):
                by['check/'+key].update(counts(ans,ok,truth))
    stats={k:dict(n=len(v),median=statistics.median(v),
                  p95=sorted(v)[(95*len(v)+99)//100-1]) for k,v in delay.items()}
    return dict(groups=dict(by),timing_ns=stats,identities=len(identities))


def main():
    if sys.argv[1:] == ['--smoke']:
        rows = collect(1)
        require(score(rows,1)['identities']==10200, 'smoke')
        return
    require(not sys.argv[1:] and sys.version_info[:2]==(3,12), 'command')
    seal_file = HERE/'seal399b.json'
    target = HERE/'results399b.json'
    require(not seal_file.exists() and not target.exists(), 'existing results')
    code = subprocess.check_output(['git','rev-parse','HEAD'],cwd=HERE,text=True).strip()
    rows = collect(3)
    seal = dict(program=code, triples=len(rows), observations=digest(rows),
                forecasts=digest([row[2] for row in rows]),
                effects=digest([row[3] for row in rows]), inputs=digest([row[:2] for row in rows]))
    print(json.dumps(seal),flush=True)
    for _ in range(1800):
        if seal_file.exists():
            prior=subprocess.run(['git','show','HEAD:./seal399b.json'],cwd=HERE,capture_output=True)
            if prior.returncode==0 and json.loads(prior.stdout)==seal:
                break
        time.sleep(1)
    else:
        raise TimeoutError('no matching seal')
    require(digest(rows)==seal['observations'], 'changed')
    result=score(rows,3)
    require(digest(rows)==seal['observations'], 'mutated')
    with target.open('x',encoding='utf8',newline='\n') as f:
        json.dump(dict(seal=seal,**result),f,sort_keys=True,indent=1)
        f.write('\n')
    print('scored', len(rows),flush=True)


if __name__ == '__main__':
    main()
