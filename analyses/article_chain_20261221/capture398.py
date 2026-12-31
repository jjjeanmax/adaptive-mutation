"""Paired SQLite trial with an independent destination ledger. No live accounts, network, files or defense actions."""
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from queue import SimpleQueue
from random import Random
import statistics
import subprocess
import sys
import threading
import time
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parents[1] / 'experiments/article2-attack-state-lab-v02')]
from capture397 import workspace, receiver, TABLES, digest, require
from phase_accepted_use import (Observer, Claim, Key, Reservation, Scope,
                                INSIDE, OUTSIDE, UNKNOWN, ALL)

ARMS = ('audit', 'prepared', 'on_claim')
CASES = ('same', 'other_account', 'replacement', 'return')
DEPTHS = (0, 1, 8)


def setup(db):
    db.executescript("""
        create table terms(gen, dst, acct);
        create table reserved(gen, slot, dst, acct, reference, op);
        create table choices(slot, root);
        create table uses(ticket primary key, gen, slot, dst, acct, reference, op);
        create table actual(ticket primary key, gen, slot, dst, acct, root);
    """)


def schedule(db, seed, op, case, shared, active):
    # The opaque reference, two eligible accounts and two roots are permuted.
    rng = Random(398000 + seed*7 + op)
    ref, a, b, x, y, low, high, *slots = rng.sample(range(9000, 10**8), 10)
    db.executescript("""
        delete from reserved; delete from choices; delete from terms;
        delete from aliases;
    """)
    db.execute('insert into aliases values(1,?,25)', (ref,))
    # Origin table at the receiver. Only the completed-use accounting service
    # sees which of the still possible roots will actually charge the result.
    routes = [(a,x)]
    if case == 'other_account':
        routes = [(a,y)]
    if case in ('replacement','return'):
        routes.append((b,y))
    if case == 'return':
        routes.append((a,x))
    for gen, (dst, acct) in enumerate(routes,1):
        terms = [(a,y),(b,x)] if gen == 3 else [(a,x),(b,y)]
        db.executemany('insert into terms values(?,?,?)', [(gen,*t) for t in terms])
        db.execute('insert into reserved values(?,?,?,?,?,?)',
                   (gen, slots[gen-1], dst,acct,ref,op))
    # A missing distinction is represented with two admissible roots.
    candidates = sorted([low,high] if shared else [(low,high)[active]])
    db.executemany('insert into choices values(?,?)', [(slots[gen-1], r) for r in candidates])
    roots = tuple(sorted(((low,False),(high,True))))
    parts = []
    for g, token, d, account, alias, kind in db.execute('select * from reserved order by gen'):
        key = Key(7,1,g,1)
        owner = tuple(Scope(key,alias,kind,*row) for row in
                      db.execute('select dst,acct from terms where gen=?', (g,)))
        options = tuple(r for r, in db.execute(
            'select root from choices where slot=? order by root', (token,)))
        s = Scope(key,alias,kind,d,account)
        parts.append((Reservation(s,token,options),owner,roots))
    return tuple(parts), (low,high)[active], (low,high)


def install(snapshots):
    obs = Observer()
    for data in snapshots:
        obs.publish(*data)
    return obs


def readout(q, cached, out, errors):
    try:
        while (item := q.get()) is not None:
            serial, snapshots = item
            obs = install(snapshots) if cached else None
            ready = now() if cached else None
            order, claim = q.get()
            arrived = now()
            require(order == serial, 'queue')
            if obs is None:
                obs = install(snapshots)
            answer = obs.accept(claim)
            out[serial] = (ready, arrived, answer, now())
    except BaseException as e:
        errors.put(e)


def execute(db, sinks, data, depth, serial, q):
    snapshots, selected, root_order = data
    start = now()
    q.put((serial,snapshots))
    db.execute('insert into uses select ?,* from reserved order by gen desc limit 1',
               (serial,))
    accepted = now()
    g, token, d, a, ref, op = db.execute('select * from uses where ticket=?',
                                        (serial,)).fetchone()[1:]
    claim = Claim(Scope(Key(7,1,g,1),ref,op,d,a),token)
    emitted = now()
    q.put((serial,claim))
    target, = db.execute('select object from aliases where token=?', (ref,)).fetchone()
    completed = 0
    for _ in range(depth):
        completed += db.execute('select sum(n) from workload').fetchone()[0]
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
    # Server confirms that the billed root really had a reservation.
    db.execute('insert into actual select ticket, gen, uses.slot, dst, acct, root '
               'from uses join choices using(slot) where ticket=? and root=?',
               (serial,selected))
    root, = db.execute('select root from actual where ticket=?', (serial,)).fetchone()
    sinks[root_order.index(root)].execute(
        f'insert into {TABLES[op-1]} values(?,?)', (serial,result))
    end = now()
    return (start,accepted,emitted,before,end,completed), claim


def outcome(db, sinks, serial):
    g, token, dst, acct, root, ok = db.execute("""
        select gen,slot,dst,acct,root,exists(select 1 from terms t
              where t.gen=f.gen and t.dst=f.dst and t.acct=f.acct)
        from actual f where ticket=?
    """,(serial,)).fetchone()
    effects = [(side,*entry) for side,sink in enumerate(sinks) for entry in
               sink.execute('select * from log')]
    side, kind, value = effects[0]
    require(len(effects)==1 and value==(25,1,25193,193,193)[kind-1], 'actual write')
    for sink in sinks:
        sink.execute('delete from log')
    read, = db.execute('select k,payload from reads where ticket=?',(serial,))
    require(read==(25,193),'same read')
    return (g,token,dst,acct,root,ok,side,kind,value)


def collect(n):
    db, sinks = workspace(), (receiver(),receiver())
    setup(db)
    qs, output = {a:SimpleQueue() for a in ARMS}, {}
    errors = SimpleQueue()
    threads = [threading.Thread(target=readout,args=(qs[a],a=='prepared',output,errors))
               for a in ARMS[1:]]
    for t in threads:
        t.start()
    jobs = list(product(range(n),range(1,6),CASES,(False,True),(0,1),DEPTHS))
    rng = Random(398)
    rng.shuffle(jobs)
    serial = 0
    raw = []
    try:
        for spec in jobs:
            data = schedule(db,*spec[:-1])
            parts = {}
            for arm in rng.sample(ARMS,3):
                serial += 1
                times, claim = execute(db,sinks,data,spec[-1],serial,qs[arm])
                if arm == 'audit':
                    qs[arm].get()
                    qs[arm].get()
                parts[arm] = (serial,times,claim,outcome(db,sinks,serial))
            raw.append((spec,data[0],parts))
    finally:
        for q in qs.values():
            q.put(None)
        for t in threads:
            t.join()
        for conn in (db,*sinks):
            conn.close()
    if not errors.empty():
        raise errors.get()
    require(len(output)==2*len(jobs),'lost observation')
    return [(spec,snapshots,tuple(parts[a][2] for a in ARMS),
             {a:(parts[a][1],output.get(parts[a][0])) for a in ARMS},
             tuple(parts[a][3] for a in ARMS)) for spec,snapshots,parts in raw]


def replay(snapshots, claim):
    """Same evidence streams, loss and integrity challenges. No latency credit."""
    head, tail = snapshots[:-1], snapshots[-1]
    record, allowed, roots = tail
    wrong = tuple((k,not flag) for k,flag in roots)
    partial = tuple((k,flag) for k,flag in roots if flag is False)
    conditions = {'no_owner':head+((record,None,roots),),
                  'no_roots':head+((record,allowed,None),),
                  'partial_roots':head+((record,allowed,partial),),
                  'false_roots':head+((record,allowed,wrong),),
                  'no_final':head,
                  'late_old':snapshots+head}
    answers = {k:install(events).accept(claim) for k,events in conditions.items()}
    cancelled = install(snapshots)
    cancelled.cancel(claim.scope.key)
    answers['cancelled'] = cancelled.accept(claim)
    answers['no_acceptance'] = UNKNOWN
    if len(snapshots)==3:
        # Diagnostic of reuse keyed solely by destination and account.
        old = head[0][0]
        require(old.scope[3:]==claim.scope[3:], 'wrong return')
        answers['cache_by_name'] = install(head[:1]).accept(Claim(old.scope,old.slot))
    return answers


def mask_counts(prefix, mask, truth, in_time):
    return {prefix+'_hit': int(mask==truth),
            prefix+'_wrong': int(not (mask & truth)),
            prefix+'_open': int(mask.bit_count()>1),
            prefix+'_timely': int(mask==truth and in_time)}


def counts(evidence, ok, truth, in_time=False):
    predicted = evidence.scope
    return dict(n=1, valid=int(ok),
                relation_hit=int(predicted==(INSIDE if ok else OUTSIDE)),
                relation_unknown=int(predicted==3),
                relation_wrong=int(predicted==(OUTSIDE if ok else INSIDE)),
                **mask_counts('exclusive',evidence.by_reservation,truth,in_time),
                **mask_counts('guard',evidence.by_operation,truth,in_time),
                **mask_counts('forced',evidence.by_scope_only,truth,in_time))


def on_time(t, own, audit):
    start, accepted, _, before, end, _ = own
    return (accepted <= t < min(before, end, accepted+250_000_000)
            and t-start < audit[3]-audit[0] and t-accepted < audit[3]-audit[1])


def score(rows, n):
    by = defaultdict(Counter)
    timing = defaultdict(list)
    cases = defaultdict(set)
    totals = Counter()
    for spec, snapshots, claims, times, effects in rows:
        seed, op, case, shared, active, depth = spec
        require(len(set(claims))==1 and len(set(effects))==1, 'arms disagree')
        claim = claims[0]
        g, slot, dst, acct, root, ok, side, kind, value = effects[0]
        require((side,kind)==(active,op) and ok==int(case in ('same','replacement')),
                'journal mismatch')
        require((g,slot,dst,acct)==(claim.scope.key.generation,claim.slot,
                                     claim.scope.destination,claim.scope.account),
                'misattribution')
        require(root in snapshots[-1][0].roots, 'unreserved use')
        phase = kind if side else 0
        truth = 1 << phase
        cases[(depth,snapshots,claim)].add(phase)
        audit, _ = times['audit']
        totals.update(n=1, flat_accepts=1, flat_errors=1-ok, permitted=ok)
        for arm in ARMS:
            window, item = times[arm]
            start, accepted, emitted, before, end, done = window
            require(start<=accepted<=emitted<=before<=end and done==depth*sum(i%251 for i in range(4096)),
                    'control clock or load')
            timekey = arm+'/'+str(depth)
            timing[timekey+'/accept_to_read'].append(before-accepted)
            timing[timekey+'/start_to_read'].append(before-start)
            if arm=='audit':
                continue
            ready, arrived, answer, delivered = item
            require(emitted<=arrived<=delivered and (ready is None or start<=ready<=arrived),
                    'observer clock')
            require(answer.scope==(INSIDE if ok else OUTSIDE)
                    and not answer.automatic_defender_action_authorized,
                    'relation')
            if arm=='prepared':
                prepared_answer = answer
            else:
                require(answer==prepared_answer, 'inconsistent')
            timely = on_time(delivered,window,audit)
            upper = on_time(arrived,window,audit)
            group = counts(answer,ok,truth,timely)
            group.update(pre_accepted=int(ready is not None and ready<accepted),
                         pre_emitted=int(ready is not None and ready<emitted),
                         arrived=int(upper), timely=int(timely),
                         own=int(delivered<before), source=int(on_time(emitted,window,audit)),
                         exact_upper=int(upper and answer.by_reservation==truth))
            timing[timekey+'/notice'].append(arrived-accepted)
            timing[timekey+'/verdict'].append(delivered-accepted)
            for name in ['all',case,'shared' if shared else 'distinct','q'+str(phase),
                         str(depth),str(depth)+'/q'+str(phase),
                         str(depth)+('/shared' if shared else '/distinct')]:
                by[arm+'/'+name].update(group)
        for fault, answer in replay(snapshots,claim).items():
            by['checks/'+fault].update(counts(answer,ok,truth))
    require(len(rows)==n*5*4*2*2*3, 'size')
    twins = sum(len(p)==2 for p in cases.values())
    require(twins==len(rows)//4 and len(cases)==len(rows)-twins,'unexpected overlap')
    stats = {k:dict(n=len(v),median=statistics.median(v),
                    p95=sorted(v)[(95*len(v)+99)//100-1]) for k,v in timing.items()}
    return dict(groups=dict(by), timing_ns=stats, twins=twins,
                distinct_views=len(cases), totals=dict(totals))


def main():
    if sys.argv[1:] == ['--smoke']:
        rows = collect(1)
        require(score(rows,1)['twins']==60, 'smoke')
        return
    require(not sys.argv[1:] and sys.version_info[:2]==(3,12), 'command')
    seal_file = HERE/'seal398.json'
    target = HERE/'results398.json'
    require(not seal_file.exists() and not target.exists(), 'existing results')
    code = subprocess.check_output(['git','rev-parse','HEAD'],cwd=HERE,text=True).strip()
    rows = collect(12)
    seal = dict(program=code, triples=len(rows), observations=digest(rows),
                forecasts=digest([row[3] for row in rows]),
                effects=digest([row[4] for row in rows]), inputs=digest([row[0][:4]+row[1:3] for row in rows]))
    print(json.dumps(seal),flush=True)
    for _ in range(1800):
        if seal_file.exists():
            prior=subprocess.run(['git','show','HEAD:./seal398.json'],cwd=HERE,capture_output=True)
            if prior.returncode==0 and json.loads(prior.stdout)==seal:
                break
        time.sleep(1)
    else:
        raise TimeoutError('no matching seal')
    require(digest(rows)==seal['observations'], 'changed')
    result=score(rows,12)
    require(digest(rows)==seal['observations'], 'mutated')
    with target.open('x',encoding='utf8',newline='\n') as f:
        json.dump(dict(seal=seal,**result),f,sort_keys=True,indent=1)
        f.write('\n')
    print('scored', len(rows),flush=True)


if __name__ == '__main__':
    main()
