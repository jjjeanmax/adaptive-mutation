"""One long-lived service, serializable changes in two slots, local data only."""
from contextlib import closing, ExitStack
from copy import deepcopy
import json
from pathlib import Path
import random
import sqlite3
import sys
from time import perf_counter_ns as now
from uuid import uuid4

sys.path.insert(0,str(Path(__file__).resolve().parent))
from common45 import AGE, check, grid, digest, pool, wire


def uid():
    return uuid4().hex[:18]


def record(pair, key, kind, when):
    return [dict(key=key,target=t,channel=kind+str(i),seen=when) for i,t in enumerate(pair)]


def work(db, j, page, tx):
    k, v = page
    origin,field = [None, ('outside','items'),('inside','access'),
                    ('inside','content'),('peer','channel'),('inside','content')][j]
    channel = tx if j==4 else None
    if j==1:
        result = [r[0] for r in db.execute('SELECT k FROM source')]
    elif j==2:
        result = [db.execute('SELECT 1 FROM source WHERE k=?',(k,)).fetchone() is not None]
    elif j==3:
        result = ['match',db.execute('SELECT k FROM source WHERE k=?',(k,)).fetchone()[0]]
    elif j==4:
        result = list(db.execute('INSERT INTO zones VALUES(?,?,?) RETURNING *',
                                 (origin,tx,'store')).fetchone())
    else:
        result = ['copy',db.execute('INSERT INTO saved VALUES(?,?) RETURNING value',
                                    (tx,v)).fetchone()[0]]
    return dict(source=origin,field=field,page=page,arg=v if j==5 else k,product=result,channel=channel)


def predict(obs, begin):
    # No access to the plan, order database, actual result or future slot state.
    tick = now()
    active = pool.estimate(obs,begin,tick,AGE,exercise=True)
    public = pool.estimate(obs,begin,tick,AGE)
    return pool.seal(obs['key'],active,begin,now(),AGE), public


def observer():
    # Separate process. No study plan, trial label or access via an open
    # descriptor to the service's reference journals.
    emit(sys.stdout.buffer,'ready')
    for line in sys.stdin.buffer:
        body = json.loads(line)
        emit(sys.stdout.buffer,predict(body['obs'],body['begin']))


def emit(handle, value):
    handle.write(wire(value))
    handle.flush()


def trial(index, spec, owner, db, epoch, files, evaluator):
    start = now()
    session = uid()
    page = [uid(),uid()]
    schedule = spec['jobs']
    items = [dict(key=[session,epoch,uid(),uid(),1,job['slot'],job['generation']],
                  cells=job['cells'],ordered=job['ordered']) for job in schedule]
    with owner:
        for i,r in enumerate(items):
            owner.execute('INSERT INTO orders VALUES (?,?,?,?)',
                          (r['key'][3],r['ordered'],now(),index))
    with db:
        db.execute('DELETE FROM source')
        db.execute('INSERT INTO source VALUES(?,?)',page)
        for r in items:
            key = r['key']
            db.execute('INSERT INTO slots VALUES(?,?) ON CONFLICT(slot) DO UPDATE SET current=excluded.current',
                       (key[5],wire(key)))
            db.execute("INSERT INTO history VALUES(NULL,?,?,?,?)",(key[5],wire(key),'begin',now()))
    # Both jobs are pending concurrently in the same service.
    for i,r in enumerate(items):
        key = r['key']
        tx = key[3]
        ordered = r['ordered']
        actual = r['cells'][r['cells'].index(ordered)^spec['mismatch'][i]]
        with db:
            op = work(db,spec['j'],page,tx)
            observed = now()
            dest = db.execute('INSERT INTO cells VALUES(?,?,?,?) RETURNING dest',
                              (tx,actual,wire(op['product']),now())).fetchone()[0]
        used = db.execute('SELECT dest FROM cells WHERE tx=?',(tx,)).fetchone()[0]
        grant = owner.execute('SELECT dest FROM orders WHERE tx=?',(tx,)).fetchone()[0]
        r['obs'] = dict(key=key,work=op,seen=observed,order=record([ordered,grant],key,'order',now()),
                        use=record([dest,used],key,'use',now()))
    for i,r in enumerate(items):
        signals = deepcopy(r['obs'])
        fault = spec['fault']
        if fault=='no_order':
            signals['order'] = []
        if fault=='other_order':
            signals['order'] = items[1-i]['obs']['order']
        if fault=='one_order':
            signals['order'][0] = None
        if fault in ('one_use','both_use','both_order'):
            kind = 'order' if fault=='both_order' else 'use'
            for event in signals[kind][:1 if fault=='one_use' else 2]:
                event['target'] = r['cells'][1-r['cells'].index(event['target'])]
        emit(evaluator.stdin,dict(obs=signals,begin=start))
        packet, public = json.loads(evaluator.stdout.readline())
        r['received'] = now()
        r['pin'] = pool.decision_digest(packet)
        r['packet'] = wire(packet)
        emit(files[0],dict(index=index,obs=signals,packet=packet,public=public))
    # Occupied slots and a live service can outlast the first call.
    for i,r in enumerate(items):
        if spec['reuse'][i]:
            key = r['key']
            successor = key[:3]+[uid(),key[4]+1,key[5],key[6]+1]
            with db:
                db.execute('UPDATE slots SET current=? WHERE slot=?',(wire(successor),key[5]))
                db.execute('INSERT INTO history VALUES(NULL,?,?,?,?)',
                           (key[5],wire(successor),'replace',now()))
    for r in items:
        packet = json.loads(r['packet'])
        slot = r['key'][5]
        with db:
            db.execute('BEGIN IMMEDIATE')
            binding = json.loads(db.execute('SELECT current FROM slots WHERE slot=?',(slot,)).fetchone()[0])
            rx = r['received']
            cut = now()
            answer = pool.current(packet,r['pin'],binding,rx,cut)
            end = now()
            if end>=start+AGE:
                answer = dict(reason='expired',phases=pool.ALL,automatic_defender_action_authorized=False)
            seq = db.execute('INSERT INTO history VALUES(NULL,?,?,?,?)',
                             (slot,wire(binding),'check',end)).lastrowid
            db.execute('INSERT INTO decisions VALUES(?,?,?)',(r['key'][3],seq,wire(answer)))
        committed = now()
        emit(files[1],dict(index=index,tx=r['key'][3],received=rx,cut=cut,
                           checked=end,committed=committed,seq=seq,binding=binding,answer=answer))


def main(mode):
    rng = random.SystemRandom()
    steps = grid()
    rng.shuffle(steps)
    if mode=='smoke':
        steps = steps[:16]
    epoch = uid()
    slots = [uid(),uid()]
    generation = dict.fromkeys(slots,0)
    for step in steps:
        rng.shuffle(slots)
        step['jobs'] = []
        for i,s in enumerate(slots):
            cells = [uid(),uid()]
            generation[s] += 1
            step['jobs'].append(dict(slot=s,generation=generation[s],cells=cells,ordered=rng.choice(cells)))
            generation[s] += step['reuse'][i]
    raw = wire(steps)
    with open('grid.json','xb') as f:
        f.write(raw)
    print(digest(raw),flush=True)
    check(input()=='begin')
    with ExitStack() as stack:
        import subprocess
        evaluator = stack.enter_context(subprocess.Popen(
            [sys.executable,'-I','-S','-B',str(Path(__file__).resolve()),'observer'],
            stdin=subprocess.PIPE,stdout=subprocess.PIPE))
        stack.callback(evaluator.stdin.close)
        check(json.loads(evaluator.stdout.readline())=='ready')
        owner,db = [stack.enter_context(closing(sqlite3.connect(n+'.sqlite'))) for n in ('owner','service')]
        files = [stack.enter_context(open(n+'.jsonl','xb')) for n in ('issued','applied')]
        owner.execute('CREATE TABLE orders(tx PRIMARY KEY,dest,approved,position)')
        db.executescript('''CREATE TABLE source(k PRIMARY KEY,v);
        CREATE TABLE saved(tx PRIMARY KEY,value);
        CREATE TABLE zones(src,tx PRIMARY KEY,dst);
        CREATE TABLE cells(tx PRIMARY KEY,dest UNIQUE,output,written);
        CREATE TABLE slots(slot PRIMARY KEY,current);
        CREATE TABLE history(seq INTEGER PRIMARY KEY,slot,entry,kind,stamp);
        CREATE TABLE decisions(tx PRIMARY KEY,seq UNIQUE,answer);''')
        for index,spec in enumerate(steps):
            trial(index,spec,owner,db,epoch,files,evaluator)
        evaluator.stdin.close()
        check(evaluator.wait(timeout=10)==0)
        print(len(steps),flush=True)


if __name__=='__main__':
    if sys.argv[1]=='observer':
        observer()
    else:
        main(sys.argv[1])
