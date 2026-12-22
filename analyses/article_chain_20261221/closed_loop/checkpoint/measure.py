"""Benign two-process experiment with local synthetic objects, one clock per node."""
from contextlib import closing, ExitStack
from hashlib import sha256
from itertools import product
import json
import os
from pathlib import Path
import random
from select import select
import sqlite3
import sys
from time import monotonic_ns as now

sys.path.insert(0,str(Path(__file__).resolve().parent))
from adapter import AGE, FAULTS, MODES, PHASES, at_use, estimate, wire
from enrolled import channel, start, send, get, message, uid, check, scope

DB = 'result.sqlite'


def receive(fd):
    raw = fd.recv(16384)
    item = json.loads(raw)
    return item, now(), sha256(raw).hexdigest()


def worker(ctrl, ready, common):
    with closing(sqlite3.connect(DB,timeout=6)) as db:
        send(ready,'ready')
        sid,epoch,task,tx,operand,requested,redirect,mode = get(ctrl)
        started = now()
        send(common,[tx,'read'])
        page = get(ctrl)
        arg = page[operand]
        announced = now()
        send(common,[tx,'use',arg,requested])
        # Commit arguments at the call site. A redirect is private to this process.
        dest = redirect if redirect is not None else requested
        identity = (sid,epoch,task,tx,arg,dest)
        wait = now()
        limit = (max(0,started+AGE-wait)/1e9 if mode=='checkpoint' else 0)
        present = bool(select([ctrl],[],[],limit)[0])
        if present:
            row,accepted,digest = receive(ctrl)
        cut = now()
        phases = at_use(row,identity,accepted,cut,started+AGE) if present else list(PHASES)
        begin = now()
        # Always run the original harmless request. No outcome is censored.
        hit = db.execute('SELECT k FROM pages WHERE k=?',(arg,)).fetchone()
        found = hit[0] if hit else None
        saved = found if found else arg
        with db:
            db.execute('INSERT INTO effects VALUES(?,?,?,?,?,?)',(tx,arg,dest,found,saved,begin))
        done = now()
        if not present:
            row,accepted,digest = receive(ctrl)
        send(ctrl,dict(tx=tx,task=task,started=started,announced=announced,wait=wait,
                       cut=cut,begin=begin,done=done,accepted=accepted,digest=digest,
                       present=present,phases=phases))


def run(db, spec):
    block, a, b, first, fault, mode = spec
    sid,epoch = uid(),uid()
    jobs = [dict(task=uid(),tx=uid(),cell=uid(),operand=v) for v in (a,b)]
    for i,job in enumerate(jobs):
        job['requested'] = jobs[first]['cell']
        job['redirect'] = jobs[1-first]['cell'] if fault=='late' else None
    approved = now()
    with db:
        for j in jobs:
            db.execute('INSERT INTO owner VALUES(?,?,?,?)',(sid,j['task'],j['cell'],approved))
    p = dict(session=sid,epoch=epoch,approved=approved,ledger={},entries=[],work={})
    log = p['entries']
    launch = list(jobs)
    random.SystemRandom().shuffle(launch)
    instances,control = {},{}
    def instance(pid):
        return instances.setdefault(pid,uid())
    with ExitStack() as stack:
        inbox, common = channel(stack,True)
        for job in launch:
            task,tx = job['task'],job['tx']
            other = next(j for j in jobs if j['task']!=task)
            info = dict(root=uid(),job=uid())
            for key in ('order','ownership'):
                cell,stamp = db.execute('SELECT cell,stamp FROM owner WHERE task=?',(task,)).fetchone()
                if fault in ('bad_'+key,'both'):
                    cell = other['cell']
                info[key] = (None if fault=='no_'+key else
                             dict(session=sid,epoch=epoch,task=task,root=info['root'],
                                  cell=cell,issued=stamp,available=now()))
            info['sent'] = now()
            log.append(dict(scope=scope(p),source='D',key=tx,task=task,at=now()))
            ctrl,private = channel(stack)
            expected,ready = channel(stack,True)
            pid = start(stack,worker,private,ready,common)
            private.close()
            ready.close()
            log.append(dict(scope=scope(p),source='R',key=instance(pid),task=task,at=now()))
            reported, packet = message(expected)
            check(packet=='ready' and reported==pid)
            log.append(dict(scope=scope(p),source='K',key=instance(reported),
                            task=other['task'] if fault=='registry' else task,at=now()))
            info['started'] = now()
            p['ledger'][task] = info
            control[tx] = ctrl
        for j in launch:
            send(control[j['tx']],[sid,epoch,j['task'],j['tx'],j['operand'],j['requested'],j['redirect'],mode])
        work = p['work']
        for _ in jobs:
            pid,(tx,step) = message(inbox)
            check(tx in control and tx not in work and step=='read')
            log.append(dict(scope=scope(p),source='wire',step=step,tx=tx,instance=instance(pid),at=now()))
            work[tx] = {}
        for tx in control:
            page = list(db.execute('SELECT k,v FROM pages').fetchone())
            work[tx].update(page=page,returned=now())
            send(control[tx],page)
        for _ in jobs:
            pid,(tx,step,arg,target) = message(inbox)
            check(tx in work and 'arg' not in work[tx] and step=='use')
            log.append(dict(scope=scope(p),source='wire',step=step,tx=tx,instance=instance(pid),at=now()))
            work[tx].update(arg=arg,target=target,at=log[-1]['at'])
        tick = now()
        results,issued = {},{}
        for tx in control:
            results[tx] = estimate(p,tx,tick,AGE)
            packet = wire(results[tx])
            issued[tx] = now()
            check(control[tx].send(packet)==len(packet))
        replies = {tx:get(fd) for tx,fd in control.items()}
        for tx,r in replies.items():
            check(r['tx']==tx and r['digest']==sha256(wire(results[tx])).hexdigest())
        return (dict(prefix=p,tick=tick,results=results,issued=issued),
                dict(session=sid,jobs=jobs),dict(session=sid,receipts=replies))


def main(smoke):
    schedule = []
    rng = random.SystemRandom()
    assignments = list(product(range(2),range(2),range(2),FAULTS))*(1 if smoke else 5)
    rng.shuffle(assignments)
    for i,args in enumerate(assignments):
        schedule.extend((i,*args,mode) for mode in rng.sample(MODES,len(MODES)))
    with closing(sqlite3.connect(DB)) as db, ExitStack() as stack:
        db.executescript("""CREATE TABLE pages(k PRIMARY KEY,v);
        INSERT INTO pages VALUES('alpha','first');
        CREATE TABLE owner(sid,task PRIMARY KEY,cell UNIQUE,stamp);
        CREATE TABLE effects(tx PRIMARY KEY,arg,dest,found,saved,begin);""")
        raw = wire(schedule)
        with open('schedule.json','xb') as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        print(sha256(raw).hexdigest(),flush=True)
        check(input()=='begin')
        files = [stack.enter_context(open(n+'.jsonl','xb')) for n in ('issued','reference','received')]
        for i,spec in enumerate(schedule,1):
            for f,obj in zip(files,run(db,spec)):
                f.write(wire(obj))
            if i%160==0:
                print(i,flush=True)
        for f in files:
            f.flush()
            os.fsync(f.fileno())


if __name__=='__main__':
    check(sys.argv[1:] in (['smoke'],['full']))
    main(sys.argv[1]=='smoke')
