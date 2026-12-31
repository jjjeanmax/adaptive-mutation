"""Frozen common prefixes, paired SQLite reads, actual threaded delivery. No network."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from queue import SimpleQueue
from random import Random
import sqlite3
import subprocess
import sys
import threading
import time
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments/article2-attack-state-lab-v02'
sys.path[:0] = [str(HERE), str(LAB)]
import phase_initiative as m

ROLES = ('q0','q3','q5')
T = 250_000_000


def need(v):
    if not v:
        raise ValueError('inconsistent observation')


def digest(rows):
    return sha256(json.dumps(rows, separators=(',', ':'), sort_keys=True).encode()).hexdigest()


def create():
    db = sqlite3.connect(':memory:', isolation_level=None)
    db.executescript("""
        pragma temp_store=memory;
        create table source(id integer primary key, v integer);
        insert into source values(7, 37);
        create table tasks(id integer primary key, requested int, offered int);
        create table history(k integer primary key, party int);
        create table pending(k integer primary key,v integer);
        create table map(k integer primary key,v integer);
        create table copies(k integer primary key,v integer);
        create table applied(kind text, k integer, v integer);
        create trigger done after update on pending begin
            insert into applied values('reconcile',new.k,new.v); end;
        create trigger edge after insert on map begin
            insert into applied values('expand',new.k,new.v); end;
        create trigger stored after insert on copies begin
            insert into applied values('store',new.k,new.v); end;
        create table amounts(v integer);
    """)
    db.executemany('insert into amounts values(?)', [(i % 251,) for i in range(4096)])
    return db


def prefix(db, b, count, initiator, busy):
    # The translated trace is recorded once then replayed across roles.
    rng = Random(396000 + b*100 + count*10 + int(busy))
    shift = rng.choice((-1,1)) * rng.randrange(20000, 80001)
    hist = [-1]*count + [1]*(8-count)
    rng.shuffle(hist)
    anchors = []
    for i, first in enumerate(hist):
        # Record completed orders. Calibrations are distinct, after each order.
        db.execute('delete from history')
        for party in (first, -first):
            db.execute('insert into history(party) values(?)', (party,))
        need(db.execute('select party from history order by k limit 1').fetchone()[0]==first)
        sent = now()
        # A previous calibration uses the DB or a local mailbox in each direction.
        if rng.randrange(2):
            db.execute('select max(k) from history').fetchone()
        seen = now()
        reply = now()
        if rng.randrange(2):
            db.execute('select min(k) from history').fetchone()
        received = now()
        anchors.append(m.Exchange(sent, seen+shift, reply+shift, received))
    db.execute('delete from history')
    # Both observed times precede the accepted task. No work volume or role is sent.
    stamps = {}
    for party in (initiator,-initiator):
        stamps[party] = now()
        db.execute('insert into history(party) values(?)',(party,))
    truth = db.execute('select party from history order by k limit 1').fetchone()[0]
    need(stamps[truth] < stamps[-truth] and truth == initiator)
    view = m.Request(tuple(hist),tuple(anchors),stamps[-1],stamps[1]+shift)
    # A clock jump is an explicit negative control; it is not seen by the worker.
    jump = (-1 if b%2 else 1)*200000
    return view, jump, truth, shift


class Transport:
    def __init__(self):
        self.input, self.output, self.done = SimpleQueue(), SimpleQueue(), SimpleQueue()
        self.ready = threading.Barrier(3)
        self.workers = [threading.Thread(target=fn,daemon=True) for fn in (self.estimate,self.receive)]
        for t in self.workers:
            t.start()
        self.ready.wait(timeout=10)

    def estimate(self):
        self.ready.wait(timeout=10)
        while True:
            job = self.input.get()
            if job is None:
                self.output.put(None)
                return
            view, jump = job
            seen = now()
            estimates = m.experiments(view,jump)
            self.output.put((seen, estimates, now()))

    def receive(self):
        self.ready.wait(timeout=10)
        while True:
            packet = self.output.get()
            if packet is None:
                return
            start, result, sent = packet
            # The consumer has dequeued the complete sets, including the safe output.
            self.done.put((start, result, sent, now()))

    def close(self):
        self.input.put(None)
        for t in self.workers:
            t.join(5)
            need(not t.is_alive())


OPS = {
    'q0':'update pending set v=? where k=7',
    'q3':'insert into map(v,k) values(?,7)',
    'q5':'insert into copies(v,k) values(?,7)',
}


def execute(db, route, view, jump, busy, transport, events):
    for table in ('tasks','applied','pending','map','copies'):
        db.execute('delete from '+table)
    db.execute('insert into pending values(7,0)')
    dispatch = now()
    # Replay the same two prefix messages in original arrival order.
    db.execute('insert into tasks values(7,?,?)',events[0])
    db.execute('update tasks set requested=coalesce(requested,?),offered=coalesce(offered,?) where id=7',
               events[1])
    # The same immutable order is accepted in control and observed executions.
    item = db.execute('select requested,offered from tasks where id=7').fetchone()
    accepted = now()
    if transport is not None:
        snapshot = m.Request(view.history,view.anchors,*item)
        transport.input.put((snapshot,jump))
    checksum = db.execute('select sum(v) from amounts').fetchone()[0] if busy else 0
    before = now()
    v, processing = db.execute('select v,started() from source where id=7').fetchone()
    db.execute(route,(v,))
    end = now()
    need(item==(view.demand,view.offer))
    applied, = db.execute('select * from applied').fetchall()
    state = tuple(db.execute('select v from '+name+' where k=7').fetchone()
                  for name in ('pending','map','copies'))
    result = transport.done.get(timeout=5) if transport is not None else None
    return (dispatch,accepted,before,processing,end,checksum,applied,state,result)


def collect(n):
    rng = Random(396)
    db = create()
    db.create_function('started',0,now)
    transport = Transport()
    data = []
    try:
        # Warm SQLite's read and control paths identically, outside the measurements.
        db.execute('select v,started() from source where id=7').fetchone()
        db.execute('select sum(v) from amounts').fetchone()
        schedule = list(product(range(n),(2,4,6),(-1,1),(False, True)))
        rng.shuffle(schedule)
        for b,c,init,busy in schedule:
            view, jump, truth, shift = prefix(db,b,c,init,busy)
            roles = list(ROLES)
            rng.shuffle(roles)
            events = ((view.demand,None),(None,view.offer))
            if truth==1:
                events = events[::-1]
            pairs = []
            for role in roles:
                arms = [0,1]
                rng.shuffle(arms)
                pair = {}
                for active in arms:
                    pair[active] = execute(db,OPS[role],view,jump,busy,transport if active else None,events)
                pairs.append((role,pair[0],pair[1]))
            data.append((b,c,busy,view,jump,truth,shift,pairs))
        return data
    finally:
        transport.close()
        db.close()


def score(rows,seal):
    from score396 import assess
    from verify396 import verify
    result = assess(rows)
    doc = dict(seal=seal,**result)
    verify(doc,seal)
    return doc


def main():
    smoke = sys.argv[1:]==['--smoke']
    need(smoke or not sys.argv[1:])
    target, saved = HERE/'seal396.json',HERE/'results396.json'
    if not smoke:
        need(not target.exists() and not saved.exists())
    program = subprocess.check_output(['git','rev-parse','HEAD'],cwd=HERE,text=True).strip()
    rows = collect(1 if smoke else 12)
    seal = dict(program=program,observations=digest(rows),triples=len(rows),
                predictions=digest([[z[-1][-1] for z in r[-1]] for r in rows]),
                outcomes=digest([[z[-1][6:8] for z in r[-1]] for r in rows]))
    if smoke:
        # Structural runtime check only, no evaluation before the formal series.
        need(len(rows)==12 and all(len(r[-1])==3 for r in rows))
        print('runtime shape valid')
        return
    print(json.dumps(seal),flush=True)
    for _ in range(1800):
        if target.exists():
            prior = subprocess.run(['git','show','HEAD:./seal396.json'],cwd=HERE,capture_output=True)
            if prior.returncode == 0 and json.loads(prior.stdout)==seal:
                break
        time.sleep(1)
    else:
        raise TimeoutError('missing seal')
    need(digest(rows)==seal['observations'])
    doc = score(rows,seal)
    need(digest(rows)==seal['observations'])
    with saved.open('x',encoding='utf-8',newline='\n') as f:
        json.dump(doc,f,sort_keys=True,indent=1)
        f.write('\n')
    print('verified',len(doc['groups']))


if __name__ == '__main__':
    main()
