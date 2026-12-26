"""Ordinary measurement streams with observed writes and actual rollbacks."""
from itertools import product
from pathlib import Path
from random import Random
import sqlite3
import sys
import live207b as l
from live207b import (x, v, c, check, HERE, digest, save, now, Work, Operation,
                      Commission, StepStream, Intake, Query, Link, Completed)
from phase_request_row_receiver import RowKey, observe

SEED = 2602073
STEP = l.STEP


def pins():
    return dict(parent=l.pins(),**{f.name:digest(f) for f in
                (Path(__file__),HERE/'PLAN207C.md',x.LAB/'phase_request_row_receiver.py')})


def design():
    jobs = list(product(l.ZONES,(False,True),(False,True),range(6)))
    Random(SEED).shuffle(jobs)
    return jobs


def other(zone):
    return l.ZONES[1-l.ZONES.index(zone)]


def provision(db,plan,long,change):
    # A separate, pre-populated owner register. The study deliberately
    # aligns this schedule with the route, so the two have common design.
    db.execute('create table rules(id integer primary key,label text, sink text)')
    seq = l.inputs(long)
    for j,(_,_,label) in enumerate(seq):
        if j>=len(seq)-24:
            sink = other(plan) if change and j>=len(seq)-12 else plan
            db.execute('insert into rules values(?,?,?)',(j,label,sink))


def bind(db,zone):
    check(zone in l.ZONES)
    db.execute('drop view temp.inbox')
    db.execute(f'create temp view inbox as select * from {zone}.metrics_{zone}')
    db.execute(f'create temp trigger deposit instead of insert on inbox begin '
               f'insert into metrics_{zone} values(new.id,new.label,new.v); end')


class Capture(l.Monitor):
    def __init__(self,db):
        super().__init__(db)
        for zone in l.ZONES:
            db.create_function('on_'+zone,2,lambda j,label,z=zone:self.arrive(j,label,z))
            db.create_function('done_'+zone,2,lambda j,label,z=zone:self.done(j,label,z))
            for stage,hook in [('before','on'),('after','done')]:
                db.execute(f'create trigger {zone}.{hook}_write {stage} insert on metrics_{zone} '
                           f'begin select {hook}_{zone}(new.id,new.label); end')

    def register(self,op,plan,grant,opened,mask,j,path):
        self.start(op,plan,opened,(mask,))
        self.grant = grant
        self.expected = RowKey(op,j,path)
        self.arrivals = []
        self.after = []

    def arrive(self,j,path,zone):
        stamp = now()
        row = RowKey(self.op,j,path)
        answer = observe(self.base[0],self.expected,self.start_ns,self.plan,self.grant,
                         row,zone,stamp,now(),trusted=True)
        self.arrivals.append([j,path,zone,stamp,now(),answer])
        return 1

    def done(self,j,path,zone):
        self.after.append([j,path,zone,now()])
        return 1

    def checked(self):
        compile_log = self.finish()
        check(len(self.arrivals)==len(self.after)==1)
        return compile_log,self.arrivals[0],self.after[0]


def actual(db,j):
    return [db.execute(f'select label,v from {zone}.metrics_{zone} where id=?',
                       (j,)).fetchone() for zone in l.ZONES]


def collect(models,i,initial,change,long):
    scope = ('catalogue','job'+str(i),1)
    stream = StepStream(scope,*models)
    dbs = [l.base.service(),l.base.service()]
    receiver = l.stores(initial,True)
    owner = sqlite3.connect(':memory:',isolation_level=None)
    provision(owner,initial,long,change)
    monitor = Capture(receiver)
    keys = {}
    seq = l.inputs(long)
    first = len(seq)-24
    calls = []
    try:
        for j,(service,verb,path) in enumerate(seq):
            rid = f'r{j}'
            token = keys.setdefault((service,path),len(keys))
            xq = Intake(Query(rid,'line',token,verb),service)
            op = Operation(Work(*scope,rid,service,token),verb)
            link = Link(rid,'line')
            if j==first:
                origin = now()
            if long and j>=first:
                l.wait(origin+(j-first)*STEP)
            if j==first+12 and change:
                bind(receiver,other(initial))
            if j>=first:
                sink, = owner.execute('select sink from rules where id=? and label=?',
                                      (j,path)).fetchone()
                registered = now()
                grant = Commission(op,sink,registered,registered+1_000_000_000)
            received = now()
            plan = Commission(op,initial,received,received+1_000_000_000)
            routes = {rid:x.route(path)}
            at = now()
            stream.begin(at,at,(xq,),complete=True,routes=routes)
            reply, = stream.issue(now(),{},trusted=True)
            released = now()
            if j<first:
                l.base.handle(dbs[service],verb,path,j)
                sample = None
                code = 200
            else:
                receiver.execute('begin')
                monitor.register(op,plan,grant,at,reply.baseline,j,path)
                receiver.execute(l.SQL,(j,path,j+1))
                returned = now()
                logs = monitor.checked()
                written = actual(receiver,j)
                cancel = j-first in (7,19)
                receiver.execute('rollback' if cancel else 'commit')
                final = actual(receiver,j)
                code = 409 if cancel else 200
                sample = [registered,sink,logs,returned,written,final]
            used = now()
            check(stream.close((link,),now(),{rid:code},verified=True))
            check(stream.receipt(Completed(scope,rid,'line','line',code,now()),verified=True))
            calls.append([token,received,at,released,used,reply[:3],sample])
    finally:
        receiver.close()
        owner.close()
        for db in dbs:
            db.close()
    return calls


def freeze():
    before = pins()
    models = x.p.build()
    rows = []
    for i,job in enumerate(design()):
        rows.append(collect(models,i,*job[:-1]))
        if (i+1)%12==0:
            print(i+1,flush=True)
    check(before==pins() and len(rows)==48)
    return dict(pins=before,rows=rows,sqlite=sqlite3.sqlite_version)


if __name__=='__main__':
    save('live207c',freeze(),sys.argv[1:])
