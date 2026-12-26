"""Local read/metric jobs. No changes to the chosen SQL, devices or networks."""
from itertools import product
from pathlib import Path
from random import Random
import sqlite3
import sys
from time import perf_counter_ns as now, sleep

import live207 as base
from live207 import x, v, c, check, HERE, digest, save, StepStream, Completed, Query, Link, Intake
from phase_request_sink import Operation, Work, Commission, Sink, estimate

SEED = 2602072
STEP = 90_000_000
SQL = 'insert into inbox values (?,?,?)'
ZONES = ('main','aux')


def pins():
    return dict(parent=base.pins(),**{f.name:digest(f) for f in
                (Path(__file__),HERE/'PLAN207B.md',x.LAB/'phase_request_sink.py',
                 x.LAB/'phase_request_once.py')})


def design():
    jobs = list(product(ZONES,ZONES,(False,True),(False,True),range(3)))
    Random(SEED).shuffle(jobs)
    return jobs


def stores(chosen,cache):
    options = {} if cache else {'cached_statements':0}
    db = sqlite3.connect(':memory:',isolation_level=None,**options)
    db.execute("attach database ':memory:' as aux")
    for zone in ZONES:
        db.execute(f'create table {zone}.metrics_{zone}(id integer primary key,label text,v integer)')
    # Exactly one destination in this fixed schema, selected outside the observer.
    db.execute(f'create temp view inbox as select * from {chosen}.metrics_{chosen}')
    db.execute(f'create temp trigger deposit instead of insert on inbox begin '
               f'insert into metrics_{chosen} values(new.id,new.label,new.v); end')
    return db


class Monitor:
    """A fresh binding for each call. Callbacks are installed once per connection."""
    def __init__(self,db):
        self.open = False
        db.set_authorizer(self.observe)
        db.set_trace_callback(self.trace)

    def start(self,op,plan,opened,masks):
        check(not self.open)
        self.open = True
        self.op,self.plan,self.start_ns,self.base = op,plan,opened,masks
        self.trace_ns = self.observed = self.published = 0
        self.name = None
        self.answer = None
        self.count = 0

    def observe(self,action,name,col,store,origin):
        if self.open and action==sqlite3.SQLITE_INSERT and store in ZONES:
            self.count += 1
            if (self.count==1 and not self.trace_ns and origin=='deposit'
                    and name=='metrics_'+store):
                self.observed,self.name = now(),store
                fact = Sink(self.op,store,self.observed)
                self.answer = estimate(self.base,self.op,self.start_ns,self.plan,
                                       fact,now(),trusted=True)
                self.published = now()
        return sqlite3.SQLITE_OK

    def trace(self,_):
        if self.open and not self.trace_ns:
            self.trace_ns = now()

    def finish(self):
        check(self.open and self.trace_ns and self.count in (0,1))
        self.open = False
        if not self.count:
            check(not self.published and not self.observed and self.answer is None)
            return [None,0,0,self.trace_ns,'missing',self.base]
        check(self.answer is not None)
        return [self.name,self.observed,self.published,self.trace_ns,
                self.answer.relation,self.answer.masks]


def inputs(long):
    head = ([(i%2,'GET','/info') for i in range(20)]+[(0,'POST','/count')]*16
            if long else [])
    return head+base.requests('after_reads')


def wait(t):
    while True:
        remaining = t-now()
        if remaining<=0:
            return
        sleep(remaining/1e9)


def collect(models,i,chosen,ordered,cache,long):
    scope = ('catalogue','job'+str(i),1)
    stream = StepStream(scope,*models)
    dbs = [base.service(),base.service()]
    receiver = stores(chosen,cache)
    monitor = Monitor(receiver)
    keys = {}
    seq = inputs(long)
    first = len(seq)-24
    calls = []
    audit = []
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
                wait(origin+(j-first)*STEP)
            received = now()
            plan = Commission(op,ordered,received,received+1_000_000_000)
            routes = {rid:x.route(path)}
            at = now()
            stream.begin(at,at,(xq,),complete=True,routes=routes)
            reply, = stream.issue(now(),{},trusted=True)
            released = now()
            if j<first:
                base.handle(dbs[service],verb,path,j)
                sample = None
            else:
                monitor.start(op,plan,at,reply[:3])
                receiver.execute(SQL,(j,path,j+1))
                sample = monitor.finish()
            used = now()
            check(stream.close((link,),now(),{rid:200},verified=True))
            check(stream.receipt(Completed(scope,rid,'line','line',200,now()),verified=True))
            calls.append([token,received,at,released,used,reply[:3],sample])
        # These queries run only after the full prediction stream is closed.
        for zone in ZONES:
            audit.append(receiver.execute(
                f'select id,label,v from {zone}.metrics_{zone} order by id').fetchall())
    finally:
        receiver.close()
        for db in dbs:
            db.close()
    return [calls,audit]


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
    save('live207b',freeze(),sys.argv[1:])
