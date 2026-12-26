"""Matched benign jobs. A computation and a database transaction vary independently."""
from contextlib import closing, ExitStack
from itertools import product
from pathlib import Path
from random import Random
import sqlite3
import sys
from time import perf_counter_ns as now

import capture211c as u
from capture211c import check, digest, HERE, t, p, ordinary, RoutinePrefixStream
from phase_request_invocation import Invocation, InvocationPrefix, Intake, Completed
from phase_request_history import Query
from phase_request_streaming import Link

SEED = 260212
SIZES = (8,12,20,28)
LANE = 'line'
base = ordinary.l.base


def pins():
    paths = (Path(__file__),HERE/'PLAN212.md',p.LAB/'phase_request_invocation.py',
             HERE/'live207.py',HERE/'live207b.py')
    return dict(parent=u.pins(),**{f.name:digest(f) for f in paths})


def design():
    jobs = list(product(SIZES,(False,True),(False,True),range(3)))
    Random(SEED).shuffle(jobs)
    return jobs


def scope(i):
    return 'catalogue','job'+str(i),1


def schedule(n):
    rows = ([(i%2,'GET','/info') for i in range(n)]+[(0,'POST','/count')]*16
            +base.requests('after_reads'))
    keys = {}
    for j,(service,verb,path) in enumerate(rows):
        token = keys.setdefault((service,path),len(keys))
        yield Intake(Query('r'+str(j),LANE,token,verb),service),path


class Observer:
    """This interface contains neither the batch plan nor the output ledger."""
    def __init__(self,owner,models,book):
        self.parent = RoutinePrefixStream(owner,*models,routines=book)
        self.child = InvocationPrefix(owner,LANE,book)
        self.prior = ()
        self.owner = owner

    def begin(self,field,marks):
        instant = now()
        self.parent.begin(instant,instant,(field,),complete=True)
        ans, = self.parent.issue(now(),{},trusted=True)
        result, = self.parent.matches
        check(self.parent.valid and ans.phases==result.conditional)
        child = self.child.issue(field,instant,ans.phases,marks,self.prior,
                                 verified=True,complete=True)
        return instant,result,child,now()

    def end(self,field):
        name = field.query.request
        close = now()
        check(self.parent.close((Link(name,LANE),),close,{name:200},verified=True))
        event = Completed(self.owner,name,LANE,LANE,200,close)
        receipt = event._replace(arrived=now())
        check(self.parent.receipt(receipt,verified=True))
        self.prior = event,receipt
        return close,receipt.arrived


class Worker:
    def __init__(self,owner,dbs,observer):
        self.owner,self.dbs,self.observer = owner,dbs,observer
        self.calls,self.ledger,self.commits = [],[],[]
        self.epoch = 0
        self.origin = now()
        dbs[0].set_trace_callback(self.trace)

    def trace(self,statement):
        if statement.strip().upper()=='COMMIT':
            self.commits.append([len(self.calls),now()-self.origin])

    def execute(self,requests):
        # A separate invocation accumulates and delivers its own result.
        self.epoch += 1
        total = count = 0
        for field,path,rotate in requests:
            if rotate:
                self.dbs[0].commit()
                self.dbs[0].execute('begin')
            j = len(self.calls)
            marks = (Invocation(self.owner,field,self.epoch,now()),) if not count else ()
            at,parent,child,emitted = self.observer.begin(field,marks)
            value = base.handle(self.dbs[field.service],field.query.method,path,j)
            used = now()
            count += 1
            total += count*value
            close,receipt = self.observer.end(field)
            signal = [marks[0].generation,marks[0].arrived-self.origin] if marks else []
            clocks = [a-self.origin for a in (at,emitted,used,close,receipt)]
            self.calls.append([signal,clocks,parent,child,value])
        self.ledger.append([count,total,now()-self.origin])


def collect(i,n,divide,rotate,models,book):
    obs = Observer(scope(i),models,book)
    with ExitStack() as stack:
        dbs = [stack.enter_context(closing(base.service())) for _ in range(2)]
        for db in dbs:
            db.commit()
            db.execute('begin')
        worker = Worker(scope(i),dbs,obs)
        pivot = n+16
        seq = [(f,path,rotate and j==pivot) for j,(f,path) in enumerate(schedule(n))]
        if divide:
            worker.execute(seq[:pivot])
            worker.execute(seq[pivot:])
        else:
            worker.execute(seq)
        for db in dbs:
            db.commit()
        dbs[0].set_trace_callback(None)
        stored = [db.execute('select seq,name,val from metric order by seq').fetchall()
                  for db in dbs]
    return [worker.calls,worker.ledger,worker.commits,stored]


def record():
    stamp = pins()
    models,book = p.build(),u.develop()
    records = [collect(i,n,d,r,models,book) for i,(n,d,r,_) in enumerate(design())]
    check(pins()==stamp and len(records)==48)
    return dict(pins=stamp,seed=SEED,sqlite=sqlite3.sqlite_version,rows=t.coded(records))


if __name__=='__main__':
    t.save('live212',record(),sys.argv[1:])
