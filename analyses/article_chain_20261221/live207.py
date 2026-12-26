"""Ordinary catalogue reads and metric submissions, all in process.

No contacts outside this program. SQLite and the caller's independent
expected totals are checked regardless of any diagnostic phase estimate.
"""
from itertools import product
from pathlib import Path
from random import Random
import sqlite3
import sys
from time import perf_counter_ns as now
import predict207 as x
from predict207 import v, c, check, HERE, digest, save, StepStream, Completed
from phase_request_series import Intake, Link
from phase_request_history import Query

SEED = 260207
TYPES = ('description','detail','alternate','reverse','grouped','after_reads')


def pins():
    return dict(predictor=x.pins(),script=digest(Path(__file__)))


def design():
    items = list(product(TYPES,('visible','object_loss','receipt_loss'),range(24)))
    Random(SEED).shuffle(items)
    return items


def requests(kind):
    if kind in TYPES[:2]:
        return [(0,'GET','/info'),(1,'GET','/info' if kind=='description' else '/entry/1')]
    prefix = [(0,'GET',f'/entry/{i}') for i in range(1,17)] if kind=='after_reads' else []
    pattern = {'alternate':[0,1], 'reverse':[1,0], 'grouped':[0,0,1,1],
               'after_reads':[0,1]}[kind]
    return prefix+[(0,'POST',('/count','/sample')[j]) for j in pattern*(24//len(pattern))]


def service():
    db = sqlite3.connect(':memory:')
    db.execute('create table catalogue(id integer primary key,val integer)')
    db.executemany('insert into catalogue values (?,?)',[(i,3*i+1) for i in range(1,17)])
    db.execute('create table metric(seq integer primary key,name text,val integer)')
    return db


def handle(db,method,path,seq):
    if method=='GET':
        if path=='/info':
            return db.execute('select count(*) from catalogue').fetchone()[0]
        check(path.startswith('/entry/'))
        key = int(path.split('/')[-1])
        return db.execute('select val from catalogue where id=?',(key,)).fetchone()[0]
    check(method=='POST' and path in ('/count','/sample'))
    name = path[1:]
    db.execute('insert into metric values (?,?,?)',(seq,name,seq+1))
    return db.execute('select sum(val) from metric where name=?',(name,)).fetchone()[0]


def work(models,i,kind,fault):
    scope = ('catalogue',f'job{i}',1)
    stream = StepStream(scope,*models)
    dbs = [service(),service()]
    seq = requests(kind)
    keys = {}
    seen = []
    audit = []
    try:
        for j,(service_id,verb,path) in enumerate(seq):
            rid = f'call{j}'
            token = keys.setdefault((service_id,path),len(keys))
            field = Intake(Query(rid,'line',token,verb),service_id)
            link = Link(rid,'line')
            hidden = fault=='object_loss' and j%2==1
            sensor = v.p.Hint(rid,'line',verb,service_id) if hidden else field
            routes = {} if hidden else {rid:x.route(path)}
            at = now()
            choice, = stream.begin(at,at,(sensor,),complete=True,routes=routes)
            answers = {}
            if choice.question:
                q = choice.question
                answers[rid] = v.m.p.Answer(q,token in q.members,now())
            reply, = stream.issue(now(),answers,trusted=True)
            sent = now()
            # No output influences the request, its outcome or the reference.
            result = handle(dbs[service_id],verb,path,j)
            used = now()
            check(stream.close((link,),now(),{rid:200},verified=True))
            if fault!='receipt_loss':
                check(stream.receipt(Completed(scope,rid,'line','line',200,now()),verified=True))
            seen.append(reply)
            audit.append([at,sent,used,result])
        totals = [list(db.execute('select name,count(*),sum(val) from metric group by name order by name'))
                  for db in dbs]
    finally:
        for db in dbs:
            db.close()
    return [kind,fault,audit,totals,x.columns(seen)]


def collect():
    before = pins()
    models = x.p.build()
    rows = [work(models,i,kind,fault) for i,(kind,fault,_) in enumerate(design())]
    check(pins()==before)
    return dict(pins=before,rows=rows)


if __name__=='__main__':
    save('live207',collect(),sys.argv[1:])
