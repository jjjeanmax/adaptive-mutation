"""Owner continuity check with simultaneous open reads and no protective action."""
from contextlib import closing
from itertools import product
from pathlib import Path
from random import Random
import sqlite3
import sys
from tempfile import TemporaryDirectory
from time import perf_counter_ns as now
import capture209 as c
from capture209 import p,t,check,HERE,digest,PreparedStream
from phase_request_history import Query
from phase_request_series import Intake,Link
from phase_request_once import Work,Receipt
from phase_request_owner_revision import Grant,select

EVENTS = ('same','revoke','move','restore')
FAULTS = ('none','lost','replay','neighbor','unavailable')
SEED = 2602092
STEPS = {'same':((1,1,1),(1,1,1)), 'revoke':((2,0,1),(2,0,1)),
         'move':((2,1,2),(2,1,2)), 'restore':((2,0,1),(3,1,1))}


def pins():
    return dict(model=c.pins(),capture=digest(Path(__file__)),plan=digest(HERE/'PLAN209B.md'),
                work=digest(p.LAB/'phase_request_once.py'),
                check=digest(p.LAB/'phase_request_owner_revision.py'))


def design():
    seq = list(product(EVENTS,EVENTS,FAULTS,range(6)))
    Random(SEED).shuffle(seq)
    return seq


def provision(db):
    db.create_function('stamp',0,now)
    db.executescript("""
    create table catalogue(id integer primary key,value integer not null);
    create table grants(task integer primary key,generation integer,active integer,target integer);
    create table uses(task integer primary key,bucket integer,value integer,phases integer);
    create table journal(seq integer primary key,at integer,kind text,task integer,
                         x integer,y integer,z integer);
    create trigger grant_start after insert on grants begin
       insert into journal values(null,stamp(),'open',new.task,new.generation,new.active,new.target);
    end;
    create trigger grant_change after update on grants begin
       insert into journal values(null,stamp(),'edit',new.task,new.generation,new.active,new.target);
    end;
    create trigger received after insert on uses begin
       insert into journal values(null,stamp(),'use',new.task,new.bucket,new.value,new.phases);
    end;
    """)
    db.executemany('insert into catalogue values(?,?)',[(j,3*j+1) for j in range(1,17)])


def work(task):
    return Work('session'+str(task//2),'task'+str(task),1,'r2',0,3)


def snapshot(db,task):
    g,present,target = db.execute(
        'select generation,active,target from grants where task=?',(task,)).fetchone()
    return Grant(work(task),str(target),g,bool(present))


def issue(db,models,task):
    current = work(task)
    stream = PreparedStream(current[:3],*models)
    for j in range(3):
        rid = 'r'+str(j)
        field = Intake(Query(rid,'line',j+1,'GET'),0)
        start = now()
        stream.begin(start,start,(field,),complete=True)
        cutoff = now()
        answer, = stream.issue(cutoff,{},trusted=True)
        issued = now()
        check(stream.valid and start<cutoff<=issued)
        if j==2:
            return stream,Receipt(current,start,issued,answer.phases)
        value, = db.execute('select value from catalogue where id=?',(j+1,)).fetchone()
        check(value==3*(j+1)+1)
        check(stream.close((Link(rid,'line'),),now(),{rid:200},verified=True))
        check(stream.receipt(p.Completed(current[:3],rid,'line','line',200,now()),verified=True))


def update(db,task,event):
    for row in STEPS[event]:
        with db:
            db.execute('update grants set generation=?,active=?,target=? where task=?',(*row,task))


def consume(db,task,initial,receipt,notices,fault):
    expected = work(task)
    begin = now()
    with db:
        db.execute('begin immediate')
        queried = now()
        current = None if fault=='unavailable' else snapshot(db,task)
        sampled = now()
        choice = select(expected,receipt.opened,receipt,initial,current,sampled,trusted=True)
        selected = now()
        value, = db.execute('select value from catalogue where id=?',(expected.resource,)).fetchone()
        db.execute('insert into uses values(?,?,?,?)',
                   (task,int(choice.current),value,choice.phases))
    done = now()
    # Alternative approaches are diagnostics only. Use the same cutoff.
    notice = notices[-1] if notices else initial
    instant = select(expected,receipt.opened,receipt,initial,notice,sampled,trusted=True)
    # Retain the newest delivered generation for this exact task for the replay control.
    newest = max([initial]+[x for x in notices if x.work==expected],key=lambda x:x.generation)
    ordered = select(expected,receipt.opened,receipt,initial,newest,sampled,trusted=True)
    present = bool(current and current.present and current.target==initial.target)
    return [task,receipt.opened,receipt.issued,receipt.phases,begin,queried,sampled,selected,done,
            instant.current,ordered.current,present,choice.reason,
            [[int(g.work.task[4:]),g.generation,int(g.present),int(g.target)] for g in notices]]


def run(models,owner,client):
    provision(owner)
    client.create_function('stamp',0,now)
    observations = []
    for pair,(a,b,fault,repeat) in enumerate(design()):
        tasks = [2*pair,2*pair+1]
        if repeat%2:
            tasks.reverse()
        with owner:
            owner.executemany('insert into grants values(?,1,1,1)',[(k,) for k in tasks])
        initial = {k:snapshot(client,k) for k in tasks}
        pending = {k:issue(client,models,k) for k in tasks}
        # Apply the second change strictly between the two consumptions.
        for k in tasks:
            update(owner,k,(a,b)[k%2])
            notices = [] if fault=='lost' else [snapshot(owner,k^1 if fault=='neighbor' else k)]
            if fault=='replay':
                notices.append(initial[k])
            stream,receipt = pending[k]
            observations.append(consume(client,k,initial[k],receipt,notices,fault))
            check(stream.close((Link('r2','line'),),now(),{'r2':200},verified=True))
    journal = owner.execute('select * from journal order by seq').fetchall()
    totals = client.execute('select bucket,count(*),sum(value) from uses group by bucket order by bucket').fetchall()
    check(len(observations)==960 and len(journal)==3840)
    return dict(observed=t.coded(observations),journal=t.coded(journal),totals=totals)


def capture():
    stamp = pins()
    models = p.build()
    with TemporaryDirectory(prefix='owner209-') as folder:
        path = Path(folder)/'catalogue.sqlite'
        with closing(sqlite3.connect(path)) as owner, closing(sqlite3.connect(path)) as client:
            records = run(models,owner,client)
    check(stamp==pins())
    return dict(pins=stamp,sqlite=sqlite3.sqlite_version,**records)


if __name__=='__main__':
    check(sys.argv[1:]==['--write'] and not (HERE/'live209b.json').exists())
    t.save('live209b',capture(),sys.argv[1:])
