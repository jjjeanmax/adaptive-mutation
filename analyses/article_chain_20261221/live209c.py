"""An ordinary sum, applied to two diagnostic counters at the actual receiver."""
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
import sqlite3
import sys

import live209b as b
from live209b import now, check, t, p, digest, HERE, PreparedStream, Work, Receipt, Query, Intake, Link
from phase_request_owner_revision import Grant, select


def pins():
    return dict(parent=b.pins(),script=digest(Path(__file__)),plan=digest(HERE/'PLAN209C.md'))


def work(task):
    return Work('session'+str(task//2),'task'+str(task),1,'metric',0,16)


def snapshot(db,task):
    g,present,target = db.execute(
        'select generation,active,target from grants where task=?',(task,)).fetchone()
    return Grant(work(task),str(target),g,bool(present))


def issue(db,models,k):
    op = work(k)
    stream = PreparedStream(op[:3],*models)
    values = []
    for j in range(17):
        rid = 'metric' if j==16 else 'r'+str(j)
        field = Intake(Query(rid,'line',j,'POST' if j==16 else 'GET'),0)
        start = now()
        stream.begin(start,start,(field,),complete=True)
        cutoff = now()
        answer, = stream.issue(cutoff,{},trusted=True)
        issued = now()
        check(stream.valid and start<cutoff<=issued)
        if j==16:
            return stream,Receipt(op,start,issued,answer.phases),values
        val, = db.execute('select value from catalogue where id=?',(j+1,)).fetchone()
        values.append(val)
        check(stream.close((Link(rid,'line'),),now(),{rid:200},verified=True))
        check(stream.receipt(p.Completed(op[:3],rid,'line','line',200,now()),verified=True))


class Receiver:
    def __init__(self,db):
        self.db = db
        db.create_function('stamp',0,now)
        db.create_function('incoming',3,self.observe)
        db.create_function('bucket',1,self.bucket)
        db.executescript("""
        create table destination(task integer primary key,value integer);
        create table ordinary(task integer primary key,mask integer,value integer);
        create table widened(task integer primary key,mask integer,value integer);
        create trigger observe before insert on destination begin
            select incoming(new.task,new.value,'1');
        end;
        create trigger collected after insert on destination begin
            insert into ordinary values(new.task,bucket(0),new.value);
            insert into widened values(new.task,bucket(1),new.value);
            insert into journal values(null,stamp(),'use',new.task,bucket(0),bucket(1),new.value);
        end;
        """)

    def observe(self,k,value,name):
        check((k,value)==(self.k,self.value) and self.out is None)
        sampled = now()
        raw = select(work(k),self.receipt.opened,self.receipt,self.initial,self.live,sampled,trusted=True)
        target = self.initial.target==name
        guarded = raw.phases|1 if raw.current and target else 63
        self.out = (raw.phases,guarded,raw.reason,sampled,now())
        return 1

    def bucket(self,index):
        return self.out[index]

    def apply(self,k,initial,packet,fault,notes):
        self.k,self.initial,self.out = k,initial,None
        stream,self.receipt,values = packet
        self.value = sum(values)
        begin = now()
        with self.db:
            self.db.execute('begin immediate')
            query = now()
            self.live = None if fault=='unavailable' else snapshot(self.db,k)
            self.db.execute('insert into destination values(?,?)',(k,self.value))
        done = now()
        raw,guarded,reason,sampled,choice = self.out
        check(stream.close((Link('metric','line'),),now(),{'metric':200},verified=True))
        return [k,self.receipt.opened,self.receipt.issued,self.receipt.phases,begin,query,
                sampled,choice,done,raw,guarded,reason,notes,values]


def run(models,owner,client):
    with owner:
        b.provision(owner)
    receiver = Receiver(client)
    rows = []
    for i,(a,z,fault,repeat) in enumerate(b.design()):
        first = 2*i+repeat%2
        keys = (first,first^1)
        with owner:
            owner.executemany('insert into grants values(?,1,1,1)',[(k,) for k in keys])
        initial = {k:snapshot(client,k) for k in keys}
        pending = {k:issue(client,models,k) for k in keys}
        for k in keys:
            b.update(owner,k,(a,z)[k%2])
            notices = [] if fault=='lost' else [snapshot(owner,k^1 if fault=='neighbor' else k)]
            if fault=='replay':
                notices.append(initial[k])
            notes = [[int(g.work.task[4:]),g.generation,int(g.present),int(g.target)] for g in notices]
            rows.append(receiver.apply(k,initial[k],pending[k],fault,notes))
    journal = owner.execute('select * from journal order by seq').fetchall()
    committed = owner.execute("""select d.task,d.value,a.mask,a.value,b.mask,b.value
        from destination d join ordinary a using(task) join widened b using(task)
        order by d.task""").fetchall()
    check(len(committed)==len(rows)==960 and len(journal)==3840)
    return dict(observed=t.coded(rows),journal=t.coded(journal),committed=t.coded(committed))


def capture():
    stamp = pins()
    models = p.build()
    with TemporaryDirectory(prefix='totals209-') as folder:
        path = Path(folder)/'catalogue.sqlite'
        with closing(sqlite3.connect(path)) as owner, closing(sqlite3.connect(path)) as client:
            records = run(models,owner,client)
    check(stamp==pins())
    return dict(pins=stamp,sqlite=sqlite3.sqlite_version,**records)


if __name__=='__main__':
    check(sys.argv[1:]==['--write'] and not (HERE/'live209c.json').exists())
    t.save('live209c',capture(),sys.argv[1:])
