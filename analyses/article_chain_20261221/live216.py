"""Paired benign arithmetic in a local shared in-memory SQLite database."""
from contextlib import closing, ExitStack
from itertools import product
from pathlib import Path
from random import Random
import sqlite3
import sys
import live215 as old
from live215 import Work, Query, Link, Intake, PreparedStream, check, p, t, HERE, now, digest
from phase_request_effect import Effect, Witness, Continuation

CASES = ('ok','undo_a','replace','lost','foreign','undo_b')


def pins():
    paths = (Path(__file__),HERE/'PLAN216.md',p.LAB/'phase_request_effect.py')
    return dict(parent=old.pins(),**{f.name:digest(f) for f in paths})


def design():
    rows = list(product(range(2),repeat=4))
    jobs = [(*fields,case,r) for fields,case,r in product(rows,CASES,range(8))]
    Random(270216).shuffle(jobs)
    return jobs


def schema(db):
    db.executescript("""
    create table source(id integer primary key, v integer not null);
    create table state(session text, task text primary key, rev integer, request text,
                       service integer, resource integer, attempt text, single integer,
                       a integer default 0, b integer default 0);
    create trigger prevent_repeat before update of a,b on state
    when old.single=1 and ((new.a<>old.a and old.a<>0) or (new.b<>old.b and old.b<>0))
    begin select raise(abort,'already used'); end;
    """)
    db.executemany('insert into source values(?,?)',[(i,3*i+1) for i in range(16)])


def state(db, task):
    row = db.execute('select * from state where task=?',(task,)).fetchone()
    return Effect(Work(*row[:6]),row[6],bool(row[7]),row[8],row[9])


def add(db, task, place, value):
    command = ('update state set a=a+? where task=?','update state set b=b+? where task=?')
    check(db.execute(command[place],(value,task)).rowcount==1)


def begin(stream,w,method):
    stamp = now()
    field = Intake(Query(w.request,'line',w.resource,method),w.service)
    stream.begin(stamp,stamp,(field,),complete=True)
    ans, = stream.issue(now(),{},trusted=True)
    check(stream.valid)
    return stamp,ans.phases


def execute(writer, reader, audit, models, j, job, arm):
    long,single,left,flip,case,r = job
    scope = ('s'+str(j//2),'t'+str(j),1)
    attempt = 'pass'+str(arm)
    stream = PreparedStream(scope,*models)
    count = 16 if long else 1
    a = Work(*scope,'r'+str(count-1),0,count-1)
    b = Work(*scope,'metric',int(not long),count)
    # A real second record in the same session carries identical values.
    twin = a._replace(task='other'+str(j))
    writer.execute('delete from state')
    writer.executemany('insert into state values(?,?,?,?,?,?,?,?,?,?)',
                       [(*w,attempt,single,0,0) for w in (a,twin)])
    add(writer,twin.task,left,3*a.resource+1)
    values = []
    for i in range(count):
        w = Work(*scope,'r'+str(i),0,i)
        _,_mask = begin(stream,w,'GET')
        value, = writer.execute('select v from source where id=?',(i,)).fetchone()
        returned = now()
        values.append(value)
        old.finish(stream,w)
    writer.execute('begin immediate')
    add(writer,a.task,left,value)
    writer.execute('rollback' if case=='undo_a' else 'commit')
    completed = now()
    pre = final = None
    if arm:
        gate = Continuation(a,attempt,returned,value,verified=True)
        measured = state(reader,twin.task if case=='foreign' else a.task)
        observed = now()
        received = now()
        proof = None if case=='lost' else Witness(measured,observed,received)
        cut = now()
        preview = gate.preview(proof,cut,trusted=True)
        pre = [proof,cut,preview,now()]
    if case=='replace':
        # Replacement is a new row. The original constraint stays in force.
        writer.execute('begin immediate')
        writer.execute('delete from state where task=?',(a.task,))
        writer.execute('insert into state values(?,?,?,?,?,?,?,?,?,?)',
                       (*a._replace(version=2),'new'+attempt,single,0,0))
        writer.execute('commit')
    opened,mask = begin(stream,b,'POST' if long else 'GET')
    amount = sum(values) if long else writer.execute('select v from source where id=1').fetchone()[0]
    writer.execute('begin immediate')
    current = state(writer,a.task)
    if arm:
        at = now()
        outcome = gate.consume(proof,at,b,current,mask,locked=writer.in_transaction,trusted=True)
        final = [at,outcome,now()]
    # The predicate for the actual update is evaluated only after selection.
    place = 1-left if single and case not in ('replace','undo_a') else left^flip
    used = now()
    add(writer,a.task,place,amount)
    interim = state(writer,a.task)
    writer.execute('rollback' if case=='undo_b' else 'commit')
    done = now()
    committed = state(audit,a.task)
    old.finish(stream,b)
    return [a,b,attempt,values,returned,completed,pre,opened,mask,current,
            final,used,amount,interim,done,committed]


def trial():
    stamp = pins()
    models = p.build()
    trace,refs = [],design()
    with ExitStack() as stack:
        def connect():
            return stack.enter_context(closing(sqlite3.connect(
                'file:effect216?mode=memory&cache=shared',uri=True,isolation_level=None)))
        writer,reader,audit = connect(),connect(),connect()
        schema(writer)
        for db in (reader,audit):
            db.execute('pragma query_only=ON')
        for j,job in enumerate(refs):
            pair = [None,None]
            for arm in (job[-1]%2,1-job[-1]%2):
                pair[arm] = execute(writer,reader,audit,models,j,job,arm)
            trace.append(pair)
    check(len(trace)==768 and stamp==pins())
    return dict(pins=stamp,sqlite=sqlite3.sqlite_version,
                reference=t.coded(refs),observed=t.coded(trace))


if __name__=='__main__':
    check(sys.argv[1:]==['--write'] and not (HERE/'live216.json').exists())
    t.save('live216',trial(),sys.argv[1:])
