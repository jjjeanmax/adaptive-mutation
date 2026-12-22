"""Shared reply, separate clients, SQLite expressions and a separate reader."""
from contextlib import ExitStack, closing
from hashlib import sha256
from itertools import product
import json
import os
from pathlib import Path
import random
import sqlite3
import sys
import tempfile
import socket
from time import monotonic_ns as now
from uuid import uuid4

sys.path.insert(0,str(Path(__file__).resolve().parent))
from adapter import AGE, FAULTS, wire, accept, coordinate, predict
from enrolled import channel, start, send, get, message, check


def token():
    return uuid4().hex[:24]


def inode(fd):
    s = os.fstat(fd)
    return s.st_dev,s.st_ino


def reader(pipe, handles, labels):
    check(get(pipe)=='finished')
    out = []
    for h in handles.values():
        for slot in range(4):
            value = os.pread(h,512,slot*512).rstrip(b'\x00')
            if value:
                out.append([labels[inode(h)],slot,json.loads(value)])
    send(pipe,[now(),out])


def serve(step,equal,rng):
    # Both tasks get the same complete serialized response from this service.
    field,src = [None,('items','outside'),('access','inside'),('content','inside'),
                 ('channel','peer'),('content','inside')][step]
    cells = rng.sample(range(10000,99999),8)
    if field=='access':
        a = rng.randrange(2)
        original = [a,a if equal else 1-a]
        other = [1-v for v in original]
    else:
        n = 4 if field=='content' else 2
        original,other = cells[:n],cells[n:2*n]
        if equal:
            original = original[:n//2]*2
    directory = []
    if field=='content':
        keys = sorted(set(original[::2]+other[::2]))
        directory = list(zip(keys,rng.sample(range(100000,999999),len(keys))))
    return dict(src=src,field=field,cells=original,replace=other,directory=directory)


def work(private,report,handles,labels,slot,step,origin):
    send(report,['ready',now()])
    identity,begin,selected,reply = get(private)
    tx = identity[3]
    inputs = reply['cells']
    width = len(inputs)//2
    check(step in range(1,6))
    with closing(sqlite3.connect(':memory:',cached_statements=0)) as sql:
        sql.executescript('CREATE TABLE reply(idx INTEGER PRIMARY KEY, field INTEGER);'
                          'CREATE TABLE entries(k INTEGER PRIMARY KEY, val INTEGER);')
        sql.executemany('INSERT INTO entries VALUES(?,?)',reply['directory'])
        sql.executemany('INSERT INTO reply VALUES(?,?)',enumerate(inputs))
        log = []
        def seen(i,v):
            log.append([i,v])
            return v
        sql.create_function('record_use',2,seen)
        if step==3:
            stmt = ('SELECT val FROM entries WHERE k='
                    '(SELECT record_use(idx,field) FROM reply WHERE idx=?)')
        else:
            stmt = 'SELECT record_use(idx,field) FROM reply WHERE idx=?'
        def compute(chosen):
            log.clear()
            index = chosen*width+int(step==5)
            (value,), = sql.execute(stmt,(index,)).fetchall()
            check(len(log)==1)
            return value
        draft = compute(origin)
        first = log[0]
        drafted = now()
        probes = []
        for i,v in enumerate(reply['replace']):
            sql.execute('SAVEPOINT shadow')
            sql.execute('UPDATE reply SET field=? WHERE idx=?',(v,i))
            probes.append(compute(origin))
            sql.execute('ROLLBACK TO shadow')
            sql.execute('RELEASE shadow')
        reset = compute(origin)
        send(report,['draft',dict(echo=identity,drafted=drafted,draft=draft,
                                  probes=probes,reset=reset)])
        raw = private.recv(16384)
        packet = json.loads(raw)
        got = now()
        checked = now()
        answers = accept(packet,identity,begin,checked,AGE)
        applied = now()
        send(report,['accepted',applied])
        revise = get(private)
        revised = now()
        product = compute(origin^revise)
        last = log[0]
        data = wire([tx,product])
        handle = handles[selected]
        check(labels[inode(handle)]==selected and len(data)<512)
        check(os.pwrite(handle,data,slot*512)==len(data))
        written = now()
        send(report,['finished',[dict(tx=tx,got=got,checked=checked,applied=applied,written=written,
                                      revised=revised,answers=answers,sha=sha256(raw).hexdigest()),
                                 [first,last]]])


def run(spec,db):
    step,fault,_,*assignments = spec
    begin = now()
    sid = token()
    info = dict(sid=sid,epoch=token(),tasks=[token(),token()],begin=begin,rows=[])
    rng = random.SystemRandom()
    info['reply'] = serve(step,fault=='equal',rng)
    with ExitStack() as stack:
        handles = {token():stack.enter_context(tempfile.TemporaryFile(dir='.')).fileno()
                   for _ in assignments}
        labels = {inode(fd):name for name,fd in handles.items()}
        check(len(labels)==2)
        req,peer = channel(stack)
        start(stack,reader,peer,handles,labels)
        peer.close()
        with db:
            db.execute('INSERT INTO service VALUES(?,?)',(sid,wire(info['reply'])))
            for task,(grant,source) in zip(info['tasks'],assignments):
                r = dict(task=task,tx=token(),actor=token())
                info['rows'].append(r)
                db.execute('INSERT INTO plan VALUES(?,?,?,?,?)',(task,r['tx'],grant,source,begin))
                for kind in ('order','recipient'):
                    slot = grant ^ int(fault=='common' or (fault=='wrong' and kind=='order'))
                    doc = dict(id=coordinate(info,r),slot=slot,issued=now(),source=kind,end=begin+AGE)
                    db.execute('INSERT INTO orders VALUES(?,?,?)',(r['tx'],kind,wire(doc)))
        parent,report = channel(stack,True)
        procs,peers = {},{}
        for i in rng.sample([0,1],2):
            private,child = channel(stack)
            info['rows'][i]['sent']=now()
            pid = start(stack,work,child,report,handles,labels,i,step,assignments[i][1])
            child.close()
            procs[pid]=i
            peers[i]=private
        def receive(kind):
            out = {}
            for _ in assignments:
                pid,(tag,value) = message(parent)
                check(tag==kind and procs[pid] not in out)
                out[procs[pid]]=value
            return out
        ready = receive('ready')
        for i,r in enumerate(info['rows']):
            r['ready'] = ready[i]
            response = json.loads(db.execute('SELECT doc FROM service WHERE sid=?',(sid,)).fetchone()[0])
            r['delivered'] = now()
            send(peers[i],[coordinate(info,r),begin,list(handles)[i],response])
        observed = receive('draft')
        for i,r in enumerate(info['rows']):
            r.update(observed[i])
            if fault=='loss':
                r['probes'][rng.randrange(len(r['probes']))] = None
            for kind in ('order','recipient'):
                j = i^int(fault=='peer' and kind=='order')
                tx = info['rows'][j]['tx']
                doc = db.execute('SELECT doc FROM orders WHERE tx=? AND kind=?',(tx,kind)).fetchone()[0]
                r[kind] = None if fault=='missing' and kind=='order' else dict(json.loads(doc),seen=now())
            r['tested']=now()
        info['cut'] = now()
        tick = now()
        answers = predict(info,tick,AGE)
        issued = now()
        for i,r in enumerate(info['rows']):
            send(peers[i],dict(id=coordinate(info,r),tick=tick,issued=issued,answers=answers[i]))
        applied = receive('accepted')
        released = now()
        check(max(applied.values())<released)
        for fd in peers.values():
            send(fd,int(fault=='switch'))
        receipts = receive('finished')
        send(req,'finished')
        stamp,rows = get(req)
        check(len(rows)==2)
        with db:
            for dest,slot,(tx,result) in rows:
                db.execute('INSERT INTO readback VALUES(?,?,?,?,?,?)',(sid,tx,dest,slot,wire(result),stamp))
        return (dict(info=info,tick=tick,issued=issued,answers=answers),
                dict(cells=list(handles),released=released,usage=[receipts[i][1] for i in range(2)]),
                [receipts[i][0] for i in range(2)])


def main(smoke):
    rng = random.SystemRandom()
    schedule = [[step,f,n,[a,b],[c,d]] for step,f,n,a,b,c,d in
                product(range(1,6),FAULTS,range(4),*(range(2) for _ in range(4)))]
    rng.shuffle(schedule)
    if smoke:
        schedule = [next(x for x in schedule if x[0]==s and x[1]==f) for f,s in product(FAULTS,range(1,6))]
    with closing(sqlite3.connect('result.sqlite')) as db, ExitStack() as stack:
        db.executescript("""CREATE TABLE plan(task PRIMARY KEY,tx,authorized,operand,stamp);
          CREATE TABLE service(sid PRIMARY KEY,doc);
          CREATE TABLE orders(tx,kind,doc,PRIMARY KEY(tx,kind));
          CREATE TABLE readback(sid,tx PRIMARY KEY,dest,slot,value,stamp);""")
        raw = wire(schedule)
        with open('schedule.json','xb') as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        print(sha256(raw).hexdigest(),flush=True)
        check(input()=='begin')
        files = [stack.enter_context(open(n+'.jsonl','xb')) for n in ('issued','reference','received')]
        for i,spec in enumerate(schedule,1):
            for f,obj in zip(files,run(spec,db)):
                f.write(wire(obj))
            if i%150==0:
                print(i,flush=True)
        for f in files:
            f.flush()
            os.fsync(f.fileno())


if __name__=='__main__':
    check(sys.argv[1:] in (['smoke'],['full']))
    main(sys.argv[1]=='smoke')
