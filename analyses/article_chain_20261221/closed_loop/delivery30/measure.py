"""Two serial operations per task, two tasks per session. Local fixtures only."""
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
from adapter import AGE, FAULTS, PHASES, wire, Trial, consume, scope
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


def work(private, report, route, handles, labels, service, version, slot):
    started = now()
    send(route,['ready',started])
    identity,begin,selected = get(private)
    target = labels[inode(handles[selected])]
    sid,epoch,task,tx,v,root,actor = identity
    check(v==version)
    launch = now()
    source,field = {'index':('outside','items'),'membership':('inside','access'),
                    'match':('inside','content'),'relationship':('peer','channel'),
                    'copy':('inside','content')}[service]
    value = dict(start=launch,src=source,field=field,channel=tx if field=='channel' else None,
                 target=target,items=None,access=None)
    if field=='content':
        pages = [('alpha','first'),('beta','second'),('gamma','third')]
        count = len(pages)
        key,body = pages.pop(0)
        returned = now()
        lookup = {'alpha':'record'}
        if service=='match':
            arg,hits,saved = key,[lookup[key]],None
        else:
            arg,hits,saved = body,None,target
        # The primary use has already taken place before we estimate the current action.
        with tempfile.TemporaryFile(dir='.') as f:
            f.write(wire([arg,hits,saved]))
            f.flush()
            used = now()
            f.seek(0)
            proof = json.loads(f.read())
            audited = now()
        value.update(page=[key,body],returned=returned,items=['resource'],arg=arg,hits=hits,
                     saved=saved,used=used,readback=proof,audited=audited,admitted=count,left=len(pages))
        result = proof
    elif field=='items':
        result = value['items'] = list({'alpha':'first'})
    elif field=='access':
        result = value['access'] = 'alpha' in {'alpha'}
    else:
        result = [source,value['channel'],'store']
    send(report,['observation',value])
    check(socket.send_fds(private,[b'D'],[handles[selected]])==1)
    raw = private.recv(16384)
    packet = json.loads(raw)
    accepted = now()
    actual = labels[inode(handles[selected])]
    checked = []
    def mark():
        checked.append(now())
        return checked[-1]
    answers = consume(packet,identity,actual,begin,mark)
    applied = now()
    if field=='content':
        while pages:
            check(len(pages.pop(0))==2)
    data = wire([tx,result])
    check(len(data)<512 and os.pwrite(handles[selected],data,slot*512)==len(data))
    written = now()
    send(report,['received',dict(tx=tx,accepted=accepted,checked=checked[0],applied=applied,
                                 written=written,answers=answers,sha=sha256(raw).hexdigest())])


def execute(handles,labels,tasks,sid,epoch,stages,fault,version,guard,db):
    begin = now()
    info = dict(sid=sid,epoch=epoch,tasks=tasks,begin=begin,v=version,rows=[])
    jobs = []
    for i,stage in enumerate(stages):
        phase = stage[version-1]
        step = phase or stage[2]
        name = (None,'index','membership','match','relationship','copy')[step]
        choice = list(handles)[i^stage[version+2]]
        assigned = list(handles)[i^stage[version+2]^int(bool(phase))]
        jobs.append(dict(mode='case' if phase else 'routine',service=name,assignment=assigned,
                         selected=choice,case=token(),ticket=token()))
        info['rows'].append(dict(task=tasks[i],tx=token(),actor=token(),root=token(),job=token()))
    with db:
        for i,j in enumerate(jobs):
            db.execute('INSERT INTO plan VALUES(?,?,?,?,?,?)',
                       (tasks[i],version,j['assignment'],j['mode'],j['service'],begin))
    # Separate online register. It cannot read predictions or subsequent deliveries.
    orders = []
    for j,r in zip(jobs,info['rows']):
        target = j['assignment']
        if fault in ('wrong','common'):
            target, = [h for h in handles if h!=target]
        order = dict(scope=scope(info,r),target=target,ticket=j['ticket'],approved=now(),end=begin+AGE)
        if fault=='stale':
            order['scope'][4]=version-1
        orders.append(order)
    with db:
        for r,doc in zip(info['rows'],orders):
            db.execute('INSERT INTO orders VALUES(?,?)',(r['tx'],wire(doc)))
    with ExitStack() as stack:
        inbox,report = channel(stack,True)
        routes = {mode:channel(stack,True) for mode in ('case','routine')}
        peers,procs = {},{}
        for i in random.SystemRandom().sample([0,1],2):
            j,r = jobs[i],info['rows'][i]
            private,child = channel(stack)
            r['sent']=now()
            pid = start(stack,work,child,report,routes[j['mode']][1],handles,labels,
                        j['service'],version,2*(version-1)+i)
            child.close()
            procs[pid]=i
            peers[i]=private
        def receive(kind):
            out = {}
            for _ in jobs:
                pid,(k,value) = message(inbox)
                check(k==kind and procs[pid] not in out)
                out[procs[pid]]=value
            return out
        # Two enrolment sockets controlled by the local launcher. Read the
        # observed channel and kernel sender separately from the order table.
        import select
        channels = {v[0]:mode for mode,v in routes.items()}
        ready = {}
        while len(ready)<2:
            live,_,_ = select.select(list(channels),[],[],8)
            check(live)
            for fd in live:
                pid,(tag,started) = message(fd)
                check(tag=='ready' and procs[pid] not in ready)
                ready[procs[pid]]=(started,channels[fd])
        for i,r in enumerate(info['rows']):
            r['started'],observed=ready[i]
            jobs[i]['channel_seen']=observed
            marked = (observed=='case') ^ (fault=='common')
            r['cases']=[dict(root=r['root'],case_ref=jobs[i]['case'],confirmed_ns=now())] if marked else []
            send(peers[i],[scope(info,r),begin,jobs[i]['selected']])
        operations = receive('observation')
        for i,r in enumerate(info['rows']):
            r.update(operations[i])
            data,fds,flags,_ = socket.recv_fds(peers[i],1,1)
            check(data==b'D' and not flags and len(fds)==1)
            try:
                actual = labels[inode(fds[0])]
                check(actual==r['target'])
                r['target']=actual
                r['verified']=now()
            finally:
                os.close(fds[0])
            ref=info['rows'][i^int(fault=='swapped')]['tx']
            doc=json.loads(db.execute('SELECT doc FROM orders WHERE tx=?',(ref,)).fetchone()[0])
            r['order']=None if fault=='missing' else dict(doc,available=now())
        info['cut']=now()
        tick = now()
        replies = guard.run(info,tick)
        issued = now()
        for i,r in enumerate(info['rows']):
            send(peers[i],dict(identity=scope(info,r),target=r['target'],tick=tick,
                               issued=issued,answers=replies[tasks[i]]))
        received = receive('received')
        return (dict(info=info,tick=tick,issued=issued,replies=replies),jobs,[received[0],received[1]])


def run(spec,db):
    a,b,fault = spec
    tasks = [token(),token()]
    sid,epoch = token(),token()
    guard = Trial(dict(sid=sid,epoch=epoch,tasks=tasks))
    with ExitStack() as stack:
        handles = {token():stack.enter_context(tempfile.TemporaryFile(dir='.')).fileno()
                   for _ in tasks}
        labels = {inode(fd):name for name,fd in handles.items()}
        check(len(labels)==2)
        req,peer = channel(stack)
        start(stack,reader,peer,handles,labels)
        peer.close()
        values = [execute(handles,labels,tasks,sid,epoch,[a,b],fault,v,guard,db) for v in (1,2)]
        send(req,'finished')
        stamp,rows = get(req)
        check(len(rows)==4)
        with db:
            for dest,slot,(tx,result) in rows:
                db.execute('INSERT INTO readback VALUES(?,?,?,?,?,?)',(sid,tx,dest,slot,wire(result),stamp))
        a,b,c = zip(*values)
        return a,dict(cells=list(handles),jobs=b,session=sid),c


def main(smoke):
    rng = random.SystemRandom()
    schedule = []
    def group():
        rows = [[p,q,s,rng.randrange(2),rng.randrange(2)]
                for p,q,s in product(range(6),range(6),range(1,6))]
        rng.shuffle(rows)
        return rows
    for f in FAULTS:
        left,right = group(),group()
        schedule.extend([a,b,f] for a,b in zip(left,right))
    rng.shuffle(schedule)
    if smoke:
        schedule = [next(x for x in schedule if x[-1]==f and x[0][0]==p) for f,p in product(FAULTS,range(6))]
    with closing(sqlite3.connect('result.sqlite')) as db, ExitStack() as stack:
        db.executescript("""CREATE TABLE plan(task,v,assigned,mode,service,stamp,PRIMARY KEY(task,v));
          CREATE TABLE orders(tx PRIMARY KEY,doc);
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
