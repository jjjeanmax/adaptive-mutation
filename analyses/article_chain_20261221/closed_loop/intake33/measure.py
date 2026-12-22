"""On an isolated Linux test node, two local workers and a separate requester."""
from contextlib import ExitStack, closing
from hashlib import sha256
from itertools import product
import json
import os
from pathlib import Path
import random
import socket
import sqlite3
import sys
import tempfile
from time import monotonic_ns as now

sys.path.insert(0,str(Path(__file__).resolve().parent))
import adapter
from adapter import AGE, FAULTS, MODES, wire, Trial, consume, scope
from processes import inode, token, reader, work
from enrolled import channel, start, send, get, message, check


def requester(pipe):
    # Start before the schedule exists. Neither role nor dispatch channel
    # nor destination-selection condition is in this protocol.
    with closing(sqlite3.connect('intake.sqlite')) as db:
        db.execute('CREATE TABLE origin(tx PRIMARY KEY,doc)')
        while True:
            payload = get(pipe)
            if payload=='finish':
                send(pipe,'sealed')
                break
            cells, requests = payload
            orders = []
            with db:
                for coordinates in requests:
                    check(set(coordinates)=={'binding','task_id','root','job','process','client',
                                             'endpoint','operation_id','operation_version','tx','action'})
                    doc = dict(coordinates, kind='original_instruction', ticket=token(),
                               target=random.SystemRandom().choice(cells), asof_ns=now())
                    doc['end_ns'] = doc['asof_ns'] + AGE
                    db.execute('INSERT INTO origin VALUES(?,?)',(doc['tx'],wire(doc)))
                    orders.append(doc)
            send(pipe, orders)


def execute(req, handles, labels, tasks, sid, epoch, stages, fault, mode, version, guard, db):
    begin = now()
    info = dict(sid=sid,epoch=epoch,tasks=tasks,begin=begin,v=version,rows=[])
    jobs,requests = [],[]
    for task,stage in zip(tasks,stages):
        phase = stage[version-1]
        step = phase or stage[2]
        name = (None,'index','membership','match','relationship','copy')[step]
        action = (None,'items','access','lookup','channel','retain')[step]
        src = {1:'outside',4:'peer'}.get(step,'inside')
        r = dict(task=task,tx=token(),actor=token(),root=token(),job=token())
        requests.append(dict(binding=list(adapter.key(info,task)[:5]),task_id=task,
                             root=r['root'],job=r['job'],process=r['actor'],client=src,
                             endpoint='store',operation_id=r['tx'],operation_version=version,
                             tx=r['tx'],action=action))
        jobs.append(dict(mode='case' if phase else 'routine',service=name,case=token()))
        info['rows'].append(r)
    send(req,[list(handles),requests])
    docs = get(req)
    intake_time = now()
    check(len(docs)==2)
    with db:
        for i,(r,j,doc) in enumerate(zip(info['rows'],jobs,docs)):
            r['instruction'] = doc
            r['at'] = intake_time
            different = {'contrast':j['mode']=='case','balanced':bool(stages[i][version+2]),
                         'aligned':False,'changed':True}[mode]
            selected, = (h for h in handles if (h!=doc['target']) == different)
            j['selected'] = selected
            db.execute('INSERT INTO plan VALUES(?,?,?,?,?,?)',
                       (r['task'],version,selected,j['mode'],j['service'],begin))
    with ExitStack() as stack:
        inbox,report = channel(stack,True)
        routes = {route:channel(stack,True) for route in ('case','routine')}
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
        import select
        channels = {v[0]:route for route,v in routes.items()}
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
            marked = (observed=='case') ^ (fault=='inverted')
            r['anchors']=[dict(root=r['root'],case_ref=jobs[i]['case'],confirmed_ns=now())] if marked else []
            doc = docs[i]
            r['orders']=[] if marked else [dict(root=r['root'],ticket=doc['ticket'],approved_ns=doc['asof_ns'])]
            send(peers[i],[scope(info,r),begin,jobs[i]['selected']])
        operations = receive('observation')
        # Freeze the service prefix first. Record the later descriptor checks
        # on their own clock instants rather than backdating those checks.
        info['cut']=now()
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
        tick = now()
        replies = guard.run(info,tick)
        issued = now()
        for i,r in enumerate(info['rows']):
            send(peers[i],dict(identity=scope(info,r),target=r['target'],tick=tick,
                               issued=issued,answers=replies[tasks[i]]))
        received = receive('received')
        return (dict(info=info,tick=tick,issued=issued,replies=replies),jobs,[received[0],received[1]])


def run(initiator,spec,db):
    a,b,fault,mode = spec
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
        values = [execute(initiator,handles,labels,tasks,sid,epoch,[a,b],fault,mode,v,guard,db)
                  for v in (1,2)]
        send(req,'finished')
        stamp,rows = get(req)
        check(len(rows)==4)
        with db:
            for dest,slot,(tx,result) in rows:
                db.execute('INSERT INTO readback VALUES(?,?,?,?,?,?)',(sid,tx,dest,slot,wire(result),stamp))
        a,b,c = zip(*values)
        return a,dict(cells=list(handles),jobs=b,session=sid),c


def main(smoke):
    with ExitStack() as stack:
        req,peer = channel(stack)
        req.settimeout(45)
        peer.settimeout(180)
        start(stack,requester,peer)
        peer.close()
        rng = random.SystemRandom()
        schedule = []
        def group():
            rows = [[p,q,s,rng.randrange(2),rng.randrange(2)]
                    for p,q,s in product(range(6),range(6),range(1,6))]
            rng.shuffle(rows)
            return rows
        for f,m in product(FAULTS,MODES):
            left,right = group(),group()
            schedule.extend([a,b,f,m] for a,b in zip(left,right))
        rng.shuffle(schedule)
        if smoke:
            schedule = [next(x for x in schedule if x[2:]==[f,m] and x[0][0]==p)
                        for f,m,p in product(FAULTS,MODES,range(6))]
        db = stack.enter_context(closing(sqlite3.connect('result.sqlite')))
        db.executescript("""CREATE TABLE plan(task,v,selected,mode,service,stamp,PRIMARY KEY(task,v));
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
            for f,obj in zip(files,run(req,spec,db)):
                f.write(wire(obj))
            if i%100==0:
                print(i,flush=True)
        send(req,'finish')
        check(get(req)=='sealed')
        db.executescript("""ATTACH DATABASE 'intake.sqlite' AS initial;
          CREATE TABLE orders AS SELECT * FROM initial.origin;
          DETACH DATABASE initial;""")
        for f in files:
            f.flush()
            os.fsync(f.fileno())


if __name__=='__main__':
    check(sys.argv[1:] in (['smoke'],['full']))
    main(sys.argv[1]=='smoke')
