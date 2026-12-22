"""Two local consumers and a readback process. All objects are ephemeral fixtures."""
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
from time import monotonic_ns as now

sys.path.insert(0,str(Path(__file__).resolve().parent))
from adapter import AGE, FAULTS, STEPS, PHASES, wire, assess, deliver
from enrolled import channel, start, send, get, message, uid, check, scope


def key(fd):
    s = os.fstat(fd)
    return (s.st_dev,s.st_ino)


def operation(tx,step,page):
    a,b = page
    payload = dict(page=page,arg=a,source='inside',channel=None)
    if step=='list':
        payload.update(field='items',source='outside',product=list({a:b}))
    elif step=='right':
        payload.update(field='access',product=[a in {a}])
    elif step=='zone':
        payload.update(field='channel',source='peer',channel=tx,product=['peer',tx,'store'])
    elif step=='find':
        payload.update(field='content',product=['match',next(x for x in page if x==a)])
    elif step=='save':
        payload.update(field='content',arg=b,product=['copy',b])
    else:
        raise ValueError('unknown work')
    return payload


def worker(private, common, handles, labels):
    identity, target, step, slot, registered = get(private)
    started = now()
    dest = os.dup(handles[target])
    actual = labels[key(dest)]
    tx = identity[3]
    local = operation(tx,step,['alpha','first'])
    prepared = now()
    send(common,[identity,actual,local])
    raw = private.recv(16384)
    packet = json.loads(raw)
    accepted = now()
    digest = sha256(raw).hexdigest()
    check(labels[key(dest)]==actual)
    times = []
    def stamp():
        times.append(now())
        return times[0]
    answers = deliver(packet,identity,actual,registered,AGE,active=True,clock=stamp)
    applied = now()
    size = 512
    data = wire([tx,local['product']])
    check(len(data)<size)
    check(os.pwrite(dest,data,slot*size)==len(data))
    written = now()
    send(private,[tx,digest,answers,written])
    # Only now is the existence of a second delivery revealed to the worker.
    extra = get(private)
    additional = None
    if extra is not None:
        # If the first write already went to the peer, this is a second
        # delivery to that peer. The distinct slot preserves both effects.
        check(extra in handles)
        check(os.pwrite(handles[extra],data,(slot+2)*size)==len(data))
        additional = now()
    send(private,dict(identity=identity,start=started,prepared=prepared,accepted=accepted,
                      checked=times[0],applied=applied,written=written,additional=additional))


def reader(fd, handles, labels):
    check(get(fd)=='readback')
    rows = []
    for h in handles.values():
        for slot in range(4):
            raw = os.pread(h,512,slot*512).rstrip(b'\x00')
            if raw:
                tx,value = json.loads(raw)
                check(wire([tx,value])==raw)
                rows.append([labels[key(h)],slot,tx,value])
    send(fd,[rows,now()])


def receiver(inbox, ctrl, enrolled, acl, anchors, registered, fault):
    pending = {}
    for _ in range(2):
        pid,(identity,target,local) = message(inbox)
        arrived = now()
        expected,private = enrolled[pid]
        check(expected==identity and pid not in pending)
        grant = dict(identity=expected,target=target,effective=registered,seen=now(),
                     allowed=(expected[-1],target) in acl)
        pending[pid]=(target,local,arrived,grant)
    log = {}
    for pid,(target,local,arrived,grant) in pending.items():
        identity,private = enrolled[pid]
        if fault=='missing':
            grant = None
        if fault=='stale':
            grant = dict(grant,identity=[identity[0],uid(),*identity[2:]])
        if fault=='foreign':
            grant, = [v[-1] for k,v in pending.items() if k!=pid]
        anchor = anchors[identity[-1]]
        tick = now()
        answers = assess(identity,target,local,anchor,grant,registered,arrived,tick,AGE)
        packet = dict(identity=identity,target=target,answers=answers,tick=tick,finished=now())
        send(private,packet)
        log[identity[3]] = dict(packet=packet,local=local,anchor=anchor,arrived=arrived,grant=grant)
    send(ctrl,log)


def run(spec,db):
    a,b,x,y,fault = spec
    sid,epoch = uid(),uid()
    jobs = [dict(task=uid(),tx=uid(),cell=uid(),step=step,actor=uid()) for step in (a,b)]
    acl,anchors,choices = [],{},{}
    for i,j in enumerate(jobs):
        actor = j['actor']
        anchors[actor] = jobs[i ^ (fault in ('anchor','common'))]['cell']
        choices[actor] = jobs[i ^ (x,y)[i]]['cell']
        acl.append((actor,jobs[i ^ (fault in ('service','common'))]['cell']))
        if fault in ('broad','delegate','extra_broad'):
            acl.append((actor,jobs[1-i]['cell']))
    with ExitStack() as stack:
        handles = {j['cell']:stack.enter_context(tempfile.TemporaryFile(dir='.')).fileno()
                   for j in jobs}
        labels = {key(v):k for k,v in handles.items()}
        check(len(labels)==2)
        registered = now()
        with db:
            for j in jobs:
                db.execute('INSERT INTO owner VALUES(?,?,?,?,?)',
                           (sid,j['task'],j['cell'],int(fault in ('delegate','unreported')),registered))
            db.executemany('INSERT INTO rights VALUES(?,?,?)',[(sid,*entry) for entry in acl])
        rights = set(db.execute('SELECT actor,cell FROM rights WHERE sid=?',(sid,)))
        req,peer = channel(stack)
        start(stack,reader,peer,handles,labels)
        peer.close()
        inbox,common = channel(stack,True)
        workers = {}
        launch = random.SystemRandom().sample([0,1],2)
        for i in launch:
            j = jobs[i]
            private,child = channel(stack)
            pid = start(stack,worker,child,common,handles,labels)
            child.close()
            identity = [sid,epoch,j['task'],j['tx'],j['actor']]
            workers[pid]=(identity,private)
        log,control = channel(stack)
        start(stack,receiver,inbox,control,workers,rights,anchors,registered,fault)
        control.close()
        for i,(identity,private) in zip(launch,workers.values()):
            send(private,[identity,choices[identity[-1]],jobs[i]['step'],i,registered])
        issued = get(log)
        receipts = {}
        for identity,private in workers.values():
            tx,digest,answers,written = get(private)
            check(tx==identity[3] and digest==sha256(wire(issued[tx]['packet'])).hexdigest())
            receipts[tx]=dict(digest=digest,answers=answers,written=written,ack=now())
        for i,(identity,private) in zip(launch,workers.values()):
            receipts[identity[3]]['release']=now()
            send(private,jobs[1-i]['cell'] if fault in ('extra','extra_broad') else None)
        for identity,private in workers.values():
            receipts[identity[3]]['trace']=get(private)
        send(req,'readback')
        content,stamp = get(req)
        with db:
            for cell,slot,tx,value in content:
                db.execute('INSERT INTO readback VALUES(?,?,?,?,?,?)',
                           (sid,cell,slot,tx,wire(value),stamp))
        return (dict(session=sid,epoch=epoch,registered=registered,issued=issued),
                dict(session=sid,jobs=jobs,launch=launch),dict(session=sid,receipts=receipts))


def main(smoke):
    schedule = list(product(STEPS,STEPS,(0,1),(0,1),FAULTS))
    rng = random.SystemRandom()
    rng.shuffle(schedule)
    if smoke:
        schedule = [next(x for x in schedule if x[-1]==f) for f in FAULTS]
    with closing(sqlite3.connect('result.sqlite')) as db, ExitStack() as stack:
        db.executescript("""CREATE TABLE owner(sid,task PRIMARY KEY,cell UNIQUE,delegated,stamp);
          CREATE TABLE rights(sid,actor,cell,PRIMARY KEY(actor,cell));
          CREATE TABLE readback(sid,cell,slot,tx,value,stamp,PRIMARY KEY(tx,slot));""")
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
            if i%300==0:
                print(i,flush=True)
        for f in files:
            f.flush()
            os.fsync(f.fileno())


if __name__=='__main__':
    check(sys.argv[1:] in (['smoke'],['full']))
    main(sys.argv[1]=='smoke')
