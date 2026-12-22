"""Two local Linux workers, one passive consumer, isolated invented records."""
from contextlib import closing, ExitStack
from hashlib import sha256
from itertools import product
import json
import os
from pathlib import Path
import random
import socket
import sqlite3
import struct
import sys
import time
from time import monotonic_ns as now
from uuid import uuid4

sys.path.insert(0,str(Path(__file__).resolve().parent))
from observer import observe, scope, wire


def uid():
    return uuid4().hex


def check(ok):
    if not ok:
        raise ValueError('inconsistent observation')


def channel(stack, credentials=False):
    a,b = socket.socketpair(type=socket.SOCK_SEQPACKET)
    for fd in (a,b):
        stack.enter_context(fd)
        fd.settimeout(8)
    if credentials:
        a.setsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED,1)
    return a,b


def start(stack, fn, *args):
    pid = os.fork()
    if not pid:
        try:
            fn(*args)
        except BaseException:
            import traceback
            traceback.print_exc()
            os._exit(1)
        os._exit(0)
    def finish():
        check(os.waitpid(pid,0)[1] == 0)
    stack.callback(finish)
    return pid


def send(fd, obj):
    data = wire(obj)
    check(fd.send(data)==len(data))


def get(fd):
    return json.loads(fd.recv(16384))


def message(fd):
    fmt = '3i'
    data, headers, flags, _ = fd.recvmsg(4096, socket.CMSG_SPACE(struct.calcsize(fmt)))
    check(not flags and len(headers)==1)
    level, kind, value = headers[0]
    check((level,kind)==(socket.SOL_SOCKET,socket.SCM_CREDENTIALS))
    pid, _, _ = struct.unpack(fmt,value)
    return pid, json.loads(data)


def receiver(fd,n):
    with open('received.jsonl','xb') as file:
        for i in range(n):
            data = fd.recv(16384)
            msg = json.loads(data)
            check(len(msg['results'])==2)
            receipt = dict(accepted=now(),digest=sha256(data).hexdigest())
            file.write(wire(receipt))
            send(fd, receipt)
        file.flush()
        os.fsync(file.fileno())


def child(private, ready, common):
    with closing(sqlite3.connect('result.sqlite',timeout=6)) as db:
        send(ready,'ready')
        task,read,mode,delay = get(private)
        started = now()
        send(common,[read,'read',None])
        tx,page = get(private)
        arg = page[int(mode=='retain')]
        announced = now()
        send(common,[tx,'use',arg])
        # No acknowledgement from the observer, including the zero-delay case.
        if delay:
            time.sleep(delay/1000)
        begin = now()
        hit = db.execute('SELECT k FROM pages WHERE k=?',(arg,)).fetchone()
        target = None if hit else 'saved'
        found = hit[0] if hit else None
        with db:
            db.execute('INSERT INTO effects VALUES(?,?,?,?,?)',(tx,arg,found,target,begin))
        done = now()
        send(private,dict(task=task, read=read, use=tx, arg=arg,
                          started=started, announced=announced, begin=begin, done=done))


def run(plan, consumer):
    allowed,m0,m1,handoff,delay = plan
    orders = [dict(task=uid(), ticket=uid(), allowed=allowed, mode=m0, read=uid()),
              dict(task=uid(), ticket=None, allowed=None, mode=m1, read=uid())]
    random.SystemRandom().shuffle(orders)
    # This record of the intended jobs is kept away from the prefix.
    sid, epoch = uid(), uid()
    registration = dict(session=sid, epoch=epoch, approved=now(), ledger={}, entries=[], work={})
    timeline = registration['entries']
    tasks = {}
    raw = {}
    def instance(pid):
        return raw.setdefault(pid,uid())
    with ExitStack() as stack:
        inbox, common = channel(stack,True)
        for job in orders:
            task,tx = job['task'],job['read']
            reg = dict(root=uid(),job=uid(),sent=now(),ticket=job['ticket'],allowed=job['allowed'])
            timeline.append(dict(scope=scope(registration),source='D',key=tx,task=task,at=now()))
            ctrl, private = channel(stack)
            expected, ready = channel(stack,True)
            pid = start(stack,child,private,ready,common)
            private.close()
            ready.close()
            timeline.append(dict(scope=scope(registration),source='R',key=instance(pid),task=task,at=now()))
            reported, packet = message(expected)
            check(packet=='ready')
            timeline.append(dict(scope=scope(registration),source='K',key=instance(reported),task=task,at=now()))
            reg['started'] = now()
            registration['ledger'][task]=reg
            tasks[task]=ctrl
        for line in orders:
            send(tasks[line['task']],[line['task'],line['read'],line['mode'],delay])
        work = registration['work']
        def receive(expected):
            pid,(tx,step,arg) = message(inbox)
            check(step==expected)
            timeline.append(dict(scope=scope(registration),source='wire',instance=instance(pid),
                                 tx=tx,step=step,at=now()))
            return tx,arg
        for _ in orders:
            tx,arg = receive('read')
            check(tx not in work and arg is None)
            work[tx] = {}
        with closing(sqlite3.connect('file:result.sqlite?mode=ro', uri=True)) as db:
            for i,job in enumerate(orders):
                tx = orders[i ^ int(handoff)]['read']
                page = list(db.execute('SELECT k,v FROM pages ORDER BY k LIMIT 1').fetchone())
                work[tx].update(page=page,returned=now())
                send(tasks[job['task']],[tx,page])
        for _ in orders:
            tx,arg = receive('use')
            check(tx in work and 'arg' not in work[tx])
            work[tx].update(arg=arg,at=timeline[-1]['at'])
        tick = now()
        results = observe(registration,tick)
        packet = wire(dict(session=sid,tick=tick,results=results))
        issued = now()
        check(consumer.send(packet)==len(packet))
        ack = get(consumer)
        check(ack['digest']==sha256(packet).hexdigest())
        refs = {t:get(fd) for t,fd in tasks.items()}
        effects = {}
        with closing(sqlite3.connect('file:result.sqlite?mode=ro',uri=True)) as db:
            for tx in work:
                arg,found,saved,_ = db.execute('SELECT arg,found,saved,begin FROM effects WHERE tx=?',(tx,)).fetchone()
                hits = [found] if found else None
                inspected=now()
                effects[tx]=dict(input=arg,used=inspected,saved=bool(saved),hits=hits,target=saved,
                                 audit=dict(stamp=now(),argument=arg,found=hits,write=saved))
        return (dict(prefix=registration,tick=tick,issued=issued,results=results,ack=ack,
                     effects=effects,post=now()),dict(session=sid,orders=orders,workers=refs))


def main(smoke):
    modes=['lookup','retain']
    schedule=list(product(modes,modes,modes,[False,True],[0,5]))*(1 if smoke else 5)
    random.SystemRandom().shuffle(schedule)
    with closing(sqlite3.connect('result.sqlite')) as db:
        db.executescript("""CREATE TABLE pages(k PRIMARY KEY,v);
        INSERT INTO pages VALUES('alpha','first');
        CREATE TABLE effects(tx PRIMARY KEY,arg,found,saved,begin);""")
    raw=wire(schedule)
    with open('schedule.json','xb') as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    print(sha256(raw).hexdigest(),flush=True)
    check(input()=='begin')
    with ExitStack() as stack:
        src,dst=channel(stack)
        start(stack,receiver,dst,len(schedule))
        dst.close()
        issued=stack.enter_context(open('issued.jsonl','xb'))
        reference=stack.enter_context(open('reference.jsonl','xb'))
        for i, plan in enumerate(schedule,1):
            row,labels=run(plan,src)
            issued.write(wire(row))
            reference.write(wire(labels))
            if i%40==0:
                print(i,flush=True)
        for f in (issued,reference):
            f.flush()
            os.fsync(f.fileno())


if __name__=='__main__':
    check(sys.argv[1:] in (['smoke'],['full']))
    main(sys.argv[1]=='smoke')
