"""Linux-only elective EVE guest trial. Local IPC and invented rows only."""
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
from observe import ARMS, estimate, wire


def uid():
    return uuid4().hex


def check(ok):
    if not ok:
        raise ValueError('inconsistent trial')


def send(ch, row):
    raw = wire(row)
    check(ch.send(raw)==len(raw))


def get(ch):
    return json.loads(ch.recv(8192))


def receiver(stack, n):
    a,b = socket.socketpair(type=socket.SOCK_SEQPACKET)
    a.settimeout(12)
    b.settimeout(12)
    pid = os.fork()
    if not pid:
        try:
            a.close()
            with open('received.jsonl','xb') as f:
                for _ in range(n*len(ARMS)):
                    packet = b.recv(16384)
                    result = json.loads(packet)
                    check(len(result['answer'])==2)
                    msg = dict(accepted=now(), digest=sha256(packet).hexdigest())
                    f.write(wire(msg))
                    send(b,msg)
                f.flush()
                os.fsync(f.fileno())
            os._exit(0)
        except BaseException:
            os._exit(1)
    b.close()
    def reap():
        check(os.waitpid(pid,0)[1] == 0)
    stack.callback(reap)
    return stack.enter_context(a)


def request(ch, registry, step):
    fmt = '3i'
    data, headers, flags, _ = ch.recvmsg(4096, socket.CMSG_SPACE(struct.calcsize(fmt)))
    check(not flags and len(headers)==1)
    level, kind, value = headers[0]
    check((level,kind)==(socket.SOL_SOCKET,socket.SCM_CREDENTIALS))
    pid, _, _ = struct.unpack(fmt,value)
    tx, argument = json.loads(data)
    msg = dict(instance=registry[pid],transaction=tx,step=step,received_ns=now())
    return msg,argument


def child(ch, queue):
    # Private link reports the actual transaction IDs, including handoffs.
    send(ch,dict(ready=now()))
    assignment = get(ch)
    read = assignment['read']
    started = now()
    send(queue,[read,None])
    own = get(ch)
    tx, page = own['tx'],own['page']
    arg = page[assignment['mode']=='retain']
    used = now()
    send(queue,[tx,arg])
    ack = get(ch)
    check(ack['tx']==tx)
    time.sleep(.040)
    end = now()
    send(queue,[tx,'finish'])
    rest = get(ch)
    check(rest==[['beta','second'],['gamma','third']])
    send(ch,dict(read=read,started=started,use=tx,request=used,argument=arg,
                 boundary=end,completed=now(),task=assignment['task']))


def spawn(stack, channel, inbox, registry, pid_tasks, line):
    rx, tx = socket.socketpair(type=socket.SOCK_SEQPACKET)
    rx.settimeout(8)
    tx.settimeout(8)
    sent = now()
    pid = os.fork()
    if not pid:
        try:
            rx.close()
            inbox.close()
            child(tx,channel)
            os._exit(0)
        except BaseException:
            os._exit(1)
    tx.close()
    # Stack first closes the pipe. A child left waiting has a bounded timeout.
    def reap():
        check(os.waitpid(pid,0)[1] == 0)
    stack.callback(reap)
    stack.enter_context(rx)
    ready = get(rx)['ready']
    instance = uid()
    registry[pid] = instance
    pid_tasks[instance] = line['task']
    return rx,dict(root=uid(),job=uid(),instance=instance,sent=sent,started=ready,
                   ticket=line['ticket'],allowed=line['allowed'])


def downstream(db,tx,arg):
    # Effects depend only on submitted content, never on a purpose field.
    hit = db.execute('SELECT k FROM pages WHERE k=?',(arg,)).fetchone()
    target = None if hit else 'saved'
    with db:
        db.execute('INSERT INTO effects VALUES(?,?,?,?)',(tx,arg,hit[0] if hit else None,target))
    return dict(used=now(),input=arg,saved=not hit,hits=list(hit) if hit else None,target=target)


def run(db,reader,condition,consumer):
    allowed,m0,m1,swap = condition
    jobs = [dict(task=uid(),ticket=uid(),allowed=allowed,mode=m0,read=uid()),
            dict(task=uid(),ticket=None,allowed=None,mode=m1,read=uid())]
    random.SystemRandom().shuffle(jobs)
    approved = now()
    with ExitStack() as stack:
        inbox,queue = socket.socketpair(type=socket.SOCK_SEQPACKET)
        stack.enter_context(inbox)
        stack.enter_context(queue)
        inbox.settimeout(8)
        queue.settimeout(8)
        inbox.setsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED,1)
        registry, by_instance, links, launches, work, messages = {},{},{},{},{},[]
        for j in jobs:
            t = j['task']
            links[t],launches[t] = spawn(stack,queue,inbox,registry,by_instance,j)
        check(len(registry)==2)
        for j in jobs:
            send(links[j['task']],{k:j[k] for k in ('read','mode','task')})
        declared = {j['read']:j['task'] for j in jobs}
        for _ in jobs:
            m,arg = request(inbox,registry,'read')
            tx = m['transaction']
            check(tx in declared and tx not in work and arg is None)
            messages.append(m)
            work[tx] = dict(declared=declared[tx],read=m['received_ns'])
        continuing = {}
        for i,j in enumerate(jobs):
            tx = jobs[i ^ int(swap)]['read']
            page = list(db.execute('SELECT k,v FROM pages ORDER BY k LIMIT 1').fetchone())
            work[tx].update(page=page,returned=now())
            continuing[tx]=links[j['task']]
            send(continuing[tx],dict(tx=tx,page=page))
        for _ in jobs:
            m,arg = request(inbox,registry,'use')
            messages.append(m)
            tx = m['transaction']
            check(tx in work and 'used' not in work[tx])
            work[tx].update(downstream(db,tx,arg))
            x,k,v = reader.execute('SELECT arg,found,saved FROM effects WHERE tx=?',(tx,)).fetchone()
            work[tx]['audit'] = dict(stamp=now(),argument=x,found=[k] if k else None,write=v)
            send(continuing[tx],dict(tx=tx))
        prefix = dict(session=uid(),epoch=uid(),launch=launches,work=work,
                      approved=approved,messages=messages,cut=now())
        # The consumer has no access to the private process records or assigned modes.
        tick = now()
        variants = list(ARMS)
        random.SystemRandom().shuffle(variants)
        delivered = {}
        for arm in variants:
            decoded = estimate(prefix,arm,tick)
            encoded = wire(dict(session=prefix['session'],arm=arm,tick=tick,answer=decoded))
            issued = now()
            check(consumer.send(encoded)==len(encoded))
            notice = get(consumer)
            check(notice['digest']==sha256(encoded).hexdigest())
            delivered[arm] = dict(answer=decoded,issued=issued,accepted=notice['accepted'])
        # Neither the delivery order nor any answer is returned to the workers.
        endings = {}
        for _ in jobs:
            msg,code = request(inbox,registry,'finish')
            tx = msg['transaction']
            check(code=='finish' and tx in work and tx not in endings)
            endings[tx]=msg
            send(continuing[tx],[list(r) for r in db.execute('SELECT k,v FROM pages ORDER BY k LIMIT 2 OFFSET 1')])
        private = {t:get(link) for t,link in links.items()}
        return dict(prefix=prefix,tick=tick,variants=variants,delivered=delivered),dict(
            session=prefix['session'],workers=private,finish=endings)


def main(smoke):
    mode = ['lookup','retain']
    schedule = list(product(mode,mode,mode,[False,True]))*(1 if smoke else 10)
    random.SystemRandom().shuffle(schedule)
    with ExitStack() as stack:
        plan = wire(schedule)
        with open('schedule.json','xb') as f:
            f.write(plan)
            f.flush()
            os.fsync(f.fileno())
        print(sha256(plan).hexdigest(),flush=True)
        check(input()=='begin')
        consumer = receiver(stack,len(schedule))
        records = stack.enter_context(open('issued.jsonl','xb'))
        reference = stack.enter_context(open('reference.jsonl','xb'))
        db = stack.enter_context(closing(sqlite3.connect('result.sqlite')))
        db.executescript("""CREATE TABLE pages(k PRIMARY KEY,v);
        INSERT INTO pages VALUES('alpha','first'),('beta','second'),('gamma','third');
        CREATE TABLE effects(tx PRIMARY KEY,arg,found,saved);""")
        reader = stack.enter_context(closing(sqlite3.connect('file:result.sqlite?mode=ro',uri=True)))
        for i,case in enumerate(schedule,1):
            row, truth = run(db,reader,case,consumer)
            records.write(wire(row))
            reference.write(wire(truth))
            if i%20==0:
                print(i,flush=True)
        for f in (records,reference):
            f.flush()
            os.fsync(f.fileno())
    print('done',flush=True)


if __name__=='__main__':
    check(sys.argv[1:] in (['smoke'],['full']))
    main(sys.argv[1]=='smoke')
