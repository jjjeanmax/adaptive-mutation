"""Two local consumers and a readback process. All objects are ephemeral fixtures."""
from contextlib import ExitStack, closing
from hashlib import sha256
from itertools import product
import fcntl
import json
import os
from pathlib import Path
import random
import sqlite3
import sys
import tempfile
from time import monotonic_ns as now

sys.path.insert(0,str(Path(__file__).resolve().parent))
from adapter import AGE, FAULTS, STEPS, PHASES, wire, estimate, decide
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


def worker(ctrl, ready, common, handles, labels, anchor):
    # Snapshot object identity by kernel fields, not by descriptor number.
    def name(fd):
        return labels[key(fd)]
    permit = None if anchor is None else os.dup(anchor)
    send(ready,'ready')
    sid,epoch,task,tx,slot,step,requested = get(ctrl)
    # Allocate the first available descriptor >=64 independently in each worker.
    dest = fcntl.fcntl(handles[requested],fcntl.F_DUPFD,64)
    initial = name(dest)
    original_number = dest
    start_ns = now()
    send(common,[tx,'read'])
    page = get(ctrl)
    local = operation(tx,step,page)
    prepared = now()
    send(common,[tx,'use',local,initial])
    data = ctrl.recv(16384)
    answer = json.loads(data)
    accepted = now()
    digest = sha256(data).hexdigest()
    send(ctrl,[tx,digest,accepted])
    # No final selection arrives until the controller receives the above ack.
    instruction = get(ctrl)
    command = now()
    if instruction=='alias':
        dest = os.dup(dest)
    elif instruction=='replace':
        alternate, = [fd for fd in handles.values() if name(fd)!=initial]
        os.dup2(alternate,dest)
    else:
        check(instruction=='keep')
    changed = now()
    record = wire([tx,local['product']])
    check(len(record)<512)
    actual = name(dest)
    reference = name(permit) if permit is not None else None
    checked = now()
    result = decide(answer,(sid,epoch,task,tx),local,initial,actual,reference,
                    accepted,checked,start_ns+AGE)
    computed = now()
    # The worker is single-threaded. Nothing can close or recycle dest here.
    begin = now()
    size = os.pwrite(dest,record,slot*512)
    done = now()
    check(size==len(record) and name(dest)==actual)
    send(ctrl,dict(tx=tx,task=task,start=start_ns,prepared=prepared,local=local,initial=initial,
                   accepted=accepted,digest=digest,command=command,changed=changed,actual=actual,
                   anchor=reference,same_number=dest==original_number,checked=checked,result=result,
                   initial_number=original_number,final_number=dest,
                   computed=computed,begin=begin,done=done))


def reader(fd,handles,labels):
    check(get(fd)=='readback')
    out = {}
    for h in handles.values():
        token = labels[key(h)]
        items = []
        for slot in (0,1):
            raw = os.pread(h,512,slot*512).rstrip(b'\x00')
            if raw:
                tx,value = json.loads(raw)
                check(wire([tx,value])==raw)
                items.append([slot,tx,value])
        out[token]=items
    send(fd,[out,now()])


def run(spec,db):
    a,b,x,y,fault = spec
    sid,epoch = uid(),uid()
    jobs = [dict(task=uid(),tx=uid(),cell=uid(),step=v) for v in (a,b)]
    for i,job in enumerate(jobs):
        job['requested'] = jobs[i ^ (x,y)[i]]['cell']
    launch = random.SystemRandom().sample(jobs,2)
    order = [j['task'] for j in launch]
    with ExitStack() as stack:
        handles = {j['cell']:stack.enter_context(tempfile.TemporaryFile(dir='.')).fileno()
                   for j in jobs}
        labels = {key(v):k for k,v in handles.items()}
        check(len(labels)==2)
        approved = now()
        with db:
            for j in jobs:
                db.execute('INSERT INTO owner VALUES(?,?,?,?)',(sid,j['task'],j['cell'],approved))
        p = dict(session=sid,epoch=epoch,approved=approved,ledger={},entries=[],work={})
        instances,control = {},{}
        def instance(pid):
            return instances.setdefault(pid,uid())
        req,reader_fd = channel(stack)
        start(stack,reader,reader_fd,handles,labels)
        reader_fd.close()
        inbox,common = channel(stack,True)
        log = p['entries']
        for j in launch:
            task,tx = j['task'],j['tx']
            other = next(k for k in jobs if k['task']!=task)
            entry = dict(job=uid(),root=uid())
            for kind in ('order','ownership'):
                wrong = fault in ('copies','all_wrong') or (fault=='disagree' and kind=='order')
                entry[kind] = (None if fault=='missing' and kind=='order' else
                    dict(session=sid,epoch=epoch,task=task,root=entry['root'],
                         cell=(other if wrong else j)['cell'],issued=approved,available=now()))
            entry['sent'] = now()
            log.append(dict(scope=scope(p),source='D',key=tx,task=task,at=now()))
            ctrl,private = channel(stack)
            expected,ready = channel(stack,True)
            enrolled = (other if fault in ('wrong_anchor','all_wrong') else j)['cell']
            anchor = None if fault=='no_anchor' else handles[enrolled]
            pid = start(stack,worker,private,ready,common,handles,labels,anchor)
            private.close()
            ready.close()
            log.append(dict(scope=scope(p),source='R',key=instance(pid),task=task,at=now()))
            reported, packet = message(expected)
            check(packet=='ready' and reported==pid)
            log.append(dict(scope=scope(p),source='K',key=instance(reported),at=now(),
                            task=other['task'] if fault=='registration' else task))
            entry['started'] = now()
            p['ledger'][task]=entry
            control[tx]=ctrl
        if fault=='peer':
            first,second = (p['ledger'][t] for t in order)
            first['order'].update(task=order[1],root=second['root'])
        for j in launch:
            send(control[j['tx']],[sid,epoch,j['task'],j['tx'],jobs.index(j),j['step'],j['requested']])
        for _ in jobs:
            pid,(tx,step) = message(inbox)
            check(step=='read' and tx in control and tx not in p['work'])
            log.append(dict(scope=scope(p),source='wire',step=step,tx=tx,instance=instance(pid),at=now()))
            p['work'][tx] = {}
        for tx in control:
            page = ['alpha','first']
            p['work'][tx].update(page=page,returned=now())
            send(control[tx],page)
        for _ in jobs:
            pid,(tx,step,raw,cell) = message(inbox)
            check(step=='use' and 'at' not in p['work'][tx])
            if fault=='operation':
                raw = operation(tx,'find' if raw['arg']=='first' else 'save',raw['page'])
            log.append(dict(scope=scope(p),source='wire',step=step,tx=tx,instance=instance(pid),at=now()))
            p['work'][tx].update(at=log[-1]['at'],evidence=raw,arg=raw['arg'],target=cell)
        tick = now()
        estimates, issued, sent = {},{},{}
        for tx,fd in control.items():
            answer = estimate(p,tx,tick,AGE)
            estimates[tx]=answer
            raw=wire(answer)
            issued[tx]=now()
            check(fd.send(raw)==len(raw))
            sent[tx]=now()
        decoded,release = {},{}
        for tx,fd in control.items():
            ref,digest,accepted = get(fd)
            decoded[tx]=now()
            check(ref==tx and digest==sha256(wire(estimates[tx])).hexdigest() and accepted<decoded[tx])
        for tx,fd in control.items():
            release[tx]=now()
            send(fd,fault if fault in ('alias','replace') else 'keep')
        receipts = {tx:get(fd) for tx,fd in control.items()}
        send(req,'readback')
        content,stamp = get(req)
        check(set(content)==set(handles))
        with db:
            for cell,items in content.items():
                for slot,tx,value in items:
                    db.execute('INSERT INTO readback VALUES(?,?,?,?,?,?)',
                               (sid,cell,slot,tx,wire(value),stamp))
        return (dict(prefix=p,tick=tick,estimates=estimates,issued=issued,sent=sent,
                     decoded=decoded,release=release),
                dict(session=sid,jobs=jobs,launch=order),dict(session=sid,receipts=receipts))


def main(smoke):
    schedule = list(product(STEPS,STEPS,(0,1),(0,1),FAULTS))
    rng = random.SystemRandom()
    rng.shuffle(schedule)
    if smoke:
        schedule = [next(x for x in schedule if x[-1]==f) for f in FAULTS]
    with closing(sqlite3.connect('result.sqlite')) as db, ExitStack() as stack:
        db.executescript("""CREATE TABLE owner(sid,task PRIMARY KEY,cell UNIQUE,stamp);
          CREATE TABLE readback(sid,cell,slot,tx PRIMARY KEY,value,stamp);""")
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
