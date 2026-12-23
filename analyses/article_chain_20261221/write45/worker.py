"""Linux trial. Diagnostic bytes only. No inputs from outside this synthetic grid."""
from contextlib import ExitStack, closing
import json
import os
from pathlib import Path
import random
import sqlite3
import subprocess
import sys
from time import perf_counter_ns as now
from uuid import uuid4

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
sys.path.insert(0,str(HERE.parent/'pool45'))
from common45 import AGE, check, digest, wire
from measure import work, record, uid, emit
from witness import observe, marker, NAMES
from design import grid

FILES = ('left.bin','right.bin')
RNG = random.SystemRandom()


def object_id(fd, salt):
    r = os.fstat(fd)
    return digest(wire([salt,r.st_dev,r.st_ino]))


def report(key, kind, token):
    return dict(key=key,kind=kind,object=token,at=now())


def issuer():
    with ExitStack() as stack:
        orders = stack.enter_context(open('owner.jsonl','xb'))
        refs = [stack.enter_context(open(name,'rb')) for name in FILES]
        emit(sys.stdout.buffer,'ready')
        for line in sys.stdin.buffer:
            key, salt = json.loads(line)
            dst = RNG.randrange(2)
            emit(orders,dict(key=key,target=dst,issued=now()))
            # Prepare opaque identities for both options before any message faults.
            ids = [object_id(f.fileno(),salt) for f in refs]
            check(ids[0]!=ids[1])
            emit(sys.stdout.buffer,[dst,ids,now()])


def observer():
    emit(sys.stdout.buffer,'ready')
    for line in sys.stdin.buffer:
        payload = json.loads(line)
        tick = now()
        answers = observe(*payload,tick,exercise=True)
        default = observe(*payload,tick)
        emit(sys.stdout.buffer,dict(tick=tick,answers=answers,default=default,issued=now()))


def child(stack, name):
    process = stack.enter_context(subprocess.Popen(
        [sys.executable,'-I','-B','-S',str(Path(__file__).resolve()),name],
        stdin=subprocess.PIPE,stdout=subprocess.PIPE))
    check(json.loads(process.stdout.readline())=='ready')
    return process


def call(p, req):
    emit(p.stdin,req)
    return json.loads(p.stdout.readline())


def store(fd, offset, raw):
    check(os.pwrite(fd,raw,offset)==len(raw))


def run(mode):
    rows = grid()
    RNG.shuffle(rows)
    if mode=='smoke':
        rows = rows[:16]
    layout = wire(rows)
    Path('grid.json').write_bytes(layout)
    print(digest(layout),flush=True)
    check(input()=='begin')
    with ExitStack() as stack:
        files = [stack.enter_context(open(name,'xb',buffering=0)) for name in FILES]
        for f in files:
            f.truncate(len(rows)*512)
        owner, evaluator = child(stack,'issuer'), child(stack,'observer')
        issued, applied = [stack.enter_context(open(n+'.jsonl','xb')) for n in ('issued','applied')]
        db = stack.enter_context(closing(sqlite3.connect(':memory:')))
        db.executescript('''CREATE TABLE source(k PRIMARY KEY,v);
        CREATE TABLE saved(tx PRIMARY KEY,value);
        CREATE TABLE zones(src,tx PRIMARY KEY,dst);''')
        session, boot, task, slot = uid(),uid(),uid(),uid()
        serial = 0

        def next_key():
            nonlocal serial
            serial += 1
            return [session,boot,task,uid(),serial,slot,serial]

        for index,(j,change,swap,fault,_) in enumerate(rows):
            key = next_key()
            salt = uuid4().hex
            page = [uid(),uid()]
            labels = [uid(),uid()]
            sequence = list(NAMES)
            RNG.shuffle(sequence)
            begin = now()
            target, tokens, signed = call(owner,[key,salt])
            dst = target ^ change
            fd = files[dst].fileno()
            grant = report(key,'order',tokens[target ^ (fault in ('bad_witness','shared'))])
            if fault=='absent':
                grant = None
            if fault=='foreign':
                grant['key'] = key[:3]+[uid()]+key[4:]
            order = labels[target ^ (fault in ('order','shared'))]
            pair = record([order,order],key,'order',now())
            with db:
                db.execute('DELETE FROM source')
                db.execute('INSERT INTO source VALUES(?,?)',page)
                op = work(db,j,page,key[3])
            offset = 512*index
            body = wire(dict(key=key,product=op['product']))
            check(len(body)<384)
            seen = now()
            store(fd, offset, body)
            output = report(key,'write',object_id(fd,salt))
            users = [labels[dst ^ (fault=='use')],labels[dst ^ (fault in ('use','split'))]]
            obs = dict(key=key,work=op,seen=seen,order=pair,use=record(users,key,'use',now()))
            result = call(evaluator,[obs,grant,output,begin])
            received = now()
            emit(issued,dict(obs=obs,grant=grant,output=output,tokens=tokens,labels=labels,
                             signed=signed,begin=begin,received=received,result=result))

            # A single writer. Register another generation, keeping the open object.
            active = next_key() if swap else key.copy()
            if swap:
                store(fd,offset+400,active[3].encode('ascii'))
            settled = now()
            writes = []
            for name in sequence:
                start = now()
                binding = key if name in ('before','direct_before') else active
                code = marker(result['answers'][name],key,binding,begin,received,start,exercise=True)
                if code:
                    store(fd,offset+384+NAMES.index(name),bytes([code]))
                writes.append(dict(name=name,start=start,end=now()))
            emit(applied,dict(current=active,settled=settled,writes=writes))
        for p in (owner,evaluator):
            p.stdin.close()
            check(p.wait(timeout=10)==0)
    print(len(rows),flush=True)


if __name__=='__main__':
    mode = sys.argv[1]
    if mode=='issuer':
        issuer()
    elif mode=='observer':
        observer()
    else:
        check(mode in ('smoke','full'))
        run(mode)
