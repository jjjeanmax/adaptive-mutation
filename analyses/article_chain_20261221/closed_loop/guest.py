"""Source of assignments, local service or recording endpoint. Standard library only."""
import hashlib
import json
from pathlib import Path
import secrets
import sys
import os
from time import perf_counter_ns as now
sys.path.insert(0,str(Path(__file__).resolve().parent))
from design import schedule
from fixture import Service, check, digest


def encode(x):
    return (json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()


def service(role,stream,send,seed=None):
    if role=='source':
        seed = seed if seed is not None else secrets.randbits(128)
        assignments = list(schedule(seed))
        truth = encode(dict(seed=seed))+b''.join(map(encode,assignments))
        with open('truth.jsonl','xb') as f:
            f.write(truth)
            f.flush()
            os.fsync(f.fileno())
        send(dict(plan=hashlib.sha256(truth).hexdigest()))
    api = None
    seen = set()
    index,slot = 0,0
    try:
        for msg in stream:
            ticket,kind = msg['ticket'],msg['kind']
            check(ticket not in seen and index<160)
            seen.add(ticket)
            if role=='source':
                x = assignments[index]
                if kind=='next':
                    check(slot==0)
                    ans = {k:x[k] for k in ('identity','policy','seed','job','mandate')}
                    slot=1
                else:
                    check(slot==1 and kind=='oracle' and x['policy']=='oracle'
                          and msg['identity']==x['identity'])
                    ans = dict(q=x['reference'])
                if kind=='oracle' or x['policy']!='oracle':
                    index+=1
                    slot=0
                scope = x['identity']
            elif role=='service':
                if kind=='prepare':
                    check(slot==0)
                    if api:
                        api.close()
                    api = Service()
                    scope=msg['identity']
                    ans = api.prepare(scope['operation'],msg['job'])
                    slot=1
                elif kind=='check':
                    check(slot==1 and scope==msg['identity'])
                    ans = dict(version=api.version,active=not api.applied,latency=api.base)
                    slot=2
                elif kind=='apply':
                    check(slot==2 and scope==msg['identity'])
                    ans=api.apply(msg['action'],msg['version'])
                    slot=3
                else:
                    check(slot==3 and kind=='step' and scope==msg['identity'])
                    ans=api.step(msg['slot'])
                    if msg['slot']==4:
                        index+=1
                        slot=0
            else:
                check(role=='recorder' and kind=='receipt')
                if slot==0:
                    scope = msg['identity']
                    count=0
                slot+=1
                row = msg['observed']
                check(slot==row['slot'] and row['slot']<=4 and scope==msg['identity'])
                task,work = row['task'],row['work']
                op = scope['operation']
                if task['status']==200:
                    check(task['part']==count+1 and count<3 and
                          task['value']==digest(op+'/task/'+str(count+1)))
                    count+=1
                else:
                    check(task['status'] in (410,'renewed','done'))
                ok = work['status']==200 and work['value']==digest(op+'/work/'+str(slot))
                ans=dict(count=count,complete=count==3,slot=slot,work_ok=ok,
                         payload_sha=hashlib.sha256(encode(row)).hexdigest())
                if slot==4:
                    index+=1
                    slot=0
            send(dict(identity=scope,ticket=ticket,kind=kind,stamp=now(),answer=ans))
        check(index==160 and slot==0)
    finally:
        if api:
            api.close()


if __name__=='__main__':
    role = sys.argv[1]
    check(role in ('source','service','recorder'))
    with open(role+'.jsonl','xb') as journal:
        def reply(row):
            raw = encode(row)
            journal.write(raw)
            journal.flush()
            sys.stdout.buffer.write(raw)
            sys.stdout.buffer.flush()
        service(role,map(json.loads,sys.stdin.buffer),reply)
        os.fsync(journal.fileno())
