"""Source, temporary service and SQLite recipient on registered guests."""
from pathlib import Path
import hashlib
import json
import os
import secrets
import sys
from time import perf_counter_ns as now
sys.path.insert(0,str(Path(__file__).resolve().parent))
import stock
import layout
from layout import N, schedule
from client import Client
from sink import Sink, check, encode


def digest(b):
    return hashlib.sha256(b).hexdigest()


def serve(role, stream, send):
    api = None
    if role=='source':
        seed = secrets.randbits(128)
        groups = json.loads(Path("allocation.json").read_bytes())
        assignments = list(schedule(seed, groups))
        raw = encode(dict(seed=seed))+b''.join(map(encode,assignments))
        with open('truth.jsonl','xb') as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        send(dict(plan=digest(raw)))
    elif role=='recorder':
        api = Sink('recipient.sqlite')
        groups = stock.create(api.writer, layout)
        raw = encode(groups)
        with open("allocation.json", "xb") as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        snapshot = digest(Path("recipient.sqlite").read_bytes())
        send(dict(stock=digest(raw), snapshot=snapshot))
    phases = {'source':['next'], 'service':['prepare','check','apply']+['step']*4,
              'recorder':['reserve','accept']+['receipt']*4}[role]
    seen = set()
    index = step = 0
    try:
        for msg in stream:
            ticket,kind = msg['ticket'],msg['kind']
            check(ticket not in seen and index<N and phases[step]==kind)
            seen.add(ticket)
            if role=='source':
                ref = assignments[index]
                scope = ref['identity']
                ans = {k:ref[k] for k in ('grant','seed','job','policy','distorted')}
            else:
                if step==0:
                    scope = msg['identity']
                check(scope==msg['identity'])
                if role=='service':
                    if kind=='prepare':
                        if api:
                            api.close()
                        api = Client()
                        ans = api.prepare(scope['operation'],msg['job'])
                    elif kind=='check':
                        ans = dict(active=not api.applied,version=api.version,latency=api.base)
                    elif kind=='apply':
                        ans = api.apply(msg['action'],msg['version'])
                    else:
                        ans = api.step(msg['slot'])
                elif kind=='reserve':
                    box = msg['box']
                    ans = api.reserve(scope,box)
                    ans["ledger"] = stock.read(api.reader, box)
                elif kind=='accept':
                    frame = msg['frame']
                    check(frame['identity']==scope and frame['answer']['phases'])
                    ans = dict(sha=digest(encode(frame)))
                else:
                    check(msg['box']==box)
                    ans = api.put(scope,box,msg['observed'])
            send(dict(identity=scope,ticket=ticket,kind=kind,stamp=now(),answer=ans))
            step += 1
            if step==len(phases):
                step=0
                index+=1
        check(index==N and step==0)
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
        serve(role,map(json.loads,sys.stdin.buffer),reply)
        os.fsync(journal.fileno())
