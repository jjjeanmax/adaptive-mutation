"""Synthetic order issuer. Knows neither the file consumer choice nor the sink draw."""
from hashlib import sha256
from itertools import product
import json
import os
from pathlib import Path
import re
import secrets
import sys
import time
from uuid import uuid4

UUID4 = re.compile(r'[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}')
CLOCK = time.perf_counter_ns if sys.platform == 'win32' else time.monotonic_ns
COORD = ('index','slot','session','task','version')


def require(ok):
    if not ok:
        raise ValueError('bad order')


def parse(items):
    result = dict(items)
    require(len(items)==len(result))
    return result


def encode(row):
    return (json.dumps(row,separators=(',',':'))+'\n').encode('ascii')


def serve():
    os.umask(0o077)
    routes = list(product(('local','review'),repeat=4))*16
    secrets.SystemRandom().shuffle(routes)
    plan = Path('orders.jsonl')
    with plan.open('xb') as f:
        for i,route in enumerate(routes):
            f.write(encode(dict(index=i,route=route)))
        f.flush()
        os.fsync(f.fileno())
    pin = sha256(plan.read_bytes()).hexdigest()
    sys.stdout.buffer.write(encode(dict(orders_sha256=pin)))
    sys.stdout.buffer.flush()
    seen = set()

    def reserve(value):
        require(type(value) is str and UUID4.fullmatch(value) and value not in seen)
        seen.add(value)
        return value

    with Path('journal.jsonl').open('xb') as journal:
        previous = 0
        count = 0
        while raw := sys.stdin.buffer.readline(1025):
            require(len(raw)<=1024 and raw.endswith(b'\n') and count<2048)
            row = json.loads(raw.decode('ascii'),object_pairs_hook=parse)
            launch = count%2==0
            index,slot = divmod(count//2,4)
            fields = set(COORD) | {'nonce','op'}
            if not launch:
                fields |= {'root','job','process'}
            require(type(row) is dict and set(row)==fields and
                    all(type(row[k]) is int for k in ('index','slot','version')) and
                    (row['index'],row['slot'],row['version'])==(index,slot,1+slot//2))
            reserve(row['nonce'])
            if launch:
                require(row['op']=='issue')
                if slot==0:
                    session,tasks = reserve(row['session']),[]
                if slot<2:
                    tasks.append(reserve(row['task']))
                require(row['session']==session and row['task']==tasks[slot%2])
                root,job = reserve(uuid4().hex),reserve(uuid4().hex)
                order = {k:row[k] for k in COORD}
                ticket = reserve(uuid4().hex) if routes[index][slot]=='local' else None
                answer = dict(row,root=root,job=job,ticket=ticket)
            else:
                require(row['op']=='confirm' and row['root']==root and row['job']==job
                        and {k:row[k] for k in COORD}==order)
                reserve(row['process'])
                answer = dict(row,case_ref=reserve(uuid4().hex) if ticket is None else None)
            count += 1
            stamp = CLOCK()
            require(stamp>previous)
            previous = stamp
            payload = encode(dict(answer,seq=count,local_ns=stamp))
            journal.write(payload)
            journal.flush()
            sys.stdout.buffer.write(payload)
            sys.stdout.buffer.flush()
        require(count==2048 and sha256(plan.read_bytes()).hexdigest()==pin)
        os.fsync(journal.fileno())


if __name__=='__main__':
    try:
        require(len(sys.argv)==1)
        serve()
    except (ValueError,TypeError,OSError,RecursionError):
        raise SystemExit(1) from None
