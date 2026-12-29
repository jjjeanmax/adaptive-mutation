"""One new held-pair timing experiment on existing immutable documents."""
from pathlib import Path
import random
import sqlite3
import struct
import sys
import json
from time import perf_counter_ns as clock
from hashlib import sha256
import itertools

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import live332 as base
import phase_bound_result as f

FILES = base.CODE + (HERE/'PLAN332B.md',HERE/'live332b.py',HERE/'score332b.py',
                     base.LAB/'phase_bound_result.py',HERE/'seal332.json')


def invoke(conn,jid,arm,previous,actual):
    box = f.Receiver(actual) if arm else None
    seen = clock()
    prep = None
    if arm and previous is not None:
        prepare = base.m.prepare if arm==1 else f.bind
        prep = prepare(previous,seen,seen+10**9)
        if prep is None:
            raise ValueError('bad input')
    prepared = clock()
    t0 = clock()
    if arm:
        if arm==1:
            answer = f.Forecast(*base.decide(prep,actual,t0,1))
        else:
            answer = f.select(prep,actual,t0,clock())
        issued = clock()
        box.receive(actual,answer)
        registered = clock()
    else:
        issued = registered = 0
    read = clock()
    payload, = conn.execute('select raw from inputs where doc=?',(actual.scope.document,)).fetchone()
    rows = struct.iter_unpack('<III',payload)
    first = next(rows)
    used = clock()
    data = [base.consume(actual,r) for r in itertools.chain((first,),rows)]
    saved = struct.pack('<%dq'%len(data),*data)
    return (jid,arm,seen,prepared,t0,issued,registered,read,used,
            base.json_bytes([box.forecast] if box else []),sha256(saved).digest())


def as_tuple(x):
    return tuple(map(as_tuple,x)) if type(x) is list else x


def program(raw):
    if raw is None:
        return None
    scope,order,trees,result = as_tuple(raw)
    return base.m.Program(base.m.Scope(*scope),order,trees,result)


def run(root):
    root = root.resolve(strict=True)
    if root.drive.upper()!='G:':
        raise ValueError('need G')
    archive = root/'measurements.sqlite'
    if base.digest(archive)!=json.loads((HERE/'seal332.json').read_text('utf8'))['files'][archive.name]:
        raise ValueError('archive')
    source = sqlite3.connect(archive.as_uri()+'?mode=ro',uri=True)
    source.execute('pragma temp_store=memory')
    target = root/'delivery.sqlite'
    target.touch(exist_ok=False)
    sink = sqlite3.connect(target)
    sink.execute('pragma temp_store=memory')
    sink.execute('create table delivery(j,a,s,p,t,i,r,b,u,d,h,primary key(j,a))')
    rng = random.Random(7733202)
    jobs = list(source.execute('select j,pair from stimulus order by j'))
    rng.shuffle(jobs)
    trace = sha256()
    for jid,record in jobs:
        left,right = json.loads(record)
        actual = program(right)
        previous = actual if left==right else program(left)
        arms = [0,1,2]
        rng.shuffle(arms)
        for arm in arms:
            row = invoke(source,jid,arm,previous,actual)
            sink.execute('insert into delivery values(?,?,?,?,?,?,?,?,?,?,?)',row)
            trace.update(struct.pack('<II',jid,arm)+row[-2])
    sink.commit()
    sink.close()
    source.close()
    print(json.dumps(dict(code={p.name:base.digest(p) for p in FILES},
                          predictions=trace.hexdigest(),delivery=base.digest(target)),indent=2))


if __name__=='__main__':
    run(Path(sys.argv[1]))
