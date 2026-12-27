"""Local read and actual consumer bytecode, no supplied SQL or external data."""
from base64 import b64encode
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import random
import sqlite3
import sys
from time import perf_counter_ns
import zlib

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]/'experiments'/'article2-attack-state-lab-v02'/'workflow_phase_review'
sys.path.insert(0,str(LAB))
import task_consumer_flow as flow

LOCK = HERE/'pins244b.json'
DEST = HERE/'records244b.zb64'
DUE = 250_000_000
FAULTS = ('intact','missing','neighbor','stale','conflict','wrong_permission','lost_plan','wrong_plan')
SIZES = (256,8192)
REPEATS = 2


def require(ok):
    if not ok:
        raise ValueError('inconsistent observation, plan or chronology')


def digest(path):
    return sha256(path.read_bytes().replace(b'\r\n',b'\n')).hexdigest()


def pins():
    paths = [HERE/name for name in ('PLAN244B.md','live244b.py','score244b.py')]
    return {p.name:digest(p) for p in paths+[LAB/'task_consumer_flow.py']}


def pack(data):
    return (json.dumps(data,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()


def design(reps):
    schedule = list(product(range(reps),SIZES,(0,1),FAULTS,(1,2),(1,2),(0,1)))
    random.Random(244022).shuffle(schedule)
    return schedule


def expression(form,source,flip):
    # Both fields appear twice in every expression.
    plus = '(?2+?1)' if flip else '(?1+?2)'
    minus = '(?1-?2)' if source==1 else '(?2-?1)'
    if form:
        plus,minus = '3*'+plus,minus+'*3'
    pieces = (minus,plus) if flip else (plus,minus)
    return 'SELECT ('+pieces[0]+'+'+pieces[1]+')+7'


def compile_plan(conn,statement):
    return flow.clean(conn.execute('EXPLAIN '+statement,(None,None)).fetchall())


def permit(key,authorized,fault):
    if fault=='missing':
        return []
    if fault=='conflict':
        return [(key,1),(key,2)]
    if fault=='neighbor':
        key = (key[0],key[1]+1,key[2],key[3])
    if fault=='stale':
        key = (*key[:3],key[3]-1)
    return [(key,3-authorized if fault=='wrong_permission' else authorized)]


def read(numbers):
    records = sorted(numbers)
    return records[len(records)//2]


def query(connection,statement,pair):
    result, = connection.execute(statement,pair).fetchall()
    return result[0]


def run(entry,numbers,key,tick):
    i,n,form,fault,source,approved,role = entry
    owner_record = (key,approved,tick())
    docs = permit(key,approved,fault)
    statement = expression(form,source,i)
    observed = expression(form,3-source,i) if fault=='wrong_plan' else statement
    order = ('control','flow') if i==0 else ('flow','control')
    arms = {}
    for mode in order:
        with sqlite3.connect(':memory:',cached_statements=0) as conn:
            start = tick()
            if mode=='flow':
                code = [] if fault=='lost_plan' else compile_plan(conn,observed)
                prepared = tick()
                answer = flow.predict(code,key,docs)
                emit = tick()
                seal = sha256(pack(answer)).hexdigest()
                received = tick()
            begin = tick()
            pair = read(numbers)
            ready = tick()
            use = tick()
            base = query(conn,statement,pair)
            finish = tick()
        conn.close()
        arms[mode] = dict(start=start,begin=begin,ready=ready,use=use,
                          finish=finish,inputs=pair,base=base)
    # Separate database and separate evaluations after both arms are closed.
    with sqlite3.connect(':memory:',cached_statements=0) as check:
        repeats = [query(check,statement,(pair[0]+a,pair[1]+b))
                   for a,b in ((-1,0),(1,0),(0,-1),(0,1))]
        actual = compile_plan(check,statement)
    check.close()
    return dict(block=i,n=n,form=form,fault=fault,source=source,role=role,
                key=key,documents=docs,owner=owner_record,order=order,arms=arms,
                plan=code,actual=actual,prepared=prepared,emit=emit,seal=seal,
                received=received,answer=answer,changed=repeats,checked=tick())


def capture(reps):
    stamp = pins()
    require(stamp==json.loads(LOCK.read_bytes()))
    origin = perf_counter_ns()
    def tick():
        return perf_counter_ns()-origin
    rng = random.Random(2440123)
    arrays = {(i,n):tuple((v,v) for v in rng.sample(range(1,1<<24),n))
              for i in range(reps) for n in SIZES}
    keys = {(i,n,f):tuple(rng.randrange(10,1<<30) for _ in range(4))
            for i,n,f in product(range(reps),SIZES,(0,1))}
    rows = [run(entry,arrays[entry[:2]],keys[entry[:3]],tick) for entry in design(reps)]
    require(stamp==pins())
    return dict(pins=stamp,rows=rows,python=list(sys.version_info[:3]),sqlite=sqlite3.sqlite_version)


if __name__=='__main__':
    require(sys.argv[1:] in (['--pin'],['--probe'],['--write']))
    if sys.argv[1]=='--pin':
        with LOCK.open('xb') as f:
            f.write(pack(pins()))
        print('pins SHA256',digest(LOCK))
    elif sys.argv[1]=='--probe':
        data = capture(1)
        print('probe',len(data['rows']),'pairs, no file')
        print('actual nonempty',sum(bool(r['actual']) for r in data['rows']))
        print('SQLite',data['sqlite'])
    else:
        require(not DEST.exists())
        blob = b64encode(zlib.compress(pack(capture(REPEATS)),9))+b'\n'
        with DEST.open('xb') as f:
            f.write(blob)
        print('sha256',digest(DEST))
