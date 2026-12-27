"""Local read-only measurement on five artificial integer gauges.

The observer receives only a bound, already available description of the
contract. Owner originals are released after freezing every forecast.
"""
from base64 import b64encode, b64decode
from hashlib import sha256
from itertools import product, permutations
import json
from multiprocessing import get_context
from pathlib import Path
import random
import sqlite3
import sys
from time import perf_counter_ns as tick
import zlib

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments/article2-attack-state-lab-v02'
sys.path.insert(0,str(LAB))
import phase_request_information as model

RECORDS = HERE/'records248.zb64'
OWNER = HERE/'owner248.zb64'
LOCK = HERE/'pins248_run.json'
GRANTS = tuple(product(range(2), range(2,5)))
SIZES = (1,4096)
VALUES = (37,)*5
PLANS = ((4,-1,-12),(-1,4,-12))
TTL = 2_000_000_000
SQL = 'SELECT max(a+b+c+d+e) FROM items WHERE n<=?'


def check(ok):
    if not ok:
        raise ValueError('inconsistent 248 record')


def pack(obj):
    return (json.dumps(obj,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()


def digest(p):
    return sha256(p.read_bytes()).hexdigest()


def pins():
    paths = [HERE/name for name in ('PLAN248.md','live248.py','reference248.py',
                                     'score248.py','capture247.py')]
    return {p.name:digest(p) for p in paths+[LAB/'phase_request_information.py']}


def save(p,data):
    with p.open('xb') as f:
        f.write(b64encode(zlib.compress(pack(data),9))+b'\n')
    print(p.name,digest(p),flush=True)


def read(p):
    return json.loads(zlib.decompress(b64decode(p.read_bytes().strip(),validate=True)))


def design():
    items = list(product(permutations(range(5),2), range(2), range(6), range(2), SIZES))
    rng = random.Random(248008)
    rng.shuffle(items)
    opaque = {}
    for pair,plan,rank,prior,n in items:
        group = opaque.setdefault((pair,plan,prior,n),rng.getrandbits(62)+1)
        key = tuple(rng.randrange(1,2**61) for _ in range(7))
        yield key,group,rank,pair,plan,prior,n,rng.randrange(2)


def owner(pipe):
    # Does not receive numerical expressions, data or forecast.
    rng = random.Random(248010)
    groups = {}
    held = []
    with pipe:
        pipe.send(True)
        while True:
            work = pipe.recv()
            if work is None:
                pipe.send(held)
                return
            key,group,rank = work
            if group not in groups:
                grants = list(GRANTS)
                rng.shuffle(grants)
                groups[group] = grants
            permit = groups[group][rank]
            original = key,tick(),permit
            held.append(original)
            pipe.send(original)  # working copy
            pipe.send((key,tick(),permit))  # direct confirmation on the same host


def observer(pipe):
    with pipe:
        pipe.send(True)
        while True:
            work = pipe.recv()
            if work is None:
                return
            key,start,totals,inputs,direct = work
            cut = tick()
            value = model.estimate(key,start,cut,totals,inputs,direct,teaching=True)
            emitted = tick()
            pipe.send((cut,value,emitted))


def table():
    db = sqlite3.connect(':memory:', isolation_level=None)
    db.executescript("""
        CREATE TABLE pending(slot INTEGER PRIMARY KEY, weight INTEGER);
        CREATE TABLE metrics(a INTEGER,b INTEGER,c INTEGER,d INTEGER,e INTEGER);
        INSERT INTO metrics VALUES(37,37,37,37,37);
        CREATE TABLE series(n INTEGER PRIMARY KEY);
        WITH RECURSIVE seq(k) AS
          (VALUES(1) UNION ALL SELECT k+1 FROM seq WHERE k<4096)
        INSERT INTO series SELECT k FROM seq;
        CREATE VIEW items AS SELECT series.n,metrics.* FROM metrics CROSS JOIN series;
    """)
    return db


def weights(pair):
    return tuple(tuple(4+4*(k==i)+(k==j) for k in range(5))
                 for i,j in (pair,pair[::-1]))


def post(db,matrix):
    # Each posted sum has its own coefficient row. The same row goes
    # to the observation adapter only after the sum actually returns.
    args = ','.join('+'.join('?*'+c for c in 'abcde') for row in matrix)
    return db.execute('SELECT '+args+' FROM metrics',sum(matrix,())).fetchone()


def note(key,created,data):
    return model.Observation(key,created,tick(),created+TTL,data)


def received(pipe):
    key,created,grant = pipe.recv()
    return note(key,created,grant)


def register(db,plan):
    # The recipient stores multipliers by slot before reading the last value.
    db.execute('DELETE FROM pending')
    db.executemany('INSERT INTO pending VALUES(?,?)',enumerate(PLANS[plan]))


def snapshot(db):
    slots = db.execute('SELECT slot,weight FROM pending ORDER BY slot').fetchall()
    check([k for k,_ in slots]==[0,1,2])
    return tuple(value for _,value in slots)


def consume(db,posted,total):
    # Independent execution path. Does not read the exported contract.
    return db.execute('SELECT sum(weight * CASE slot WHEN 0 THEN ? WHEN 1 THEN ? '
                      'ELSE ? END) FROM pending',(*posted,total)).fetchone()[0]


def execute(db,pipe,key,n,posted,contract,observed):
    ready = False
    reply = None
    applied = None
    start = tick()
    if observed:
        pipe.send((key,start,*contract))
    begin = tick()
    total = db.execute(SQL,(n,)).fetchone()[0]
    computed = tick()
    if observed and pipe.poll(0):
        ready = True
        cut,value,issued = pipe.recv()
        got = tick()
        reply = [cut,value,issued,got]
        # A single local writer owns the receiver throughout both reads.
        present = contract[0],contract[1]._replace(data=snapshot(db)),contract[2]
        at = tick()
        decision = model.at_use(value,key,start,cut,issued,got,at,contract,present,teaching=True)
        done = tick()
        applied = [at,decision,done,present[1].data]
    use = tick()
    accepted = bool(applied and at<done<use<decision.until)
    result = consume(db,posted,total)
    finish = tick()
    if observed and not ready:
        cut,value,issued = pipe.recv()
        reply = [cut,value,issued,tick()]
    return dict(start=start,begin=begin,computed=computed,use=use,finish=finish,
                output=[total,result],reply=reply,applied=applied,accepted=accepted)


def run(db,workers,entry):
    key,group,rank,pair,plan,prior,n,first = entry
    office,agent = workers
    office.send((key,group,rank))
    copy = received(office)
    direct = received(office)
    a = tick()
    matrix = weights(pair)
    posted = post(db,matrix)
    sums = note(key,a,matrix)
    register(db,plan)
    inputs = note(key,tick(),snapshot(db))
    contract = sums,inputs,direct
    result = {}
    for observe in (first,1-first):
        mode = 'measured' if observe else 'control'
        result[mode] = execute(db,agent,key,n,posted,contract,observe)
    return dict(contract=contract,copy=copy,posted=posted,history=prior,n=n,**result)


def capture(probe):
    check(json.loads(LOCK.read_bytes())==pins())
    if not probe:
        check(not RECORDS.exists() and not OWNER.exists())
    ctx = get_context('spawn')
    workers = []
    procs = []
    db = table()
    try:
        for task in (owner,observer):
            main,child = ctx.Pipe()
            p = ctx.Process(target=task,args=(child,))
            p.start()
            procs.append(p)
            workers.append(main)
            child.close()
            check(main.recv() is True)
        rows = [run(db,workers,item) for j,item in enumerate(design()) if not probe or j<24]
        check(json.loads(LOCK.read_bytes())==pins())
        archive = dict(pins=pins(),rows=rows,corporate=None,python=list(sys.version_info[:3]),
                       sqlite=sqlite3.sqlite_version,clock='perf_counter_ns')
        if not probe:
            save(RECORDS,archive)
        else:
            archive = json.loads(pack(archive))
        workers[1].send(None)
        workers[0].send(None)
        originals = dict(rows=workers[0].recv(),sealed=tick())
        if not probe:
            originals['forecasts'] = digest(RECORDS)
            save(OWNER,originals)
        else:
            originals = json.loads(pack(originals))
    finally:
        db.close()
        for main in workers:
            main.close()
        for p in procs:
            p.join(5)
            if p.is_alive():
                p.terminate()
                p.join()
    check(all(p.exitcode==0 for p in procs))
    if probe:
        import score248
        print('probe',score248.audit(archive,originals,probe=True)['n'])


if __name__=='__main__':
    check(sys.argv[1:] in (['--pin'],['--probe'],['--write']))
    if sys.argv[1]=='--pin':
        with LOCK.open('xb') as f:
            f.write(pack(pins()))
        print(digest(LOCK))
    else:
        capture(sys.argv[1]=='--probe')
