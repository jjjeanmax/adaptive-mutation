"""First-use experiment for closed, two-account handovers. Local data only."""
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from threading import get_ident
from random import Random
import sqlite3
import sys
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture414 import projection
from phase_transfer417 import Batch, Part, Scope, Receipt, Transfer
from phase_use_catalogue414 import compile_use
from channel368 import commit, digest, require
from anonymous365 import verify_or_write

ARMS = ('control','last','early','late','partial','partial_last','first','direct','both','gap','stale')
ACTIVE = ARMS[1:]
# Views of one and the same closed assignment. Projections are pre-installed.
# No lookup label is passed to the estimator.
ROUTES = ('stop','same','peer')
SIZES = ('mixed','unit')


def fixtures():
    rnd = Random(417)
    examples = []
    for q in range(1,6):
        for route in ROUTES:
            for sizes in SIZES:
                for rep in range(12):
                    ids = rnd.sample(range(1,10**8),16)
                    s = Scope(*ids[:7])
                    costs = [1 if sizes=='unit' else rnd.randrange(1,6) for _ in range(9)]
                    actual = tuple(rnd.choice((1,2)) for _ in range(8))
                    fixed = set(rnd.sample(range(6),rnd.randrange(1,6)))
                    fixed.add(rnd.choice((6,7)))
                    parts = tuple(Part(i,n,c if j in fixed else 3)
                                  for j,(i,n,c) in enumerate(zip(ids[7:15],costs[:8],actual)))
                    target = Part(s.new,costs[-1],3)
                    book = Batch(s,parts[:6],rnd.choice(parts[:6]).item,parts[6:],
                                 target,rnd.choice((1,2)))
                    offset = rnd.randrange(32)
                    data = bytes(rnd.getrandbits(1) for _ in range(10))
                    worker = dict(stop=0,same=s.incumbent,peer=s.peer)[route]
                    cases = []
                    for account,late in [(0,False),(1,False),(2,False),(1,True),(2,True)]:
                        arms = list(ARMS)
                        rnd.shuffle(arms)
                        cases.append((account,late,arms))
                    rnd.shuffle(cases)
                    examples.append((book,actual,worker,offset,data,q,sizes,cases))
    rnd.shuffle(examples)
    return examples


def view(b,shift):
    def lose(p,j):
        return p._replace(accounts=3) if (shift+j)%32 < 4 else p
    return b._replace(initial=tuple(lose(p,i) for i,p in enumerate(b.initial)),
                      added=tuple(lose(p,i+6) for i,p in enumerate(b.added)))


def open_databases():
    db = sqlite3.connect(':memory:', isolation_level=None)
    db.executescript('''
      CREATE TABLE ledger(item INTEGER PRIMARY KEY,n INTEGER,side INTEGER);
      CREATE TABLE requests(job INTEGER PRIMARY KEY,worker INTEGER);
      CREATE TABLE objects(resource INTEGER PRIMARY KEY,value BLOB);
      CREATE TABLE demand(job INTEGER PRIMARY KEY,account INTEGER);
    ''')
    sink = sqlite3.connect(':memory:', isolation_level=None)
    sink.executescript('''
      CREATE TABLE prior(job INTEGER,worker INTEGER,answer INTEGER);
      CREATE TABLE repairs(job INTEGER,account INTEGER);
      CREATE TABLE demand(job INTEGER PRIMARY KEY,account INTEGER,settled INTEGER);
      CREATE TABLE completed(job INTEGER,worker INTEGER,answer BLOB);
      CREATE TABLE deliveries(job INTEGER,destination INTEGER,answer BLOB);
    ''')
    return db, sink


def encode(value):
    if type(value) is bytes:
        return b'B'+value
    if type(value) is bool:
        return bytes([67,value])
    if type(value) is int:
        return bytes([73,value])
    return b'T'+bytes(value)


def fulfil(db,sink,job,worker,raw,transform,late):
    # Application and receiver inspect actual allocations after the observation.
    ans = encode(transform(tuple(raw)))
    sink.execute('INSERT INTO completed VALUES(?,?,?)',(job,worker,ans))
    requested,selected = db.execute('''SELECT d.account,l.side FROM demand d
                         JOIN ledger l ON d.job=l.item WHERE d.job=?''',(job,)).fetchone()
    destinations = [selected]
    if late:
        if selected == requested:
            destinations.append(3-selected)
        else:
            destinations = [requested]
    if late and selected!=requested:
        sink.execute('INSERT INTO repairs VALUES(?,?)',(job,requested))
    for dst in destinations:
        sink.execute('UPDATE demand SET settled=1 WHERE job=? AND account=?',(job,dst))
        sink.execute('INSERT INTO deliveries VALUES(?,?,?)',(job,dst,ans))


def continue_old(proof):
    return get_ident(),sum(proof)


def execute(db,sink,b,initial,worker,data,transform,table,shift,arm,account,late,pool):
    s = b.scope
    # Setup: the same incumbent finishes a part. Old work can continue elsewhere.
    for name in ('ledger','requests','objects','demand'):
        db.execute('DELETE FROM '+name)
    for name in ('prior','demand','completed','deliveries','repairs'):
        sink.execute('DELETE FROM '+name)
    sink.execute('INSERT INTO demand VALUES(?,?,0)',(s.new,b.requested))
    db.execute('INSERT INTO demand VALUES(?,?)',(s.new,b.requested))
    sink.execute('INSERT INTO prior VALUES(?,?,?)',(s.old,s.incumbent,sum(data[:4])))
    db.execute('INSERT INTO objects VALUES(?,?)',(s.resource,data))
    db.executemany('INSERT INTO ledger VALUES(?,?,?)',
                   [(p.item,p.size,j) for p,j in zip(b.initial,initial[:6],strict=True)])
    delta = [(p.item,p.size,j) for p,j in zip(b.added,initial[6:],strict=True)]
    if account:
        delta.append((s.new,b.target.size,account))
    work = []
    if worker:
        work.append((s.old,worker))
    if account:
        work.append((s.new,s.incumbent))
    mailbox = []
    # All conditions use identical reading and commit operations.
    begin = now()
    first, = db.execute('SELECT coalesce(sum(n),0) FROM ledger WHERE side=1').fetchone()
    batch = view(b,shift) if arm in ('partial','partial_last') else b
    observed = None if arm in ('last','direct','partial_last') else first
    if arm not in ('control','late'):
        model = Transfer(batch, observed)
    start = now()
    db.execute('BEGIN')
    db.execute('DELETE FROM ledger WHERE item=?',(b.returned,))
    db.executemany('INSERT INTO ledger VALUES(?,?,?)',delta)
    db.executemany('INSERT INTO requests VALUES(?,?)',work)
    balance,continuation,taken,known = db.execute('''
        SELECT (SELECT coalesce(sum(n),0) FROM ledger WHERE side=1),
               coalesce((SELECT worker FROM requests WHERE job=?),0),
               EXISTS(SELECT 1 FROM requests WHERE job=? AND worker=?),
               (SELECT side FROM ledger WHERE item=?)''',
               (s.old,s.new,s.incumbent,s.new)).fetchone()
    db.execute('COMMIT')
    accepted = now()
    prediction,registered = None,None
    if arm!='control':
        if arm=='late':
            model = Transfer(batch, observed)
        reported = s._replace(revision=s.revision+1) if arm=='stale' else s
        receipt = Receipt(reported,None if arm in ('direct','first') else balance,
                          continuation,bool(taken),arm!='gap',
                          known if arm in ('direct','both') else None)
        # This is a fixed, pure transform. All 16 header slices are identical.
        mailbox.append(model.receive(receipt,table.predict(0,0,constant=True)))
        prediction, = mailbox
        registered = now()
    # Real dispatcher lookup and retrieval are unchanged even without a monitor.
    todo = db.execute('SELECT job,worker FROM requests ORDER BY job').fetchall()
    read = now()
    future = result = None
    for job,owner in todo:
        if job == s.old:
            if owner==s.peer:
                future = pool.submit(continue_old,data)
            else:
                result = continue_old(data)
        elif job == s.new:
            read = now()
            raw, = db.execute('SELECT value FROM objects WHERE resource=?',
                              (s.resource,)).fetchone()
            fulfil(db,sink,job,owner,raw,transform,late)
        else:
            raise ValueError('unknown work item')
    if future is not None:
        result = future.result(timeout=3)
    if result is not None:
        thread,total = result
        observed_worker = s.incumbent if thread==get_ident() else s.peer
        sink.execute('INSERT INTO completed VALUES(?,?,?)',
                     (s.old,observed_worker,bytes([total])))
    outcomes = ([(i,w,a.hex()) for i,w,a in sink.execute('SELECT * FROM completed')],
                [(i,w,a.hex()) for i,w,a in sink.execute('SELECT * FROM deliveries')],
                db.execute('SELECT item,n,side FROM ledger ORDER BY item').fetchall(),
                sink.execute('SELECT * FROM prior').fetchall(),
                sink.execute('SELECT * FROM demand').fetchall(),
                sink.execute('SELECT * FROM repairs').fetchall())
    return ((begin,start,accepted,registered,read),prediction,first,balance),outcomes


def collect():
    db,sink = open_databases()
    rows,results = [],[]
    code = [lambda x,i=i:projection(i,x) for i in range(1,6)]
    compiled = [compile_use(f) for f in code]
    pool = ThreadPoolExecutor(max_workers=1)
    require(pool.submit(get_ident).result(timeout=3)!=get_ident())
    for b,initial,worker,shift,data,q,sizes,cases in fixtures():
        for account,late,arms in cases:
            timings,ref = {},None
            for arm in arms:
                entry,observed = execute(db,sink,b,initial,worker,data,code[q-1],
                          compiled[q-1],shift,arm,account,late,pool)
                require(ref is None or ref==observed)
                ref = observed
                timings[arm] = entry
            rows.append((b,shift,list(data),sizes,timings))
            results.append((initial,q,worker,account,late,ref))
    pool.shutdown()
    db.close()
    sink.close()
    return rows,results


if __name__=='__main__':
    require(sys.argv[1:]==[] and not (HERE/'seal417r.json').exists())
    rows,results = collect()
    import json
    original = json.loads((HERE/'seal417.json').read_bytes())
    require(original['arms']==list(ARMS) and digest(results)==original['outcomes']
            and len(rows)==original['blocks'])
    seal = commit(rows,dict(outcomes=digest(results),arms=list(ARMS),
                  python=sys.version.split()[0],sqlite=sqlite3.sqlite_version),
                  'seal417r.json')
    require(digest(results)==seal['outcomes'])
    from score417 import evaluate
    report = evaluate(rows,results)
    verify_or_write('results417.json',report)
    print(report['groups']['all']['early'])
