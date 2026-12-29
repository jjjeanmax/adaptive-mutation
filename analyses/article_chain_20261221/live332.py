"""Frozen local trial. Only synthetic arithmetic programs. Never reads a real service."""
import hashlib
import itertools
import json
from pathlib import Path
import random
import sqlite3
import struct
import sys
from time import perf_counter_ns as clock

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments/article2-attack-state-lab-v02'
sys.path.insert(0,str(LAB))
import phase_prepared_result as m

SCENARIOS = ('base','twins','missing','program_changed','order_changed')
PAIRS = ((1,1),(8,8),(32,32),(1,8),(1,32))
ARCHIVE = ('measurements.sqlite','keys.json')
CODE = (HERE/'PLAN332.md',HERE/'live332.py',HERE/'score332.py',LAB/'phase_prepared_result.py')


def digest(path):
    b = path.read_bytes()
    if path.suffix in ('.md','.py'):
        b = b.replace(b'\r\n',b'\n')
    return hashlib.sha256(b).hexdigest()


def json_bytes(obj):
    return json.dumps(obj,separators=(',',':'),sort_keys=True).encode('ascii')


def expressions(kind,form):
    direct = {1:('*','y','z'),8:'x',32:'y'}[kind]
    if form==0:
        return tuple('xyz'),direct
    if form==1:
        if kind==1:
            return (('+',direct,'x'),'x','z'),('-','x','y')
        spare = 'z' if kind==8 else 'x'
        return tuple(('+',v,spare) if v==direct else v for v in 'xyz'),('-',direct,spare)
    if form==2:
        if kind==1:
            return (('+','x','y'),'y','z'),('-',('*','x','z'),('*',('-','x','y'),'z'))
        lhs = ('*',('+','x','y'),'z')
        rhs = ('+',('*','x','z'),('*','y','z'))
        return tuple('xyz'),('-',('+',direct,lhs),rhs)
    assert form==3
    target = {1:('*','x','y'),8:'z',32:'x'}[kind]
    return tuple('yzx'),('+',target,('-',('*','z','x'),('*','x','z')))


def setup(block,n,order,kind,form,case,task):
    # Separate, isolated executions. Only the two matched trials share an attachment.
    scope = m.Scope(task,2,n+block*1024,1,1,2)
    program = m.Program(scope,order,*expressions(kind,form))
    if case=='missing':
        before = None
    elif case=='program_changed':
        before = m.Program(scope._replace(generation=1),order,
                           *expressions({1:8,8:32,32:8}[kind],form))
    elif case=='order_changed':
        before = program._replace(scope=scope._replace(revision=1),order=8 if order==1 else 1)
    else:
        before = program._replace()
    return before,program


def evaluate(expr,row):
    if isinstance(expr,str):
        return row['xyz'.index(expr)]
    symbol,left,right = expr
    a = evaluate(left,row)
    b = evaluate(right,row)
    if symbol=='*':
        return a*b
    if symbol=='+':
        return a+b
    if symbol=='-':
        return a-b
    raise ValueError(symbol)


def consume(program,row):
    intermediate = tuple(evaluate(tree,row) for tree in program.transforms)
    return evaluate(program.reduction,intermediate)


def decide(ready,program,t0,arm):
    order = program.order
    kinds = m.current(ready,program,t0,clock())
    roles = tuple(m.conditional(order,k) for k in kinds)
    old = m.conditional(ready.program.order,ready.predictions[2]) if ready else m.ALL
    cautious = m.cautious(kinds[2])
    stop = (False,False,m.restrict_by_kind(order,kinds[0]),m.restrict_by_kind(order,kinds[1]),
            roles[2] in (8,32),m.restrict_by_kind(order,kinds[2]))[arm]
    return (kinds,(1,*roles,cautious,old),stop)


def invoke(conn,jid,arm,before,program):
    box = []
    observed = clock()
    ready = m.prepare(before,observed,observed+10**9) if arm and before else None
    prepared = clock()
    t0 = clock()
    if arm:
        forecast = decide(ready,program,t0,arm)
        issued = clock()
        box.append(forecast)
        registered = clock()
    else:
        issued = registered = 0
    read = clock()
    payload, = conn.execute('select raw from inputs where doc=?',(program.scope.document,)).fetchone()
    rows = struct.iter_unpack('<III',payload)
    first = next(rows)
    stopped = bool(box and box[0][2])
    if stopped:
        used = 0
        saved = None
    else:
        used = clock()
        values = [consume(program,r) for r in itertools.chain((first,),rows)]
        saved = struct.pack('<%dq'%len(values),*values)
    conn.execute('insert into outcome values(?,?,?,?)',(jid,arm,used,saved))
    conn.execute('insert into timing values(?,?,?,?,?,?,?,?,?)',
                 (jid,arm,observed,prepared,t0,issued,registered,read,json_bytes(box)))


def plan():
    rng = random.Random(202612300332)
    jobs = list(itertools.product(range(24),(16,256),PAIRS,range(4),SCENARIOS))
    rng.shuffle(jobs)
    for jid,(b,n,(order,kind),form,case) in enumerate(jobs):
        arms = list(range(6))
        rng.shuffle(arms)
        yield jid,b,n,order,kind,form,case,arms


def run(root):
    root = root.resolve(strict=True)
    if root.drive.upper()!='G:' or any((root/k).exists() for k in ARCHIVE):
        raise ValueError('supply a fresh output directory on G')
    keys = list(plan())
    with (root/ARCHIVE[1]).open('xb') as f:
        f.write(json_bytes(keys))
    target = root/ARCHIVE[0]
    target.touch(exist_ok=False)
    db = sqlite3.connect(target)
    db.executescript("""
        pragma temp_store=memory;
        create table inputs(doc integer primary key, raw blob not null);
        create table stimulus(j integer primary key, pair blob not null);
        create table timing(j,arm,seen,prepared,t0,issued,registered,reading,decision,primary key(j,arm));
        create table outcome(j,arm,used,saved,primary key(j,arm));
    """)
    for b,n in itertools.product(range(24),(16,256)):
        rows = [struct.pack('<III',10**6+b*1024+i,3+(b+7*i)%37,5+(3*b+i)%83) for i in range(n)]
        db.execute('insert into inputs values(?,?)',(n+b*1024,b''.join(rows)))
    db.commit()
    ids = list(range(1,3841))
    random.Random(113843).shuffle(ids)
    tasks = {}
    for jid,b,n,order,kind,form,case,arms in keys:
        attach = b,n,order,kind,form,('base' if case=='twins' else case)
        if attach not in tasks:
            tasks[attach] = ids.pop()
        pair = setup(b,n,order,kind,form,case,tasks[attach])
        db.execute('insert into stimulus values(?,?)',(jid,json_bytes(pair)))
        for arm in arms:
            invoke(db,jid,arm,*pair)
    db.commit()
    trace = hashlib.sha256()
    for j,arm,decision in db.execute('select j,arm,decision from timing order by j,arm'):
        trace.update(struct.pack('<II',j,arm)+decision)
    db.close()
    print(json.dumps({'predictions':trace.hexdigest(),
                      'files':{k:digest(root/k) for k in ARCHIVE},
                      'code':{p.name:digest(p) for p in CODE}},indent=2))


if __name__=='__main__':
    run(Path(sys.argv[1]))
