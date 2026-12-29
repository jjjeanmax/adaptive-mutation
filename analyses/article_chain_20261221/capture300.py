"""Numerical read-only copies. No source from an external data set is executed."""
from collections import deque
from hashlib import sha256
from itertools import product
from pathlib import Path
from time import perf_counter_ns as ns
import json
import multiprocessing as mp
import random
import sys
import zlib
import base64

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]/'experiments/article2-attack-state-lab-v02'
sys.path.insert(0,str(LAB))
import phase_request_selection_path as sensor

DEST = HERE/'records300.zb64'
MODES = ('complete','missing','stale','equal','switch')
KINDS = ('fixed','direct','queue','joint')
STEPS = (512,262144)
COLUMNS = 'id mode size block plan mechanism gap1 gap2 sent switched ready pushed applied queued replica posted observed reply actual sum copies choice diagonal accepted'.split()


def check(value):
    if not value:
        raise ValueError('inconsistent observation')


def pins():
    paths = (Path(__file__),Path(sensor.__file__),HERE/'PLAN300.md',HERE/'SPEC300.md',
             LAB/'tests/test_phase_request_selection_path.py')
    return {f.name:sha256(f.read_bytes().replace(b'\r\n',b'\n')).hexdigest() for f in paths}


def select(pair, plan):
    return int(pair[1]>pair[0]) if pair[0]!=pair[1] else plan


def choose(kind, pair, pending, plan):
    direct = select(pair,plan)
    queued = pending.popleft()
    if kind=='direct':
        return direct
    if kind=='queue':
        return queued
    if kind=='joint':
        return 1-plan if plan!=direct or plan!=queued else plan
    check(kind=='fixed')
    return plan


def serve(section, directory):
    q = deque()
    q.append(section)
    stamp = ns()
    actual = q.popleft()
    return stamp,actual,sum(directory[4][actual])


def replica(src,sink):
    sink.send(None)
    while True:
        job = src.recv()
        if job is None:
            sink.send(None)
            return
        key,version,kind,pair,plan,permutation,omit,stale,directory = job
        start = ns()
        cases = []
        observed = []
        for j in permutation:
            x,y = divmod(j,2)
            side = pair[::-1] if x else pair
            queue = deque([select(pair[::-1] if y else pair,plan)])
            chosen = choose(kind,side,queue,plan)
            at,target,value = serve(chosen,directory)
            cases.append((j,target,value,at))
            if omit!=j:
                observed.append(sensor.Request(key,version-int(stale==j),x,y,target))
        sink.send((key,version,pair[0]!=pair[1],observed))
        sink.send((start,ns(),cases))


def monitor(src,sink):
    check(src.recv() is None)
    sink.send(None)
    while True:
        packet = src.recv()
        if packet is None:
            return
        at = ns()
        result = sensor.infer(*packet)
        sink.send((at,ns(),result))
        sink.send(src.recv())


def jobs(trial):
    rng = random.Random(300 if not trial else 9876)
    rows = list(product(MODES,STEPS if not trial else (1024,),range(32 if not trial else 2),KINDS))
    rng.shuffle(rows)
    for i,(mode,size,b,kind) in enumerate(rows):
        yield (i,mode,size,b,kind,rng.sample(range(4),4),rng.randrange(4))


def contents(b,equal):
    first = ((b+2,2*b+7),(3*b+4,b+3),(b+6,b+8))
    # The plan is computed from results of the first three reads.
    plan = sum(sum(x) for x in first)%2
    z = 2+b
    hi = z if equal else z+1+b%7
    fourth = (z,hi) if plan else (hi,z)
    return first+(fourth,((z,z+3),(z+4,z+5)))


def execute(directory,arrays,kind,mode,key,order,fault,tx=None,rx=None):
    total = sum(sum(directory[j]) for j in range(3))
    plan = total%2
    pair = directory[3]
    queue = deque([select(pair,plan)])
    version = 2
    start = ns()
    if tx is not None:
        tx.send((key,version,kind,pair,plan,order,fault if mode=='missing' else -1,
                 fault if mode=='stale' else -1,directory))
    sent = ns()
    total += sum(arrays[pair[0]])
    if mode=='switch':
        version += 1
        kind = KINDS[(KINDS.index(kind)+1)%4]
    switched = ns()
    total += sum(arrays[pair[1]])
    ready = ns()
    outcome = None
    accepted = sensor.UNKNOWN
    pushed = applied = None
    if rx is not None and rx.poll(0):
        outcome = rx.recv()
        pushed = ns()
        accepted = sensor.at_use(outcome[2],key,version)
        applied = ns()
    submitted,actual,value = serve(choose(kind,pair,queue,plan),directory)
    if rx is None:
        return submitted-start
    if outcome is None:
        outcome = rx.recv()
        pushed = ns()
    observed,reply,result = outcome
    rep,post,records = rx.recv()
    check(result.task==key and result.generation==2)
    def rel(value):
        return None if value is None else value-start
    copies = [(j,s,v,rel(t)) for j,s,v,t in records]
    return (rel(sent),rel(switched),rel(ready),rel(pushed),rel(applied),rel(submitted),
            rel(rep),rel(post),rel(observed),rel(reply),actual,total+value,copies,
            result.path,result.diagonal,accepted)


def collect(trial):
    ctx = mp.get_context('spawn')
    inp,tx = ctx.Pipe(False)
    mid,out = ctx.Pipe(False)
    rx,end = ctx.Pipe(False)
    procs = [ctx.Process(target=replica,args=(inp,out)),ctx.Process(target=monitor,args=(mid,end))]
    for p in procs:
        p.start()
    inp.close()
    mid.close()
    out.close()
    end.close()
    rows = []
    try:
        check(rx.poll(20) and rx.recv() is None)
        for i,mode,size,b,kind,order,fault in jobs(trial):
            directory = contents(b,mode=='equal')
            arrays = {a:bytes([a])*size for a in directory[3]}
            args = directory,arrays,kind,mode,i,order,fault
            before = execute(*args)
            rec = execute(*args,tx,rx)
            after = execute(*args)
            row = (i,mode,size,b,select(directory[3],b%2),kind,before,after,*rec)
            check(len(row)==len(COLUMNS))
            rows.append(row)
        tx.send(None)
        for p in procs:
            p.join(15)
            check(p.exitcode==0)
    finally:
        for p in procs:
            if p.is_alive():
                p.terminate()
                p.join()
        tx.close()
        rx.close()
    return rows


def read():
    raw = zlib.decompress(base64.b64decode(DEST.read_bytes().strip(),validate=True))
    data = json.loads(raw)
    check(data['pins']==pins() and data['columns']==COLUMNS)
    return data['rows']


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--smoke'],['--collect']))
    if sys.argv[1:]==['--smoke']:
        print('Transport only',len(collect(True)))
    elif sys.argv[1:]==['--collect']:
        check(not DEST.exists())
        initial = pins()
        rows = collect(False)
        check(initial==pins() and len(rows)==1280)
        raw = json.dumps(dict(columns=COLUMNS,pins=initial,rows=rows),
                         sort_keys=True,separators=(',',':')).encode()
        with DEST.open('xb') as f:
            f.write(base64.b64encode(zlib.compress(raw,9))+b'\n')
        print('Stored',len(read()))
    else:
        print('Stored',len(read()))
