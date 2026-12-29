"""Two local numerical workers, no networking and no enforcement."""
from hashlib import sha256
import json
from multiprocessing import get_context
from pathlib import Path
import random
import sys
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from live326t import cap, check, digest, v, PIN
from phase_request_task_start import TaskStart, Task, Start

LAB = cap.a.LAB
DEST = HERE/'records328.json'
OUT = [HERE/f'outcomes328_{i}.json' for i in range(2)]
NAMES = ('both','first','second','drop','late','other','double','attempt','gap','skip')


def pins():
    paths = (Path(__file__), HERE/'PLAN328.md', HERE/'score328.py', HERE/'logic328.py',
             LAB/'phase_request_task_start.py', LAB/'tests/test_phase_request_task_start.py')
    return v.pins() | {f.name:digest(f) for f in paths}


def engine():
    check(digest(v.DEST)==PIN)
    saved = json.loads(v.DEST.read_bytes())
    make, _, binary = cap.engines()
    check(saved['pins']==v.pins() and saved['binary']==binary)
    table = json.loads(v.h.MODEL.read_bytes())['tables']['kind']
    return lambda tasks: TaskStart(make(),table,tasks), binary


def deliver(case, side, starts, index):
    if case=='late':
        return (starts[side],) if index==2 else ()
    if index!=1 or case in ('skip','drop') or (case=='first' and side==1) or (
            case=='second' and side==0):
        return ()
    s = starts[side]
    if case=='other':
        return (starts[1-side],)
    if case=='double':
        return (s,s)
    if case=='attempt':
        return (s._replace(task=s.task._replace(attempt=s.task.attempt+1)),)
    return (s,)


def save(path, doc):
    data = (json.dumps(doc,sort_keys=True,separators=(',',':'))+'\n').encode()
    with path.open('xb') as f:
        f.write(data)
    return sha256(data).hexdigest()


def take(conn):
    check(conn.poll(15))
    return conn.recv()


def worker(conn, output):
    reports = []
    with conn:
        conn.send('ready')
        while True:
            job = take(conn)
            if job is None:
                break
            task, tokens, data = job
            if not tokens:
                reports.append([task, None, []])
                conn.send('skipped')
                continue
            start = now()
            conn.send((task, tokens[0], now()))
            results = []
            for index, token in enumerate(tokens,1):
                begin = now()
                conn.send((index,token))
                result = sum((j+index)*n for j,n in enumerate(data))
                end = now()
                results.append((token,begin,end,result))
                conn.send(result)
            reports.append([task,start,results])
    save(output,reports)


def trial(channels, procs, serial, condition, choice, factory):
    tasks = tuple(Task(f'w{serial}_{i}',serial+1,f'worker{i}',k,now())
                  for i,k in enumerate('yx'))
    monitor = factory(tasks)
    case = NAMES[condition]
    order,kinds,step = choice
    lanes = tuple(int(c=='B') for c in 'ABBB'+order)
    extra = case=='gap'
    alive = [p.is_alive() for p in procs]
    data = tuple((j*37+serial)%1021 for j in range(2048))
    for side,conn in enumerate(channels):
        ids = tuple(str(i) for i,x in enumerate(lanes) if x==side)
        if extra:
            ids = (f'prior{side}',)+ids
        conn.send((tasks[side],ids if case!='skip' else (),data))
    if case=='skip':
        check([take(c) for c in channels]==['skipped']*2)
        return dict(tasks=tasks,case=case,alive=alive,order=order,seen=[],calls=[])
    # Both entered markers are logged upstream. Faults are applied before
    # delivery to the observer, with separate delivery timestamps.
    raw = []
    for c in channels:
        ident,token,entered = take(c)
        raw.append(Start(ident,token,entered,now()))
    if extra:
        for i,c in enumerate(channels):
            check(take(c)==(1,f'prior{i}'))
            take(c)
    types = v.a.ctrl.historical_subtypes('opened',kinds,order)
    seq = v.h.b.observations('opened',order,kinds,step)
    calls, receipts, notes = [], (), ()
    for j,side in enumerate(lanes):
        _,call,*_ = next(seq)
        c = channels[side]
        # Mutations are part of the harness. Even on 'late', the first
        # request sees no evidence, regardless of earlier upstream receipt.
        n = lanes[:j].count(side)+1
        marks = tuple(s._replace(received=now()) for s in deliver(case,side,raw,n))
        position,token = take(c)
        arrival = now()
        check(call.token==token)
        event = arrival,call,receipts,None,None,notes
        ans = monitor.issue(tasks[side],position,event,starts=marks,subtype=types.get(token))
        registered = now()
        number = take(c)
        result, bit, size, auth = next(seq)
        if auth:
            ok = monitor.finish(token,authorizations=(cap.ing.Grant(
                token,call.before,call.service,result.after,bit),))
        else:
            ok = monitor.finish(token,ordinary=(result,bit,size))
        check(ok)
        stamp = now()
        receipts = (v.h.b.d.Seen(token,result.after,stamp),)
        notes = (v.h.b.Note(token,call.before,result.after,stamp,stamp,True),)
        calls.append([side,token,position,marks,arrival,ans,registered,number,stamp])
    return dict(tasks=tasks,case=case,alive=alive,order=order,seen=raw,calls=calls,kinds=kinds)


def collect():
    check(not any(f.exists() for f in [DEST,*OUT]))
    origin = pins()
    factory,binary = engine()
    ctx = get_context('spawn')
    channels, procs = [], []
    plan = [(group,i) for group in range(10) for i in range(10)]
    random.Random(328).shuffle(plan)
    cases = list(v.h.b.cases())
    results = []
    try:
        for f in OUT:
            a,b = ctx.Pipe()
            p = ctx.Process(target=worker,args=(b,f))
            p.start()
            b.close()
            procs.append(p)
            channels.append(a)
        check([take(c) for c in channels]==['ready','ready'])
        for serial,(group,i) in enumerate(plan):
            results.append(trial(channels,procs,serial,group,cases[45*i+(7*i)%45],factory))
    finally:
        for c in channels:
            try:
                c.send(None)
            finally:
                c.close()
        for p in procs:
            p.join(20)
    check(all(p.exitcode==0 for p in procs) and pins()==origin)
    print(save(DEST, dict(pins=origin,binary=binary,results=results,workers=[digest(p) for p in OUT])))


if __name__=='__main__':
    check(sys.argv[1:]==['--collect-once'])
    collect()
