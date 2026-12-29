"""Two local numerical workers and one or two dedicated passive observers.

Only numerical input and a projection of current requests cross the pipes.
No waiting for forecasts. All computations and results are synthetic.
"""
from pathlib import Path
from multiprocessing import get_context
from time import perf_counter_ns as now
import json
import random
import sys
import zlib
from base64 import b64encode,b64decode
from hashlib import sha256

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture329 as a
from capture329 import cap,v,check,digest,Worker
from phase_request_task_start import Task,Start,_origin

TRACES = [HERE/f'worker329_{i}.zb64' for i in range(2)]
DEST = HERE/'records329.zb64'
CODES = ('off','empty','shared','split')
PIN = '8f1f832fe37e4a8c457fad740e899a77b51782551bb1fbbbb45d3a9ee2dae91d'


def pins():
    paths = (Path(__file__),HERE/'time329.py')
    check(digest(a.DEST)==PIN)
    return a.pins() | {p.name:digest(p) for p in paths}


def plan():
    rng = random.Random(329)
    cases = list(v.h.b.cases())
    order = [(j,flag) for j in range(len(cases)) for flag in (0,1)]
    rng.shuffle(order)
    for i,(j,flag) in enumerate(order):
        arms = [2,3]
        rng.shuffle(arms)
        for k,mode in enumerate([0,1,*arms,1,0]):
            yield 6*i+k,i,j,flag,mode,cases[j]


def save(path,data):
    packed = zlib.compress(json.dumps(data,separators=(',',':'),sort_keys=True).encode(),9)
    with path.open('xb') as f:
        f.write(b64encode(packed)+b'\n')
    return digest(path)


def load(path):
    return json.loads(zlib.decompress(b64decode(path.read_bytes().strip(),validate=True)))


def take(c):
    if not c.poll(90):
        raise TimeoutError('no local process record')
    return c.recv()


def worker(side, control, barrier, channels, path):
    rows = []
    control.send('ok')
    while True:
        job = take(control)
        if job is None:
            break
        serial,i,mode,task,operations = job
        dest = channels[mode==3]
        data = tuple((37*j+i)%1021 for j in range(2048))
        results = []
        barrier.wait(timeout=60)
        start = now()
        if mode:
            dest.send((task,operations[0][0].token,start))
        for pos,(q,sub,finish) in enumerate(operations,1):
            begin = now()
            if mode:
                dest.send((serial,pos,begin,q,sub))
            before_math = now()
            value = sum((pos+j)*x for j,x in enumerate(data))
            end = now()
            if mode:
                dest.send((serial,pos,q.token,finish))
            results.append((int(q.token),begin,before_math,end,value))
        rows.append((serial,start,results))
        control.send(serial)
    control.send(save(path,rows))


def deliver(observer,task,n,alias,side,c,st,serial,flag,seen,split,empty):
    seq,pos,begin,q,sub = take(c)
    at = now()
    check(serial==seq and n==pos and alias==q.before and begin<=at)
    if pos==1:
        check(begin>=st.entered)
    ev = (at,q,*seen)
    marker = (st,) if pos==1 else ()
    if split:
        mask = observer.issue(task,pos,ev,starts=marker,subtype=sub)
        check(not observer.stopped)
    else:
        if pos==1:
            check(_origin(task,q.token,marker,at))
        mask = 63 if empty else observer.issue(ev,subtype=sub)
    issued = now()
    check(type(mask) is int and 1<=mask<=63)
    # A passive observer record. This is not a decision enforced at the service.
    event = (serial,side,pos,int(q.token),begin,at,issued,mask)
    return event,q


def close(observer,c,q,serial,n,flag,empty):
    seq,pos,token,response = take(c)
    check((seq,pos,token)==(serial,n,q.token))
    if not empty:
        grant,reply = response
        check(observer.finish(token,authorizations=grant,ordinary=reply))
    after = response[0][0].after if response[0] is not None else response[1][0].after
    stamp = now()
    if not flag:
        return after,((),None,None,())
    ack = cap.Seen(token,after,stamp)
    note = v.h.b.Note(token,q.before,after,stamp,stamp,True)
    return after,((ack,),None,None,(note,))


def monitor(control,channels):
    _,_,binary,factory = a.engines()
    control.send(binary)
    while True:
        job = take(control)
        if job is None:
            return
        serial,flag,mode,tasks,lanes = job
        split,empty = mode==3,mode==1
        check(split==(len(channels)==1))
        obs = Worker(tasks[lanes[0]],factory()) if split else (None if empty else factory())
        alias = [t.initial for t in tasks]
        count = [0,0]
        stamps = {}
        control.send(serial)
        for side,c in channels.items():
            task,token,when = take(c)
            stamps[side] = Start(task,token,when,now())
            check(task==tasks[side])
        seen = ((),None,None,())
        registrations = []
        for side in lanes:
            count[side] += 1
            n = count[side]
            c = channels[side]
            event,q = deliver(obs,tasks[side],n,alias[side],side,c,stamps[side],
                              serial,flag,seen,split,empty)
            registrations.append(event)
            registered = now()
            registrations[-1] = event+(registered,)
            alias[side],seen = close(obs,c,q,serial,n,flag,empty)
        control.send((serial,[(s,stamps[s].received) for s in stamps],registrations))


def operations(choice,flag):
    order,kinds,step = choice
    mode = 'opened' if flag else 'missing'
    types = v.a.ctrl.historical_subtypes(mode,kinds,order)
    lanes = tuple(int(l=='B') for l in 'ABBB'+order)
    stream = v.h.b.observations(mode,order,kinds,step)
    ops = [[],[]]
    for side in lanes:
        q = next(stream)[1]
        answer,bit,size,auth = next(stream)
        if auth:
            reply = ((cap.ing.Grant(q.token,q.before,q.service,answer.after,bit),),None)
        else:
            reply = (None,(answer,bit,size))
        ops[side].append((q,types.get(q.token),reply))
    return ops,lanes


def collect():
    origin = pins()
    check(not any(p.exists() for p in (DEST,*TRACES)))
    _,_,binary,_ = a.engines()
    ctx = get_context('spawn')
    barrier = ctx.Barrier(2)
    workers,monitors,children = [],[],[]
    pipes = [[ctx.Pipe(duplex=False) for m in range(2)] for s in range(2)]
    def launch(target,args):
        mine,theirs = ctx.Pipe()
        child = ctx.Process(target=target,args=args(theirs))
        child.start()
        children.append(child)
        theirs.close()
        return mine
    def send(c,x):
        c.send(x)
    results = []
    try:
        for side in (0,1):
            workers.append(launch(worker,lambda c:(side,c,barrier,
                [t[1] for t in pipes[side]],TRACES[side])))
        for view in ({s:pipes[s][0][0] for s in (0,1)},{0:pipes[0][1][0]},{1:pipes[1][1][0]}):
            monitors.append(launch(monitor,lambda c:(c,view)))
        for row in pipes:
            for pair in row:
                for pipe in pair:
                    pipe.close()
        check(all(take(c)=='ok' for c in workers))
        check(all(take(c)==binary for c in monitors))
        for serial,i,j,flag,mode,choice in plan():
            ops,lanes = operations(choice,flag)
            tasks = tuple(Task('task'+str(s),serial+1,'worker'+str(s),k,now())
                          for s,k in enumerate('yx'))
            observers = monitors[1:] if mode==3 else monitors[:1] if mode else []
            for slot,c in enumerate(observers):
                subset = tuple(l for l in lanes if l==slot) if mode==3 else lanes
                c.send((serial,flag,mode,tasks,subset))
            check(all(take(c)==serial for c in observers))
            for side in ((i%2),1-(i%2)):
                send(workers[side],(serial,i,mode,tasks[side],ops[side]))
            check(all(take(c)==serial for c in workers))
            reports = [take(c) for c in observers]
            check(all(t[0]==serial for t in reports))
            results.append((serial,i,j,flag,mode,[t.assigned for t in tasks],reports))
        for c in monitors+workers:
            c.send(None)
        proofs = [take(c) for c in workers]
        check(proofs==[digest(p) for p in TRACES])
        for child in children:
            child.join(30)
            check(child.exitcode==0)
        check(origin==pins())
        print(save(DEST,dict(pins=origin,binary=binary,workers=proofs,rows=results)))
    finally:
        for c in workers+monitors:
            c.close()
        for child in children:
            if child.is_alive():
                child.terminate()
            child.join(15)


if __name__=='__main__':
    check(sys.argv[1:]==['--collect-once'])
    collect()
