"""Passive two-queue experiment. The receiver never waits for a decision to use."""
from base64 import b64encode
from collections import Counter, deque
from hashlib import sha256
import json
import multiprocessing as mp
from pathlib import Path
import sys
from time import perf_counter_ns as now
import zlib

import capture226c as c
from capture226c import a, check, t, f, w, HERE, Task, Observation, TaskCounts, TaskModel, UNKNOWN
from phase_request_queue_counts import QueueCounts, Admission

ARMS = ('control','base','queues')
JOBS = (Task('run','a',1),Task('run','b',1))
PAYLOAD = bytes(range(256))*256


def pins():
    paths = (Path(__file__),HERE/'PLAN227.md',HERE/'capture226c.py',
             a.LAB/'phase_request_queue_counts.py',a.LAB/'phase_request_task_counts.py')
    return {p.name:a.c.digest(p) for p in paths}


def batches(rec,i,mode,job):
    rows = f.m.incoming(rec)
    mask = iter(f.m.losses(len(rows),mode.removeprefix('both_'),i))
    client = c.Client(rec['clients'])
    served,through,side = set(),-1,0
    for at,part in w.schedule(rows,set(job['faults'])):
        prefix = client.before(at,JOBS,through,served)
        q,end,lanes = [],[],[]
        for n,lane,visible,fault,op,status in part:
            lost = next(mask)
            pair = [JOBS[lane] if visible else None]*2
            if fault:
                pair[side] = JOBS[1-lane]
                side ^= 1
            q.append(Observation('n'+n,*op[:2],0 if lost else op[2],*pair))
            end.append(('n'+n,None if lost else status,None if visible else JOBS[lane]))
            lanes.append(lane)
            served.add(rows[int(n)][1][0])
        through = at
        yield at,tuple(q),prefix,tuple(lanes),tuple(end)


def worker(link):
    while True:
        job = link.recv()
        if job is None:
            return
        arm,n = job
        observer = None
        if arm!='control':
            model = TaskModel(json.loads(f.MODEL.read_bytes()))
            observer = QueueCounts(model,JOBS) if arm=='queues' else TaskCounts(model,JOBS)
        link.send(True)
        for k in range(n):
            pos,start,at,queries,prefix,counts,arrived = link.recv()
            received = now()
            check(pos==k)
            if arm=='queues':
                sample = Admission(JOBS,frozenset(q.request for q in queries),counts,arrived)
                masks = observer.issue_at(at,queries,prefix,sample,sent=start,decision=received)
            elif arm=='base':
                masks = observer.issue(at,queries,prefix)
            else:
                masks = (UNKNOWN,)*len(queries)
            issued = now()
            link.send((pos,received,issued,masks))
            done = link.recv()
            if observer:
                check(observer.close(done) and not observer.reason)
            link.send(True)


def get(link):
    check(link.poll(30))
    return link.recv()


def run(link,groups,arm):
    link.send((arm,len(groups)))
    check(get(link) is True)
    log,bins = [],Counter()
    for k,(at,queries,prefix,lanes,done) in enumerate(groups):
        inbox = deque(),deque()
        start = now()
        for lane,q in zip(lanes,queries,strict=True):
            inbox[lane].append(q.request)
        sizes = tuple(map(len,inbox))
        sampled = now()
        link.send((k,start,at,queries,prefix,sizes,sampled))
        entry = now()
        # The consumer proceeds regardless of availability. Only passive
        # accounting depends on a decision. No work is dispatched externally.
        blocks = [(i,token,zlib.compress(PAYLOAD)) for i,queue in enumerate(inbox)
                  for token in queue]
        ready = now()
        got = link.poll(0)
        if got:
            reply = link.recv()
        choice = now()
        selected = reply[3] if got else (UNKNOWN,)*len(queries)
        applied = dict(zip((q.request for q in queries),selected,strict=True))
        use = now()
        for lane,token,block in blocks:
            bins[lane,applied[token]] += len(block)
        finish = now()
        if not got:
            reply = get(link)
        arrived = now() if not got else choice
        pos,received,issued,masks = reply
        check(pos==k and all(zlib.decompress(b)==PAYLOAD for _,_,b in blocks))
        link.send(done)
        check(get(link) is True)
        clocks = [x-start for x in (sampled,entry,received,issued,ready,choice,use,finish,arrived)]
        log.append([sizes,got,masks,clocks])
    return [log,sorted([i,*mask,count] for (i,mask),count in bins.items())]


def capture(root):
    _,data = c.s.verified()
    ctx = mp.get_context('spawn')
    link,remote = ctx.Pipe()
    child = ctx.Process(target=worker,args=(remote,))
    child.start()
    remote.close()
    records = {}
    try:
        for i,rec in enumerate(f.m.source(root)):
            for mode in t.frozen.MODES:
                key = f'{i}/{mode}'
                groups = list(batches(rec,i,mode,data['jobs'][key]))
                for repeat in range(2):
                    arms = ARMS if (repeat+i)%2==0 else ARMS[::-1]
                    for arm in arms:
                        records[f'{key}/{repeat}/{arm}'] = run(link,groups,arm)
            print(i,flush=True)
        link.send(None)
        child.join(30)
        check(child.exitcode==0)
    finally:
        if child.is_alive():
            child.terminate()
            child.join()
        link.close()
    check(len(records)==144)
    return dict(pins=pins(),raw=len(PAYLOAD),compressed=len(zlib.compress(PAYLOAD)),
                payload=sha256(PAYLOAD).hexdigest(),records=records)


if __name__=='__main__':
    check(len(sys.argv)==3)
    target = Path(sys.argv[2])
    check(not target.exists())
    raw = json.dumps(capture(Path(sys.argv[1])),sort_keys=True,separators=(',',':')).encode()
    with target.open('xb') as stream:
        stream.write(b64encode(zlib.compress(raw,9))+b'\n')
    print(len(raw),target.stat().st_size,a.c.digest(target))
