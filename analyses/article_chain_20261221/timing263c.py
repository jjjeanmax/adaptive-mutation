"""Independent arithmetic, owner and consumer. Only relative ticks are saved."""
import multiprocessing as mp
from collections import defaultdict, Counter
from itertools import permutations
from time import perf_counter_ns as now
import json
import random
import sys
import time

from capture263c import HERE, Path, check, sha, save, inputs, m, ext
from phase_request_demand_assignment import Book, Demand, Request

DEST = HERE/'timing263c.json'
MODES = ('prepared','start','missing','sibling','old','updated_then_old')
LIMIT = 250_000_000
DATA = bytes(range(256))*256


def pins():
    paths = (Path(__file__), HERE/'PLAN263C.md',HERE/'capture263c.py',HERE/'forecasts263c.json',
             Path(m.__file__),Path(ext.__file__),Path(m.__file__).with_name('phase_request_demand_assignment.py'))
    return {p.name:sha(p.read_bytes().replace(b'\r\n',b'\n')) for p in paths}


def cases(folder):
    # Include every repeated scope, regardless of verdict.
    groups = defaultdict(list)
    objects = {}
    for raw in inputs(folder,'test'):
        row = json.loads(raw)
        if 'authorization_model' in row:
            key = [row['authorization_model'],row['request_kind'],row['request']]
            token = sha(raw.encode())
            groups[json.dumps(key,sort_keys=True)].append(token)
            objects[token] = row
    jobs = [(a,b,mode) for batch in groups.values()
            for a,b in permutations(sorted(batch),2) for mode in MODES]
    random.Random(263).shuffle(jobs)
    return objects,jobs


def wait(start, i):
    while start.value!=i:
        pass


def recv(pipe):
    check(pipe.poll(20))
    return pipe.recv()


def owner(objects, control, link, start):
    for i in range(1,10001):
        cmd = recv(control)
        if cmd is None:
            return
        a,b,mode = cmd
        old = ext.scoped(objects[a],complete=True)
        sent = []
        def emit(token, rev, lane):
            begin = now()
            status = ext.scoped(objects[token],complete=True)
            issued = now()
            link.send((i,rev,lane,status,begin,issued))
            sent.append([begin,issued])
        if mode in ('prepared','updated_then_old'):
            emit(b,2,'work')
        control.send(old)
        wait(start,i)
        if mode=='start':
            emit(b,2,'work')
        elif mode=='sibling':
            emit(b,2,'other')
        elif mode in ('old','updated_then_old'):
            emit(a,1,'work')
        control.send(sent)


def consumer(control, link, start):
    for i in range(1,10001):
        mode = recv(control)
        if mode is None:
            return
        scope = ('session','work',str(i),'book','version','receiver')
        at = now()
        until = at+60_000_000_000
        # Identical logical requests in both versions, unique complete allocation.
        book = Book(scope,2,at-2,until,True,(Demand('a',(1,),at-3,until),
                                             Demand('b',(1,2),at-3,until)))
        past = (Request(scope,2,1,'one',1,at-1,at-1),)
        current = Request(scope,2,2,'two',2,at,at)
        trace = []
        inbox = {}
        def receive():
            j,rev,lane,status,begin,issued = recv(link)
            received = now()
            check(j==i and begin<=issued<=received)
            key = (scope[0],lane,*scope[2:])
            inbox[key,rev] = m.OwnerVersion(key,rev,'two',0,received,until,True,status)
            trace.append([rev,lane,received,status])
        if mode in ('prepared','updated_then_old'):
            receive()
        control.send(i)
        wait(start,i)
        if mode not in ('prepared','missing'):
            receive()
        # Read exactly the current revision, even if a stale packet arrived last.
        cut = now()
        result = m.reconcile(book,scope,2,current,past,inbox.get((scope,2)),cut,16)
        counts = Counter()
        counts[result.owner,result.phases]+=1
        applied = now()
        control.send([trace,cut,list(next(iter(counts))),result.allocation,applied])


def record(folder):
    clock = time.get_clock_info('perf_counter')
    check(clock.monotonic and not clock.adjustable and sys.maxsize>2**32)
    objects,jobs = cases(folder)
    context = mp.get_context('spawn')
    read,write = context.Pipe(False)
    a,aw = context.Pipe()
    b,bw = context.Pipe()
    start = context.RawValue('I',0)
    used = {u for x,y,_ in jobs for u in (x,y)}
    left = context.Process(target=owner,args=({u:objects[u] for u in used},aw,write,start))
    right = context.Process(target=consumer,args=(bw,read,start))
    rows = []
    left.start()
    right.start()
    try:
        for i,(before,after,mode) in enumerate(jobs,1):
            b.send(mode)
            a.send((before,after,mode))
            old = recv(a)
            check(recv(b)==i)
            t = now()
            start.value = i
            total = sum(DATA)
            end = now()
            sent = recv(a)
            events,cut,result,allocation,applied = recv(b)
            rows.append([before,after,mode,old,[[x-t,y-t] for x,y in sent],
                         [[r,k,s-t,v] for r,k,s,v in events],cut-t,result,allocation,
                         applied-t,end-t,total])
        a.send(None)
        b.send(None)
        left.join(10)
        right.join(10)
        check(left.exitcode==right.exitcode==0)
    finally:
        for proc in (left,right):
            if proc.is_alive():
                proc.terminate()
                proc.join()
    return dict(pins=pins(),rows=rows,clock=[clock.implementation,clock.resolution],
                payload=len(DATA),reader='separate process',corporate=None)


def verify(folder, data):
    objects,jobs = cases(folder)
    check(data['pins']==pins() and len(jobs)==len(data['rows']) and len(jobs)==86*len(MODES))
    check(data['payload']==65536)
    expected = {id_:ext.scoped(row,complete=True) for id_,row in objects.items()}
    for job,row in zip(jobs,data['rows'],strict=True):
        x,y,mode,prior,sent,events,cut,result,allocation,applied,end,total = row
        check(job==(x,y,mode) and total==8355840 and end>0 and 0<=cut<=applied)
        check(prior==expected[x] and allocation=='compatible')
        schedule = {'start':[(2,'work')],'sibling':[(2,'other')],'old':[(1,'work')],
                    'missing':[],'prepared':[(2,'work')],
                    'updated_then_old':[(2,'work'),(1,'work')]}[mode]
        check(schedule==[(e[0],e[1]) for e in events])
        last = None
        for (rev,lane,received,value),(begin,issued) in zip(events,sent,strict=True):
            check(begin<=issued<=received<=cut and value==expected[x if rev==1 else y])
            check(last is None or received>=last)
            last = received
            if rev==2 and mode in ('prepared','updated_then_old'):
                check(received<=0)
            else:
                check(begin>=0)
        wanted = expected[y] if (2,'work') in schedule else m.UNKNOWN
        check(result==[wanted,17 if wanted==m.PRESENT else 16])
    return len(jobs)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--record'])
    folder = Path(sys.argv[1])
    if len(sys.argv)==3:
        check(not DEST.exists())
        save(DEST,record(folder),True)
    print(verify(folder,json.loads(DEST.read_bytes())))
