"""Two local destinations for one ordinary read. No outside traffic or actions."""
from itertools import product
from multiprocessing import get_context
from pathlib import Path
from random import Random
import sys
from time import perf_counter_ns as clock, sleep

import live201 as m
from live201 import HERE, check, digest, save, p, Work, take
from phase_request_receiver import Receiver

SEED = 2601211


def pins():
    paths = (Path(__file__),HERE/'PLAN201B.md',p.LAB/'phase_request_receiver.py')
    return dict(previous=m.pins(),**{x.name:digest(x) for x in paths})


def design():
    rng = Random(SEED)
    values = list(product(range(2),range(2),(1,4096),range(4)))
    rng.shuffle(values)
    return [(*v,rng.randrange(2)) for v in values]


def invoke(db,w,n,slots,expected,target,pipe,hidden,pause):
    packet = None
    prepared = clock()
    if pipe is not None:
        owner = Receiver(w,prepared,expected,slots)
        pipe.send((w,prepared,hidden))
    # Materialize the requested record selector identically in both arms.
    parameters = (w.resource,n)
    cursor = db.cursor()
    if pause:
        sleep(0.280)
    start = clock()
    actual = slots[target]
    if pipe is not None:
        if pipe.poll(0):
            packet = pipe.recv()
        received = clock()
        decision = owner.sample(w,actual,packet[0] if packet else None,start,received)
        accounted = clock()
    else:
        received = accounted = start
    sql = clock()
    cursor.execute(m.SQL,parameters)
    row = cursor.fetchone()
    use = clock()
    count,value = row
    actual[0]+=value+count
    end = clock()
    trace = (prepared,start,received,accounted,sql,use,end)
    if pipe is None:
        return (trace,count)
    owner.close()
    retired = clock()
    if packet is None:
        packet = take(pipe)
    drained = clock()
    receipt,prev,entered = packet
    check(receipt.work==w and receipt.opened==prepared)
    check(owner.sample(w,actual,receipt,drained,drained).forecast=='closed')
    closed = clock()
    pipe.send((w.request,closed,200))
    check(take(pipe)=='recorded')
    return (trace,count,entered,receipt.issued,retired,drained,closed,
            prev,receipt.phases,decision)


def run():
    stamp = pins()
    ctx = get_context('spawn')
    a,b = ctx.Pipe()
    db = tuple(m.database(k) for k in range(2))
    worker = ctx.Process(target=m.observe,args=(b,))
    worker.start()
    b.close()
    groups = []
    try:
        check(take(a)=='ready')
        for i,(route,hidden,n,rep,order) in enumerate(design()):
            for member in range(2):
                run_id = 2*i+member
                records = []
                first = rep%2
                for role in (first,1-first):
                    slots = {'left':[0],'right':[0]}
                    seq = []
                    if role:
                        a.send(('s'+str(run_id),'batch'+str(run_id),1))
                        check(take(a)=='enrolled')
                    for j,host in enumerate(m.ROUTES[route]):
                        w = Work('s'+str(run_id),'batch'+str(run_id),1,
                                 str(4*run_id+j),host,j)
                        expected = ('left','right')[(i+j)%2]
                        target = (('right' if expected=='left' else 'left')
                                  if order==member and j==3 else expected)
                        outcome = invoke(db[host],w,n,slots,expected,target,a if role else None,
                                         bool(hidden),j==2)
                        seq.append([w,expected,outcome,slots['left'][0],slots['right'][0]])
                    if role:
                        a.send(None)
                    records.append((role,seq))
                groups.append(records)
            if (i+1)%8==0:
                print(i+1,flush=True)
        a.send(None)
    finally:
        a.close()
        worker.join(10)
        if worker.is_alive():
            worker.terminate()
            worker.join()
        for d in db:
            d.close()
    check(worker.exitcode==0 and stamp==pins() and len(groups)==64)
    return dict(pins=stamp,groups=groups)


if __name__ == '__main__':
    check(sys.argv[1:]==['--write'] and not (HERE/'live201b.json').exists())
    save('live201b',run(),sys.argv[1:])
