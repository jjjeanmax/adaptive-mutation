"""Two local clients, actual registration and integer computation. No outside service."""
from pathlib import Path
from queue import Queue
from threading import Barrier, Thread
from time import perf_counter_ns as now
import json
import random
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import score346 as s
from score346 import c, H, check
import phase_request_instance as inst

ROOT = c.ROOT.parent/'series347'
DATA = ROOT/'dispatch.z'
OUT = ROOT/'receivers.z'
MODES = ('control','bound','after','absent','mixed','fault')
SEED = 451716
N = 16


def pins():
    check(ROOT.resolve(strict=True).drive.upper() == 'G:')
    return dict(train=c.pins(), files={f.name:H(f.read_bytes()) for f in (
        HERE/'PLAN347L.md', HERE/'live347.py', HERE/'result347.py', Path(inst.__file__),
        HERE/'PLAN347.md', HERE/'trial341m.py', HERE/'checkdraft341.py')})


def design():
    batches = c.g.c.c.m.scenario('lab02-347-serial-arrival-1','plan')
    main = [tuple(x[0] for x in group) for key, group in batches if key.startswith('nine/')]
    check(len(main)==216)
    for i, rows in enumerate(main[:N]):
        check({q for line in rows for op, status, q in line} == set(range(6)))
        yield 'stages',rows
    for i in range(N):
        # Both plans are byte-for-byte identical until the consumer acts.
        ops = ('GOD' if i%2 else 'GOC') + 'COC'*(1+i%4) + 'C'
        pair = [[(op,200,0) for op in ops] for _ in range(2)]
        # The sink independently records what it actually retains.
        yield 'paired',pair


def situation(mode, j):
    if mode=='mixed':
        return 'absent' if j%16 < 4 else ('after' if j%16 < 8 else 'bound')
    if mode=='fault':
        return ('version','changed','repeat','channel')[j%16] if j%16<4 else 'bound'
    return mode


def execute(index, family, public, mode, model, permutation, destinations):
    model._lookup.cache_clear()
    ledger = inst.Registry()
    reader = inst.Observer(model)
    inbox = Queue()
    channels = [object(),object()]
    response = [Queue(),Queue()]
    start = Barrier(3)
    records, receipts = [], []
    tables = [tuple(((index+1)*193 + j*7 + (7*i if index%2 and family=='stages' else 0))
                    % 1021 for j in range(128)) for i in range(2)]
    from struct import pack, unpack
    expected_data = [pack('<128H', *table) for table in tables]

    def sender(k):
        start.wait(timeout=10)
        out = response[k]
        for j, (op, status) in enumerate(public[k]):
            begin = now()
            # New byte strings are constructed for the receiver and the registrar.
            data = ((index*4096+j).to_bytes(8,'big') +
                    b''.join(x.to_bytes(2,'little') for x in tables[k]))
            request = inst.Request(c.g.method(op),op,index+1,data)
            inbox.put(('req',k,j,begin,request))
            obj, result = out.get(timeout=15)
            if j+1==len(public[k]):
                # The receiver stores an aggregate or a projection on the same input.
                use = destinations[k]
                kept = [result] if not use else list(obj[(1 if use==5 else 0)::2])
                receipts.append([k, j, now(), kept])
            # This is the fixture's scripted service outcome, independent of the sum.
            inbox.put(('ack',k,j,status))
        inbox.put(('end',k))
    workers = [Thread(target=sender,args=(k,),daemon=True) for k in (0,1)]
    for worker in workers:
        worker.start()
    start.wait(timeout=10)
    ended, rank = 0, 0
    spent, waiting = [None,None], {}
    while ended<2:
        msg = inbox.get(timeout=20)
        kind, k, *details = msg
        if kind=='end':
            ended+=1
            continue
        if kind=='ack':
            j, status = details
            i = waiting.pop(k)
            check(records[i][0:2]==[k,j])
            if mode!='control':
                reader.returned(rank,permutation[k],status)
            records[i].append(now())
            rank+=1
            continue
        j, begin, request = details
        received = now()
        check(k not in waiting)
        src = situation(mode,j)
        lane, ready, late, forecast = None, 0, 0, ()
        if mode!='control':
            # Registration uses a separate copy of the scheduled invocation.
            op, _ = public[k][j]
            payload = (index*4096+j).to_bytes(8,'big') + bytes(memoryview(expected_data[k]))
            expected = inst.Request(c.g.method(op),op,index+1,payload)
            token = ledger.prepare(channels[k],permutation[k],expected)
            if src=='absent':
                ledger.cancel(token)
            elif src!='after':
                ticket, ch, header = token,channels[k],request
                if src=='version':
                    header=request._replace(revision=request.revision+1)
                elif src=='changed':
                    header=request._replace(payload=request.payload[:-1]+bytes([request.payload[-1]^1]))
                elif src=='repeat':
                    ticket=spent[k]
                    check(ticket is not None)
                elif src=='channel':
                    ch=channels[1-k]
                lane=ledger.consume(ch,ticket,header)
                if src=='repeat':
                    ledger.cancel(token)
                if lane is not None:
                    ready=now()
            spent[k]=token
            forecast=reader.issue(rank,request.method,request.op,line=lane)
            if reader.reason:
                check(forecast==inst.UNKNOWN)
        # Registration by the local consumer before the first read.
        entry = [k,j,begin,received,ready,tuple(forecast),lane]
        records.append(entry)
        registered=now()
        if src=='after':
            lane=ledger.consume(channels[k],token,request)
            late=now()
        first=now()
        obj=unpack('<128H',request.payload[8:])
        total=sum((j+1)*x for j,x in enumerate(obj))
        done=now()
        if mode!='control':
            reader.finish(public[k][j][1],confirmed=lane)
        entry.extend((registered,late,lane,first,done,total,reader.reason))
        waiting[k]=len(records)-1
        rank+=1
        response[k].put((obj,total))
    for worker in workers:
        worker.join(timeout=10)
        check(not worker.is_alive())
    check(not waiting and len(records)==sum(map(len,public)) and len(receipts)==2)
    return records, receipts


def blob(v):
    return zlib.compress(json.dumps(v,sort_keys=True,separators=(',',':')).encode(),6)


def run():
    pin = pins()
    check(not DATA.exists() and not OUT.exists())
    train=list(c.g.c.c.training())
    check(len(train)==672 and sum(map(len,train))==167974)
    model=c.m.Marginal(train[:144],train[144:])
    rng=random.Random(SEED)
    order=[]
    for i in range(2*N):
        v=list(MODES)
        rng.shuffle(v)
        turn=rng.randrange(2)
        order.append((v,[turn,1-turn]))
    # Block-balanced random assignment unrelated to scheduling or channels.
    roles=random.Random(137956)
    sides=[0,1]*(N//4)
    other=sides.copy()
    roles.shuffle(sides)
    roles.shuffle(other)
    sides+=other
    records, receipts = [], []
    for (i,(family,rows)), (modes,perm) in zip(enumerate(design()),order,strict=True):
        public=[[(op,st) for op,st,q in line] for line in rows]
        dest=[0,0]
        if family=='paired':
            dest[sides[i-N]]=3 if i<N+N//2 else 5
        for mode in modes:
            events,out=execute(i,family,public,mode,model,perm,dest)
            records.append([i,mode,perm,events])
            receipts.append([i,mode,out])
    check(pins()==pin and len(records)==2*N*len(MODES))
    for f,v in ((DATA,records),(OUT,receipts)):
        with f.open('xb') as fd:
            fd.write(blob(dict(pins=pin,rows=v)))
    print(json.dumps({f.name:H(f.read_bytes()) for f in (DATA,OUT)}))


if __name__=='__main__':
    check(sys.argv[1:]==['--collect-once'])
    run()
