"""One serial admission stream from two real local clients. No network or data files."""
from hashlib import sha256
from pathlib import Path
from queue import SimpleQueue
from threading import Thread, current_thread
from time import perf_counter_ns as now
import json
import random
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture438b import setup, require, commit
from capture403 import a, safe, DATA
from phase_session_placement439 import Observer, Place, Waiting, NAMES, MODES


def source():
    for path,pin in a.PINS.items():
        name = Path(path).stem
        raw = safe(a.BASE/path).read_bytes()
        require(sha256(raw).hexdigest()==pin)
        for rec in json.loads(zlib.decompress(raw)):
            if rec['split'] != ('held_out_test' if name=='r06' else 'test'):
                continue
            calls = []
            for row in rec['rows']:
                op = a.operation(row)
                require(a.request(op)[0]==row[1])
                calls.append((('legit','agent').index(row[5]),row[1],op,row[4]))
            yield name, calls


def serve(work, outcomes):
    for seq,w in iter(work.get,None):
        start = now()
        page = bytes(bytearray(DATA))
        code = outcomes[seq-1]
        end = now()
        w.reply.put((seq,w,start,end,page,code))


def accept(queue, receipts):
    for seq,estimates in iter(queue.get,None):
        receipts[seq] = now(),estimates


def client(channel, ready, state, work, sink, model, finished, consumers):
    private = None
    for seq,method,op in iter(ready.get,None):
        try:
            sent = now()
            w = Waiting(channel, seq, SimpleQueue())
            shared,last = state
            selected = private if op in ('C','H','J','R') else None
            switch = selected is not None and last is not channel
            place = Place(seq,shared,channel,w)
            if model is not None:
                est = model.issue(method,op,selected,shared,w,place,seq%4==0)
                sink.put((seq,est))
            work.put((seq,w))
            i,got,start,end,data,code = w.reply.get(timeout=10)
            require(i==seq and got is w and w.channel is channel and data==DATA)
            lane = consumers.index(current_thread())
            new = None
            if op in ('G','O'):
                private = None
            if op=='O' and code==200:
                new = private = object()
                state[:] = object(),channel
            elif selected is not None:
                state[1] = channel
            if model is not None:
                model.returned(lane,code,new,state[0],(seq-1)%32<4)
            finished.put((lane,code,selected is not None,switch,sent,start,end))
        except Exception as exc:
            finished.put(exc)
            return


def execute(calls, flip, model):
    ready = SimpleQueue(), SimpleQueue()
    work, sink, finished = SimpleQueue(), SimpleQueue(), SimpleQueue()
    rows, receipts = [],{}
    state = [object(),None]
    consumers = []
    for chan,q in zip(CHANNELS,ready):
        args = (chan,q,state,work,sink,model,finished,consumers)
        consumers.append(Thread(target=client,args=args))
    workers = consumers.copy()
    workers += [Thread(target=serve,args=(work,[e[-1] for e in calls])),
                Thread(target=accept,args=(sink,receipts))]
    for t in workers:
        t.start()
    try:
        for i,(side,method,op,status) in enumerate(calls,1):
            lane = side ^ flip
            ready[lane].put((i,method,op))
            row = finished.get(timeout=20)
            if isinstance(row,Exception):
                raise row
            require(row[:2]==(lane,status) and row[4]<=row[5]<=row[6])
            rows.append(row)
    finally:
        for q in (*ready,work,sink):
            q.put(None)
        for t in workers:
            t.join()
    require(len(receipts)==(len(calls) if model is not None else 0))
    return rows,receipts


def collect(smoke):
    kernel,graphs,_ = setup()
    rng = random.Random(439)
    records,pins = [],[]
    n = 0
    for i,(name,calls) in enumerate(source()):
        flip = rng.randrange(2)
        observer = Observer(kernel,graphs,CHANNELS)
        outputs = {}
        for active in (bool(i%2),not i%2):
            outputs[active] = execute(calls,flip,observer if active else None)
        control,_ = outputs[False]
        actual,receipts = outputs[True]
        rows = []
        for j,(c,b) in enumerate(zip(control,actual,strict=True),1):
            require(c[:4]==b[:4])
            rows.append((*b,c[5]-c[4],*receipts[j]))
        n += len(rows)
        data = json.dumps((name,flip,calls,rows),separators=(',',':')).encode()
        pins.append(sha256(data).hexdigest())
        records.append(zlib.compress(data,1))
        if smoke and i==3:
            break
    require(smoke or (len(records)==276 and n==202466))
    return pins,records,dict(calls=n,arms=list(NAMES),modes=list(MODES),page=len(DATA))


CHANNELS = (object(),object())


def main():
    require(sys.argv[1:] in (['--collect'],['--smoke']))
    smoke = sys.argv[1]=='--smoke'
    pins,records,info = collect(smoke)
    seal = None if smoke else commit(pins,info,'seal439.json')
    from score439 import score
    doc = dict(seal=seal,**score(records,pins,smoke))
    if not smoke:
        with (HERE/'results439.json').open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,indent=1)
            f.write('\n')
    print(info['calls'],doc['groups']['all']['full']['placed'])


if __name__=='__main__':
    main()
